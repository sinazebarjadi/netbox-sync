"""Live disposable control-center checks for the NetBox management shell.

The caller supplies NETBOX_SYNC_ACCEPTANCE_URL and ignored generated runtime
credentials. No host environment file or production configuration is read. Each result
is appended only after its real assertion succeeds; the caller stores the final
nonsecret JSON under ignored acceptance/results/.
"""
import json
import os
from pathlib import Path

from django.contrib.auth import get_user_model
from django.test import Client
from django.utils import timezone

from netbox_sync_plugin.configuration import ConfigurationService
from netbox_sync_plugin.configuration_views import ConfigurationHistoryView
from netbox_sync_plugin.credentials import CredentialStore
from netbox_sync_plugin.models import (
    SyncConfigurationRevision, SyncConnectionTest,
    SyncCredential, SyncCredentialVersion, SyncRun,
)
from netbox_sync_plugin.services import SyncService


BASE = os.environ.get("NETBOX_SYNC_ACCEPTANCE_URL", "http://netbox:8080").rstrip("/")
CREDENTIALS = json.loads(Path(
    "/opt/netbox-sync-runtime/credentials.json").read_text(encoding="utf-8"))
ROUTES = (
    "/plugins/netbox-sync/settings/general/",
    "/plugins/netbox-sync/settings/collectors/",
    "/plugins/netbox-sync/settings/mappings/",
    "/plugins/netbox-sync/settings/credentials/",
    "/plugins/netbox-sync/settings/import/",
    "/plugins/netbox-sync/settings/history/",
    "/plugins/netbox-sync/tests/",
)


def wait_for(predicate, timeout=90):
    from time import monotonic, sleep
    deadline = monotonic() + timeout
    while monotonic() < deadline:
        value = predicate()
        if value:
            return value
        sleep(0.5)
    raise AssertionError("Timed out waiting for disposable worker state")


def admin_client(**kwargs):
    client = Client(**kwargs)
    assert client.login(username=CREDENTIALS["username"], password=CREDENTIALS["password"])
    return client


def assert_nonsecret(content):
    from netbox_sync_plugin.config_schema import SECRET_SPECS
    forbidden = [CREDENTIALS["password"], os.environ.get("SECRET_KEY", ""),
                 os.environ.get("API_TOKEN_PEPPER_1", "")]
    for name in SECRET_SPECS:
        value = os.environ.get(name)
        if value:
            forbidden.append(value)
    for name in ("NETBOX_SYNC_ENCRYPTION_KEYS", "NETBOX_SYNC_ORIGINAL_ENCRYPTION_KEYS"):
        key_map = os.environ.get(name)
        if key_map:
            forbidden.extend(json.loads(key_map).values())
    assert all(value not in content for value in forbidden if value)


def check_routes(results):
    anonymous = Client()
    user_model = get_user_model()
    user, _ = user_model.objects.get_or_create(username="acceptance-normal-control-center")
    user.is_active = True
    user.save()
    normal = Client()
    normal.force_login(user)
    for route in ROUTES:
        denied = anonymous.get(route)
        if route.endswith("/import/") and SyncConfigurationRevision.objects.exists():
            # One-time import disappears before authentication once configured;
            # neither anonymous nor ordinary users can use it as an oracle.
            assert denied.status_code == 404
            assert normal.get(route).status_code == 404
            continue
        assert denied.status_code == 302 and "/login/" in denied.url
        assert normal.get(route).status_code == 403
        response = admin_client().get(route)
        assert response.status_code == 200, (route, response.status_code)
        content = response.content.decode()
        assert "control-center" in content
        assert_nonsecret(content)
    results["native_routes_auth_and_nonsecret_rendering"] = True


def check_import(results):
    target = "/plugins/netbox-sync/settings/import/"
    client = admin_client(enforce_csrf_checks=True)
    before = SyncConfigurationRevision.objects.count()
    preview = client.get(target)
    assert preview.status_code == 200
    assert_nonsecret(preview.content.decode())
    assert SyncConfigurationRevision.objects.count() == before
    rejected = client.post(target, {"confirm": "yes"})
    assert rejected.status_code == 403
    assert SyncConfigurationRevision.objects.count() == before
    token = preview.cookies["csrftoken"].value
    response = client.post(target, {"confirm": "yes", "csrfmiddlewaretoken": token})
    assert response.status_code == 302
    revision = SyncConfigurationRevision.objects.get()
    assert revision.source == "import" and revision.status == "pending"
    assert set(revision.credential_names) >= {"NETBOX_TOKEN", "AE_API_KEY"}
    assert all(isinstance(revision.payload[name], dict)
               and set(revision.payload[name]) == {"configured"}
               for name in revision.credential_names)
    results["confirmed_csrf_import_and_redacted_revision"] = revision.number
    results["initial_activation"] = wait_for(
        lambda: SyncConfigurationRevision.objects.get(pk=revision.pk).status == "active")
    results["import_unavailable_after_first_revision"] = admin_client().get(target).status_code == 404


def check_edit_activation_failure_and_retry(results):
    from netbox_sync_plugin.configuration import queue_activation

    current = ConfigurationService().current()
    payload = dict(current.payload)
    payload["schedule_enabled"] = True
    actor = get_user_model().objects.get(username=CREDENTIALS["username"])
    candidate = ConfigurationService().save(payload, actor, current)
    assert candidate != current and candidate.status == "pending"
    marker = Path("/opt/netbox-sync-control/fail-activation")
    marker.write_text("1", encoding="ascii")
    queue_activation(candidate.activations.latest("pk").pk)
    wait_for(lambda: SyncConfigurationRevision.objects.get(pk=candidate.pk).status == "failed", timeout=30)
    candidate.refresh_from_db()
    current.refresh_from_db()
    assert ConfigurationService().current() == current
    assert candidate.activation_error == "Schedule reconciliation failed"
    marker.unlink()
    retry = ConfigurationService().retry_activation(candidate, actor)
    queue_activation(retry.pk)
    wait_for(lambda: SyncConfigurationRevision.objects.get(pk=candidate.pk).status == "active", timeout=30)
    assert candidate.payload["schedule_enabled"] is True
    results["edit_activation_failure_preserves_current_and_retry"] = candidate.number
    # Restore non-recurring operation for deterministic later run checks.
    candidate.refresh_from_db()
    disabled = dict(candidate.payload)
    disabled["schedule_enabled"] = False
    restored = ConfigurationService().save(disabled, actor, candidate)
    queue_activation(restored.activations.latest("pk").pk)
    wait_for(lambda: SyncConfigurationRevision.objects.get(pk=restored.pk).status == "active", timeout=30)
    results["scheduling_disabled_after_activation_check"] = True


def check_credentials_and_history(results):
    client = admin_client()
    original = SyncCredential.objects.get(name="NETBOX_TOKEN").current_version
    page = client.get("/plugins/netbox-sync/settings/credentials/")
    token = page.cookies["csrftoken"].value
    # A real browser submits the hidden base_revision_id alongside the form.
    response = client.post("/plugins/netbox-sync/settings/credentials/", {
        "NETBOX_TOKEN": "", "confirm": "yes", "csrfmiddlewaretoken": token,
        "base_revision_id": str(ConfigurationService().current().uuid)})
    assert response.status_code == 302
    assert SyncCredential.objects.get(name="NETBOX_TOKEN").current_version == original
    ciphertext = original.ciphertext
    assert os.environ["NETBOX_TOKEN"] not in ciphertext
    assert CredentialStore().decrypt(original) == os.environ["NETBOX_TOKEN"]
    current = ConfigurationService().current()
    difference = ConfigurationHistoryView.diff_for(current)
    assert all(set(change) <= {"left", "right"} for change in difference.values())
    assert os.environ["NETBOX_TOKEN"] not in json.dumps(difference)
    results["blank_secret_retention_encryption_and_redacted_diff"] = True


def check_probes(results):
    client = admin_client(enforce_csrf_checks=True)
    target = "/plugins/netbox-sync/tests/"
    for name in ("netbox", "assetexplorer"):
        page = client.get(target)
        token = page.cookies["csrftoken"].value
        response = client.post(target, {
            "target": name, "address": "", "confirm": "yes", "csrfmiddlewaretoken": token})
        assert response.status_code == 302, response.content.decode()
        check = SyncConnectionTest.objects.filter(target=name).latest("pk")
        wait_for(lambda: SyncConnectionTest.objects.get(pk=check.pk).status == "succeeded", timeout=30)
        check.refresh_from_db()
        assert check.summary == "Connection check succeeded."
        assert check.durations["total_seconds"] <= 60
        results[f"worker_{name}_read_only_probe"] = True
    response = client.post(target, {"target": "redfish", "address": "192.0.2.99", "confirm": "yes",
                                    "csrfmiddlewaretoken": client.get(target).cookies["csrftoken"].value})
    assert response.status_code == 200
    assert not SyncConnectionTest.objects.filter(target="redfish").exists()
    results["arbitrary_range_address_rejected_without_probe"] = True


def worker_delay(value):
    """Set only the synthetic delay consumed by the acceptance fixture shim."""
    marker = Path("/opt/netbox-sync-control/delay.txt")
    marker.write_text(str(value), encoding="ascii")
    return marker


def check_run_and_cancellation(results):
    service = SyncService()
    actor = get_user_model().objects.get(username=CREDENTIALS["username"])
    marker = worker_delay(20)
    queued = service.enqueue(trigger="manual", requester=actor)
    assert queued.newly_enqueued
    cancelled = service.cancel(queued.pk, actor, True)
    assert cancelled.status == "cancelled" and cancelled.finished_at is not None
    assert cancelled.job_id is None
    results["queued_cancellation_terminal"] = queued.pk

    run = service.enqueue(trigger="manual", requester=actor)
    assert run.newly_enqueued
    wait_for(lambda: SyncRun.objects.get(pk=run.pk).status == "succeeded")
    run.refresh_from_db()
    assert run.configuration_revision == ConfigurationService().current()
    assert run.credential_versions
    assert set(run.credential_versions) == set(run.configuration_revision.credential_names)
    assert not run.summary.startswith("Token ")
    results["managed_run_snapshot_and_execution"] = run.pk

    worker_delay(30)
    running = service.enqueue(trigger="manual", requester=actor)
    wait_for(lambda: SyncRun.objects.get(pk=running.pk).status == "running", timeout=30)
    cancelled = service.cancel(running.pk, run.requester, True)
    assert cancelled.cancellation_requested_at is not None
    wait_for(lambda: SyncRun.objects.get(pk=running.pk).status == "cancelled", timeout=30)
    running.refresh_from_db()
    assert running.summary == "Synchronization cancelled"
    assert not service.has_active_run()
    marker.unlink(missing_ok=True)
    results["running_cancellation_terminal_and_no_rollback"] = running.pk


def check_rotation(results):
    from django.core.management import call_command

    replacement = CredentialStore.generate_key()
    key_map = json.loads(os.environ["NETBOX_SYNC_ENCRYPTION_KEYS"])
    key_map["acceptance-rotation"] = replacement
    os.environ["NETBOX_SYNC_ENCRYPTION_KEYS"] = json.dumps(key_map)
    os.environ["NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY"] = "acceptance-rotation"
    store = CredentialStore()
    before = {version.uuid: store.decrypt(version) for version in SyncCredentialVersion.objects.all()}
    snapshots = list(SyncRun.objects.values_list("credential_versions", flat=True))
    call_command("netbox_sync", "rotate-credentials")
    for version in SyncCredentialVersion.objects.all():
        assert version.key_id == "acceptance-rotation"
        assert store.decrypt(version) == before[version.uuid]
    assert list(SyncRun.objects.values_list("credential_versions", flat=True)) == snapshots
    results["rotation_command_preserves_versions_values_and_snapshots"] = len(before)
    # The host runner updates and restarts both services immediately after this
    # check. Missing-key behavior is then observed in a fresh worker process.
    Path("/opt/netbox-sync-control/rotation.json").write_text(json.dumps({
        "keys": key_map, "active": "acceptance-rotation"}), encoding="utf-8")
    results["rotation_restart_required"] = True


def check_missing_key_in_fresh_process(results):
    """Run after the host rotates and restarts both disposable services."""
    from django.core.management import call_command
    from django.core.management.base import CommandError
    from io import StringIO

    assert "acceptance-primary" not in json.loads(os.environ["NETBOX_SYNC_ENCRYPTION_KEYS"])
    failure = StringIO()
    try:
        call_command("netbox_sync", "rotate-credentials", stderr=failure)
    except CommandError as exc:
        assert str(exc) == "Credential rotation failed"
        assert failure.getvalue() == ""
    else:
        raise AssertionError("Missing historical key unexpectedly rotated")
    results["fresh_process_missing_key_generic_failure"] = True


def main():
    results = {"acceptance_url": BASE, "executed_at": timezone.now().isoformat()}
    phase = os.environ.get("NETBOX_SYNC_CONTROL_CENTER_PHASE")
    if phase == "rotated":
        assert os.environ["NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY"] == "acceptance-rotation"
        assert CredentialStore().decrypt(SyncCredentialVersion.objects.latest("pk")) is not None
        results["fresh_worker_decrypts_rotated_credentials"] = True
        print(json.dumps(results))
        return
    if phase == "missing":
        check_missing_key_in_fresh_process(results)
        print(json.dumps(results))
        return
    check_routes(results)
    check_import(results)
    check_edit_activation_failure_and_retry(results)
    check_credentials_and_history(results)
    check_probes(results)
    check_run_and_cancellation(results)
    check_rotation(results)
    print(json.dumps(results, default=str))


if __name__ == "__main__":
    main()
