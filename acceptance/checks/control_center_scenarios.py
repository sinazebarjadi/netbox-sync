"""Prepare synthetic visual states in a currently selected disposable project."""
import json
import os
from pathlib import Path

from django.contrib.auth import get_user_model
from django.test import Client

from netbox_sync_plugin.configuration import ConfigurationService
from netbox_sync_plugin.models import (
    SyncConfigurationRevision, SyncConnectionTest, SyncRun,
)
from netbox_sync_plugin.services import ConnectionTestService


SCENARIO = os.environ["NETBOX_SYNC_VISUAL_SCENARIO"]
CREDENTIALS = json.loads(Path(
    "/opt/netbox-sync-runtime/credentials.json").read_text(encoding="utf-8"))


def wait_for(predicate, timeout=30):
    from time import monotonic, sleep
    deadline = monotonic() + timeout
    while monotonic() < deadline:
        if predicate():
            return True
        sleep(0.25)
    raise AssertionError("Timed out preparing disposable visual scenario")


def client():
    selected = Client(enforce_csrf_checks=True)
    assert selected.login(username=CREDENTIALS["username"], password=CREDENTIALS["password"])
    return selected


def post(selected, url, values):
    selected.get(url)
    values["csrfmiddlewaretoken"] = selected.cookies["csrftoken"].value
    return selected.post(url, values)


def prepare_invalid_revisions(actor):
    """Create disposable fixture revisions; normal views validate their POSTs."""
    current = ConfigurationService().current()
    fields = {
        "general": ("NETBOX_URL", "not a URL"),
        "collectors": ("BMC_RANGES", ["not a CIDR"]),
        "mappings": ("DEFAULT_SITE_NAME", None),
        "credentials": ("NETBOX_TOKEN", {"configured": False}),
    }
    revisions = {}
    for offset, (label, (field, value)) in enumerate(fields.items(), start=1000):
        source = f"invalid-{label}"
        revision, created = SyncConfigurationRevision.objects.get_or_create(
            source=source, defaults={
                "number": current.number + offset, "status": "pending",
                "credential_names": list(current.credential_names),
                "payload": {**current.payload, field: value},
                "created_by": actor,
            })
        if created:
            revision.credential_versions.set(current.credential_versions.all())
        revisions[label] = str(revision.uuid)
    Path("/opt/netbox-sync-control/invalid-revisions.json").write_text(
        json.dumps(revisions), encoding="utf-8")


def prepare_credential_failure(actor):
    """The actual worker resolver fails on a missing credential, without a probe."""
    if SyncConnectionTest.objects.filter(
            revision__source="visual-lock-error", status="failed").exists():
        return
    current = ConfigurationService().current()
    revision = SyncConfigurationRevision.objects.create(
        number=current.number + 2000, source="visual-lock-error", status="pending",
        credential_names=["not-a-credential-name"], payload=current.payload,
        created_by=actor)
    check = SyncConnectionTest.objects.create(
        target="netbox", addresses=[], requester=actor, revision=revision,
        credential_versions={})
    try:
        ConnectionTestService().execute(check)
    except Exception:
        # RQ's job wrapper turns terminal probe failures into JobFailed. The
        # service boundary is also compatible with the earlier job transaction.
        from netbox_sync_plugin.configuration import ActivationError
        import sys
        if not isinstance(sys.exc_info()[1], ActivationError):
            raise
    check.refresh_from_db()
    assert check.status == "failed"
    assert check.summary == "Connection check could not be completed."
    assert check.finished_at is not None


def main():
    actor = get_user_model().objects.get(username=CREDENTIALS["username"])
    if SCENARIO == "empty":
        return
    if not SyncConfigurationRevision.objects.exists():
        response = post(client(), "/plugins/netbox-sync/settings/import/", {"confirm": "yes"})
        assert response.status_code == 302
        wait_for(lambda: SyncConfigurationRevision.objects.filter(status="active").exists())
    if SCENARIO == "pending":
        if SyncConfigurationRevision.objects.filter(status="pending").exists():
            return
        current = ConfigurationService().current()
        pending = ConfigurationService().save(
            {**current.payload, "schedule_enabled": not current.payload["schedule_enabled"]},
            actor, current)
        assert pending.status == "pending"
        return
    if SCENARIO == "error":
        prepare_invalid_revisions(actor)
        prepare_credential_failure(actor)
        wait_for(lambda: not ConnectionTestService().sync_service.has_active_run())
        return
    if SCENARIO == "configured":
        return
    if SCENARIO == "cancelled":
        from netbox_sync_plugin.services import SyncService
        wait_for(lambda: not SyncService().has_active_run())
        selected_run = SyncRun.objects.filter(
            status="cancelled", finished_at__isnull=False).order_by("-finished_at", "-pk").first()
        if selected_run is None:
            service = SyncService()
            run = service.enqueue(trigger="manual", requester=actor)
            selected_run = service.cancel(run.pk, actor, True)
        assert selected_run.status == "cancelled" and selected_run.finished_at is not None
        Path("/opt/netbox-sync-control/cancelled-run.json").write_text(
            json.dumps({"id": selected_run.pk}), encoding="utf-8")
        return
    raise AssertionError("Unknown disposable visual scenario")


if __name__ == "__main__":
    main()
