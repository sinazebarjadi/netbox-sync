"""Native superuser views, CSRF, credential writes and redacted history."""
import json
from pathlib import Path
import uuid

import pytest
from django.test import Client
from django.urls import reverse

from netbox_sync_plugin.configuration import ConfigurationValidationError
from netbox_sync_plugin.credentials import CredentialStore
from netbox_sync_plugin.models import (
    SyncConfigurationRevision, SyncConfigurationState, SyncCredential, SyncCredentialVersion,
)
from tests.plugin.configuration_test_support import (
    db_fixture as db, django_user_model_fixture as django_user_model,
    session_table, settings_fixture as native_urlconf,
)
from tests.plugin.test_configuration import (
    SuccessfulReconciliation, activate_initial, configuration_tables, stored_credential, values,
)


pytestmark = pytest.mark.usefixtures("configuration_tables", "native_urlconf", "session_table")
ROOT = Path(__file__).resolve().parents[2]


def url(name, revision_uuid=None):
    args = (revision_uuid,) if revision_uuid is not None else None
    return reverse("plugins:netbox_sync_plugin:" + name, args=args)


@pytest.fixture
def admin_client(db, django_user_model):
    user = django_user_model.objects.create_superuser(username="native-admin", password="test-password")
    client = Client(enforce_csrf_checks=True)
    client.force_login(user)
    client.user = user
    return client


@pytest.fixture
def encryption_keys(monkeypatch):
    monkeypatch.setenv("NETBOX_SYNC_ENCRYPTION_KEYS", json.dumps({"test": CredentialStore.generate_key()}))
    monkeypatch.setenv("NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY", "test")


def csrf(client, target):
    response = client.get(target)
    if response.status_code == 405:
        response = client.get(url("configuration_history"))
    assert response.status_code == 200
    assert "csrftoken" in response.cookies
    return response.cookies["csrftoken"].value


def post(client, target, data):
    token = csrf(client, target)
    return client.post(target, {**data, "csrfmiddlewaretoken": token})


def general_data(**overrides):
    data = {
        "NETBOX_URL": "https://netbox.test", "schedule_enabled": "false",
        "interval_minutes": "1440", "worker_timeout": "86400", "retention_runs": "90",
        "max_issues_per_run": "500", "issue_message_max_length": "500",
        "STORAGE_AUTH_HASH": "sha256", "SCAN_WORKERS": "20", "OFFLINE_THRESHOLD": "2",
        "LOG_LEVEL": "INFO", "POWER_FEED_MAX_UTIL": "80", "POWER_DEFAULT_WATTS": "100",
    }
    data.update(overrides)
    return data


def test_form_post_invalid_valid_stale(admin_client, encryption_keys, monkeypatch):
    from netbox_sync_plugin import configuration_views
    CredentialStore().replace("NETBOX_TOKEN", uuid.uuid4().hex, admin_client.user)
    monkeypatch.setattr(configuration_views, "queue_activation", lambda pk: None)
    target = url("general_settings")
    rejected = Client(enforce_csrf_checks=True)
    rejected.force_login(admin_client.user)
    assert rejected.post(target, general_data(interval_minutes="0")).status_code == 403
    token = csrf(admin_client, target)
    response = admin_client.post(target, general_data(interval_minutes="0", csrfmiddlewaretoken=token))
    assert response.status_code == 200
    assert "interval_minutes" in response.context_data["form"].errors
    assert SyncConfigurationRevision.objects.count() == 0
    response = post(admin_client, target, general_data())
    assert response.status_code == 302, getattr(response, "context_data", {}).get("form", {}).errors
    selected = SyncConfigurationRevision.objects.get()
    assert selected.status == "pending"
    response = post(admin_client, target, general_data(LOG_LEVEL="DEBUG", base_revision_id=uuid.uuid4()))
    assert response.status_code == 200
    assert "changed" in response.content.decode().lower()
    assert SyncConfigurationRevision.objects.count() == 1


def test_csrf_cookie_allows_valid_configuration_post(admin_client, monkeypatch):
    from netbox_sync_plugin import configuration_views
    monkeypatch.setattr(configuration_views, "queue_activation", lambda pk: None)
    target = url("general_settings")
    token = csrf(admin_client, target)
    response = admin_client.post(target, general_data(interval_minutes="0", csrfmiddlewaretoken=token))
    assert response.status_code == 200
    assert response.context_data["form"].errors["interval_minutes"]


def test_native_configuration_requests_do_not_initialize_sync_or_socket_probes(
        admin_client, monkeypatch):
    from netbox_sync_plugin import configuration_views

    def forbidden(*args, **kwargs):
        raise AssertionError("The web process attempted discovery or connectivity work.")

    from netbox_sync_plugin import configuration
    monkeypatch.setattr(configuration.SyncService, "__init__", forbidden)
    monkeypatch.setattr(configuration_views.CredentialStore, "decrypt", forbidden)
    monkeypatch.setattr("socket.create_connection", forbidden)
    target = url("general_settings")
    token = csrf(admin_client, target)
    response = admin_client.post(target, general_data(
        interval_minutes="0", csrfmiddlewaretoken=token))
    assert response.status_code == 200
    assert "interval_minutes" in response.context_data["form"].errors
    assert SyncConfigurationRevision.objects.count() == 0


def test_credentials_post_blank_retains_and_new_value_creates_version(admin_client, encryption_keys):
    target = url("credentials")
    token = csrf(admin_client, target)
    secret = uuid.uuid4().hex
    response = admin_client.post(target, {
        "NETBOX_TOKEN": secret, "confirm": "yes", "csrfmiddlewaretoken": token})
    assert response.status_code == 302, getattr(response, "context_data", {}).get("form", {}).errors
    assert SyncConfigurationRevision.objects.count() == 0
    first = SyncCredentialVersion.objects.get()
    assert first.credential.name == "NETBOX_TOKEN"
    token = csrf(admin_client, target)
    response = admin_client.post(target, {"NETBOX_TOKEN": "", "confirm": "yes", "csrfmiddlewaretoken": token})
    assert response.status_code == 302, getattr(response, "context_data", {}).get("form", {}).errors
    assert SyncCredentialVersion.objects.count() == 1
    assert SyncCredential.objects.get(name="NETBOX_TOKEN").current_version == first
    assert SyncConfigurationRevision.objects.count() == 0
    response = post(admin_client, target, {"NETBOX_TOKEN": uuid.uuid4().hex, "confirm": "no"})
    assert response.status_code == 200 and SyncCredentialVersion.objects.count() == 1


def test_import_preview_table_has_responsive_scrolling_container():
    template = (ROOT / "netbox_sync_plugin" / "templates" / "netbox_sync_plugin" /
                "configuration_confirm.html").read_text(encoding="utf-8")
    stylesheet = (ROOT / "netbox_sync_plugin" / "static" / "netbox_sync_plugin" /
                  "control-center.css").read_text(encoding="utf-8")
    assert '<div class="control-center-preview" role="region" tabindex="0"' in template
    assert 'aria-label="Configuration preview"' in template
    assert ".control-center-preview" in stylesheet
    assert "overflow-x: auto" in stylesheet
    assert "max-width: 100%" in stylesheet
    assert ".control-center-preview { min-width: 0; max-width: 100%; overflow-x: auto; }" in stylesheet
    assert "min-width: 0;" in stylesheet.split(".control-center {", 1)[1].split("}", 1)[0]


def test_import_preview_and_post_confirmed(admin_client, encryption_keys, monkeypatch):
    from netbox_sync_plugin import configuration_views
    monkeypatch.setattr(configuration_views, "queue_activation", lambda pk: None)
    target = url("import_configuration")
    secret = uuid.uuid4().hex
    monkeypatch.setenv("NETBOX_URL", "https://netbox.test")
    monkeypatch.setenv("NETBOX_TOKEN", secret)
    monkeypatch.setenv("BMC_RANGES", "")
    monkeypatch.setenv("STORAGE_RANGES", "")
    monkeypatch.setenv("SAN_RANGES", "")
    monkeypatch.setenv("include_assetexplorer", "false")
    response = admin_client.get(target)
    assert response.status_code == 200 and secret not in response.content.decode()
    assert "NETBOX_TOKEN" in response.content.decode()
    response = post(admin_client, target, {"confirm": "yes"})
    assert response.status_code == 302
    revision = SyncConfigurationRevision.objects.get()
    assert revision.source == "import" and revision.status == "pending"
    assert secret not in revision.payload.values()
    token = admin_client.get(url("configuration_history")).cookies["csrftoken"].value
    assert admin_client.get(target).status_code == 404
    assert admin_client.post(target, {"confirm": "yes", "csrfmiddlewaretoken": token}).status_code == 404


def test_history_public_diff_and_clone(admin_client, stored_credential, monkeypatch):
    from netbox_sync_plugin import configuration_views
    monkeypatch.setattr(configuration_views, "queue_activation", lambda pk: None)
    current = activate_initial()
    old = current
    service = configuration_views.ConfigurationService()
    second = service.save(values(LOG_LEVEL="DEBUG"), admin_client.user, current)
    try:
        third = service.save(values(LOG_LEVEL="WARN"), admin_client.user, second)
    except ConfigurationValidationError as exc:
        raise AssertionError(exc.errors) from None
    response = admin_client.get(url("configuration_history"))
    body = response.content.decode()
    assert response.status_code == 200 and "LOG_LEVEL" in body
    assert "ciphertext" not in body and "configured" in body
    target = url("clone_revision", old.uuid)
    assert admin_client.get(target).status_code == 405
    response = post(admin_client, target, {"confirm": "yes"})
    assert response.status_code == 302
    clone = SyncConfigurationRevision.objects.get(source="clone")
    assert clone.pk != old.pk and clone.source == "clone"
    assert SyncConfigurationState.objects.get().current_revision == clone


def test_credentials_replacement_on_pending_revision_retains_other_secrets(
        admin_client, encryption_keys, monkeypatch):
    from netbox_sync_plugin import configuration_views
    monkeypatch.setattr(configuration_views, "queue_activation", lambda pk: None)
    service = configuration_views.ConfigurationService()
    store = CredentialStore()
    for name in ("NETBOX_TOKEN", "REDFISH_USER", "REDFISH_PASS"):
        store.replace(name, "synthetic-" + name, admin_client.user)
    first = service.save(values(REDFISH_USER="first-user", REDFISH_PASS="first-pass",
                                BMC_RANGES=["192.0.2.1/32"]), admin_client.user, None)
    target = url("credentials")
    response = post(admin_client, target, {
        "NETBOX_TOKEN": uuid.uuid4().hex, "confirm": "yes",
        "base_revision_id": str(first.uuid)})
    assert response.status_code == 302, getattr(response, "context_data", {}).get("form", {}).errors
    latest = SyncConfigurationRevision.objects.order_by("number").last()
    assert latest == first
    assert latest.payload["REDFISH_USER"] == {"configured": True}
    assert latest.credential_versions.filter(credential__name="REDFISH_USER").exists()


def test_legacy_replacement_then_changed_save_uses_new_version(
        admin_client, encryption_keys, monkeypatch):
    from netbox_sync_plugin import configuration_views
    from netbox_sync_plugin.configuration import ConfigurationService
    from netbox_sync_plugin.models import SyncRun
    monkeypatch.setattr(configuration_views, "queue_activation", lambda pk: None)
    CredentialStore().replace("NETBOX_TOKEN", "old-token", admin_client.user)
    current = activate_initial()
    response = post(admin_client, url("credentials"), {
        "NETBOX_TOKEN": "new-token", "confirm": "yes", "base_revision_id": str(current.uuid)})
    assert response.status_code == 302
    response = post(admin_client, url("general_settings"), general_data(
        LOG_LEVEL="DEBUG", base_revision_id=str(current.uuid)))
    assert response.status_code == 302
    latest = SyncConfigurationRevision.objects.latest("number")
    run = SyncRun.objects.create(trigger="manual", configuration_revision=latest)
    environment, _ = ConfigurationService().selected_for_run(run)
    assert environment["NETBOX_TOKEN"] == "new-token"
    old_run = SyncRun.objects.create(trigger="manual", configuration_revision=current)
    old_environment, _ = ConfigurationService().selected_for_run(old_run)
    assert old_environment["NETBOX_TOKEN"] == "old-token"


def test_credential_replacement_keeps_active_revision_version_snapshot(
        admin_client, encryption_keys, monkeypatch):
    from netbox_sync_plugin import configuration_views
    monkeypatch.setattr(configuration_views, "queue_activation", lambda pk: None)
    CredentialStore().replace("NETBOX_TOKEN", uuid.uuid4().hex, admin_client.user)
    current = activate_initial()
    original_version = current.credential_versions.get(credential__name="NETBOX_TOKEN")
    response = post(admin_client, url("credentials"), {
        "NETBOX_TOKEN": uuid.uuid4().hex, "confirm": "yes",
        "base_revision_id": str(current.uuid)})
    assert response.status_code == 302
    assert SyncConfigurationRevision.objects.get() == current
    assert current.credential_versions.get(credential__name="NETBOX_TOKEN") == original_version
    assert SyncCredential.objects.get(name="NETBOX_TOKEN").current_version != original_version


def test_clone_unchanged_revision_creates_distinct_clone(admin_client, stored_credential, monkeypatch):
    from netbox_sync_plugin import configuration_views
    monkeypatch.setattr(configuration_views, "queue_activation", lambda pk: None)
    current = activate_initial()
    response = post(admin_client, url("clone_revision", current.uuid), {"confirm": "yes"})
    assert response.status_code == 302
    clone = SyncConfigurationRevision.objects.get(source="clone")
    assert clone.pk != current.pk and clone.payload == current.payload
    assert clone.credential_versions.count() == current.credential_versions.count()


def test_retry_uses_post_commit_worker_dispatch(admin_client, stored_credential, monkeypatch):
    from netbox_sync_plugin import configuration_views
    dispatched = []
    monkeypatch.setattr(configuration_views, "queue_activation", dispatched.append)
    pending = configuration_views.ConfigurationService().save(values(), admin_client.user, None)
    activation = pending.activations.get()
    target = url("retry_activation", pending.uuid)
    response = post(admin_client, target, {"confirm": "yes"})
    assert response.status_code == 302
    assert dispatched == [pending.activations.order_by("pk").last().pk]
    assert pending.activations.count() == 2
    assert dispatched != [activation.pk]
