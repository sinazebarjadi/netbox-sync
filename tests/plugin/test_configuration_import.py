"""Explicit one-time synchronizer environment import is sanitized."""
import json
import os
import uuid

import pytest
from django.contrib.auth import get_user_model
from django.db import connection

from netbox_sync_plugin.configuration import (
    ConfigurationService, ConfigurationValidationError, environment_import_guidance,
)
from netbox_sync_plugin.credentials import CredentialStore
from netbox_sync_plugin.models import (
    SyncConfigurationActivation, SyncConfigurationEvent, SyncConfigurationRevision,
    SyncConfigurationState, SyncConnectionTest, SyncCredential, SyncCredentialVersion,
    SyncFamilyResult, SyncIssue, SyncRun, SyncState,
)
from tests.plugin.test_configuration import (
    SuccessfulReconciliation, activate_initial, configuration_tables, stored_credential, values,
)


@pytest.fixture(autouse=True)
def encryption_keys(monkeypatch):
    monkeypatch.setenv("NETBOX_SYNC_ENCRYPTION_KEYS", json.dumps({"test": CredentialStore.generate_key()}))
    monkeypatch.setenv("NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY", "test")


def synthetic():
    return uuid.uuid4().hex


def test_import_preview_and_transaction_never_expose_values():
    token = synthetic()
    environ = {
        "NETBOX_URL": "https://netbox.test", "NETBOX_TOKEN": token,
        "BMC_RANGES": "", "STORAGE_RANGES": "", "SAN_RANGES": "",
        "include_assetexplorer": "false", "MCP_TOKEN": synthetic(), "DATABASE_URL": synthetic(),
        "REDIS_HOST": synthetic(), "NETBOX_SYNC_ENCRYPTION_KEYS": synthetic(),
        "UNRELATED_SETTING": synthetic(),
    }
    excluded = [value for name, value in environ.items() if name in {
        "NETBOX_TOKEN", "MCP_TOKEN", "DATABASE_URL", "REDIS_HOST",
        "NETBOX_SYNC_ENCRYPTION_KEYS", "UNRELATED_SETTING"}]
    service = ConfigurationService(sync_service=SuccessfulReconciliation())
    preview = service.import_preview(environ)
    assert preview[0] == {"name": "AE_API_KEY", "category": "AssetExplorer", "configured": False}
    assert {entry["name"] for entry in preview}.isdisjoint({
        "MCP_TOKEN", "DATABASE_URL", "REDIS_HOST", "NETBOX_SYNC_ENCRYPTION_KEYS", "UNRELATED_SETTING"})
    assert next(entry for entry in preview if entry["name"] == "NETBOX_TOKEN")["configured"] is True
    assert not any(value in repr(preview) for value in excluded)
    revision = service.environment_import(None, environ)
    revision.refresh_from_db()
    stored_fields = " ".join(str(value) for model in (
        SyncConfigurationRevision, SyncConfigurationEvent, SyncConfigurationActivation,
        SyncCredential, SyncCredentialVersion)
        for row in model.objects.all() for field in row._meta.fields
        for value in [getattr(row, field.attname)] if isinstance(value, str))
    assert not any(value in stored_fields for value in excluded)
    assert revision.source == "import" and revision.status == "pending"
    assert revision.payload["NETBOX_TOKEN"] == {"configured": True}
    assert revision.credential_names == ["NETBOX_TOKEN"]
    assert revision.credential_versions.get().credential.name == "NETBOX_TOKEN"
    assert service.current() is None
    ConfigurationService(sync_service=service.sync_service, worker=True).activate(revision)
    assert service.current() == revision
    assert environment_import_guidance() == (
        "Run the explicit import in the process whose deployment provides the intended "
        "legacy synchronizer environment. Web and worker environments may differ.")


def test_empty_environment_creates_no_revision_or_credentials():
    service = ConfigurationService()
    from netbox_sync_plugin.config_schema import PUBLIC_SPECS
    empty = {name: "" for name, spec in PUBLIC_SPECS.items()
             if spec.kind in ("cidr-list", "site-map", "ip-map", "ha-map", "power-map")}
    assert not any(entry["configured"] for entry in service.import_preview(empty)
                   if entry["name"] in {"NETBOX_TOKEN", "AE_API_KEY"})
    empty.update({"include_assetexplorer": "false", "NETBOX_URL": None})
    with pytest.raises(ConfigurationValidationError) as failure:
        service.environment_import(None, empty)
    assert failure.value.errors["NETBOX_URL"] == ["Enter a valid value for this setting."]
    assert failure.value.errors["NETBOX_TOKEN"] == ["This credential is required."]
    assert failure.value.message == "Import validation failed: NETBOX_TOKEN, NETBOX_URL"
    assert SyncConfigurationRevision.objects.count() == 0
    assert SyncCredentialVersion.objects.count() == 0
    assert not SyncConfigurationEvent.objects.exclude(kind="import_failed").exists()


def test_invalid_required_credential_is_refused_without_echo():
    token = synthetic()
    service = ConfigurationService()
    with pytest.raises(ConfigurationValidationError) as failure:
        service.environment_import(None, {
            "NETBOX_URL": "invalid-" + token, "NETBOX_TOKEN": token,
            "BMC_RANGES": "", "STORAGE_RANGES": "", "SAN_RANGES": ""})
    assert token not in str(failure.value)
    assert "NETBOX_URL, NETBOX_TOKEN" not in str(failure.value)
    event = SyncConfigurationEvent.objects.get()
    assert event.message == "Import validation failed: NETBOX_URL"
    assert SyncCredentialVersion.objects.count() == 0


def test_import_is_refused_once_any_revision_exists(stored_credential):
    revision = activate_initial()
    environ = dict(os.environ, NETBOX_URL="https://netbox.test", NETBOX_TOKEN=synthetic())
    service = ConfigurationService()
    with pytest.raises(ConfigurationValidationError, match=r"^Environment import is available only before the first managed revision\.$"):
        service.environment_import(None, environ)
    assert SyncConfigurationRevision.objects.get() == revision


def test_import_credential_failure_has_fixed_audit_and_no_revision():
    token = synthetic()
    store = CredentialStore()
    original = CredentialStore.replace
    captured = []
    def fail_after_capture(self, name, value, actor):
        captured.append((name, value))
        raise RuntimeError("exception containing " + value)
    CredentialStore.replace = fail_after_capture
    try:
        with pytest.raises(ConfigurationValidationError, match=r"^Environment import could not store credentials\.$"):
            ConfigurationService().environment_import(None, {
                "NETBOX_URL": "https://netbox.test", "NETBOX_TOKEN": token,
                "BMC_RANGES": "", "STORAGE_RANGES": "", "SAN_RANGES": ""})
    finally:
        CredentialStore.replace = original
    assert captured == [("NETBOX_TOKEN", token)]
    assert SyncConfigurationRevision.objects.count() == 0
    assert SyncCredential.objects.count() == 0
    assert SyncConfigurationEvent.objects.get().message == "Import credential storage failed"
