"""Reusable configuration objects compile without changing worker semantics."""
import json
import uuid

import pytest
from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.db import connection
from django.db.models import ProtectedError

from netbox_sync_plugin.config_schema import PUBLIC_SPECS
from netbox_sync_plugin.configuration import ConfigurationService
from netbox_sync_plugin.credentials import CredentialStore
from netbox_sync_plugin.models import (
    SyncCollectorProfile, SyncConfigurationRevision, SyncConfigurationState, SyncCredential,
    SyncCredentialVersion, SyncMapping, SyncRun,
)
from tests.plugin.configuration_test_support import db_fixture as db
from tests.plugin.test_configuration import (
    SuccessfulReconciliation, activate_initial, configuration_tables, stored_credential, values,
)


@pytest.fixture(autouse=True)
def encryption(monkeypatch):
    monkeypatch.setenv("NETBOX_SYNC_ENCRYPTION_KEYS", json.dumps({"test": CredentialStore.generate_key()}))
    monkeypatch.setenv("NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY", "test")


@pytest.fixture
def actor():
    return get_user_model().objects.create(username="catalog-operator")



@pytest.mark.usefixtures("db")
def test_credentials_are_typed_reusable_and_protected(actor):
    store = CredentialStore()
    credential = store.replace_parts(
        "Server administrators", "username_password",
        {"username": "synthetic-user", "password": "synthetic-password"}, actor)
    api = store.replace_parts("NetBox API", "api_token", {"value": "synthetic-token"}, actor)
    profile = SyncCollectorProfile.objects.create(
        name="Production servers", family="redfish", enabled=True, credential=credential,
        addresses=["192.0.2.1/32"], primary_port=443)
    with pytest.raises(ProtectedError):
        credential.delete()
    with pytest.raises(ValidationError, match="compatible"):
        SyncCollectorProfile(name="Wrong credential", family="redfish", credential=api).full_clean()
    with pytest.raises(ValidationError, match="IPv4"):
        SyncCollectorProfile(name="Invalid addresses", family="redfish", credential=credential,
                             addresses=["2001:db8::1/128"]).full_clean()
    assert store.decrypt_parts(credential.current_version) == {
        "username": "synthetic-user", "password": "synthetic-password"}
    assert store.decrypt_parts(api.current_version) == {"value": "synthetic-token"}
    assert profile.credential.name == "Server administrators"
    assert "synthetic-password" not in repr(credential)


@pytest.mark.usefixtures("db")
def test_independent_collectors_and_typed_mappings_compile(actor):
    store = CredentialStore()
    CredentialStore().replace_parts("NetBox API", "api_token", {"value": "synthetic-token"}, actor)
    credential = store.replace_parts(
        "Network read-only", "username_password", {"username": "reader", "password": "secret"}, actor)
    for name, addresses in (("Core", ["10.0.0.0/30"]), ("Lab", ["10.0.1.1/32"])):
        SyncCollectorProfile.objects.create(name=name, family="cisco", credential=credential,
                                           addresses=addresses, primary_port=22)
    for args in (
        ("site_keyword", "London keyword", "london", "London", ""),
        ("site_network", "Servers", "10.0.0.0/24", "London", ""),
        ("ha_group", "Wireless pair", "192.0.2.10", "192.0.2.11", "192.0.2.12"),
        ("power_override", "DL380", "dl380", "450", ""),
        ("default_role", "DEFAULT_ROLE_NAME", "DEFAULT_ROLE_NAME", "Compute", ""),
    ):
        SyncMapping.objects.create(kind=args[0], name=args[1], key=args[2], value=args[3],
                                   secondary_value=args[4])
    from netbox_sync_plugin.catalog import CatalogService
    values = CatalogService.catalog_values()
    assert values["CISCO_RANGES"] == ["10.0.0.0/30", "10.0.1.1/32"]
    assert values["SITE_KEYWORD_MAP"] == [["london", "London"]]
    assert values["SITE_IP_MAP"] == [["10.0.0.0/24", "London"]]
    assert values["RUCKUS_HA_MAP"] == [["192.0.2.10", "192.0.2.11", "192.0.2.12"]]
    assert values["POWER_DEFAULT_WATTS_JSON"] == {"dl380": 450}
    assert values["DEFAULT_ROLE_NAME"] == "Compute"
    references = CatalogService.secret_references()
    assert references["CISCO_USER"] == str(credential.current_version.uuid)
    assert references["CISCO_PASS"] == str(credential.current_version.uuid)


@pytest.mark.usefixtures("db")
def test_catalog_revision_pins_exact_combined_credentials(actor, monkeypatch):
    store = CredentialStore()
    netbox = store.replace_parts("NetBox API", "api_token", {"value": "one"}, actor)
    credential = store.replace_parts("Servers", "username_password",
                                   {"username": "initial", "password": "initial-pass"}, actor)
    SyncCollectorProfile.objects.create(name="Site", family="redfish", credential=credential,
                                       addresses=["192.0.2.10/32"], primary_port=443)
    catalog_state = SyncConfigurationState.objects.get_or_create(key="default")[0]
    from netbox_sync_plugin.models import SyncState
    SyncState.objects.get_or_create(key="default")
    legacy_netbox = store.replace("NETBOX_TOKEN", "one", actor)
    from tests.plugin.test_configuration import activate_initial
    initial_netbox = activate_initial()
    catalog_state.current_revision = initial_netbox
    catalog_state.netbox_credential = netbox
    catalog_state.save(update_fields=("netbox_credential",))
    from netbox_sync_plugin.catalog import CatalogService
    service = CatalogService()
    first = service.save_revision(actor)
    service.activate = lambda *args: None
    ConfigurationService().activate = lambda *args: None
    # Non-scheduling changes apply immediately under the legacy revision service.
    from netbox_sync_plugin import configuration_views
    monkeypatch.setattr(configuration_views, "queue_activation", lambda pk: None)
    first = service.save_revision(actor)
    run = SyncRun.objects.create(trigger="manual", configuration_revision=first)
    env, _ = ConfigurationService().selected_for_run(run)
    assert (env["REDFISH_USER"], env["REDFISH_PASS"], env["NETBOX_TOKEN"]) == (
        "initial", "initial-pass", "one")
    updated = store.replace_parts("Servers", "username_password",
                                {"username": "next", "password": "next-pass"}, actor)
    assert updated.uuid != credential.current_version.uuid
    # Historical run keeps its original secret versions after rotation.
    run.refresh_from_db()
    old, _ = ConfigurationService().selected_for_run(run)
    assert old["REDFISH_USER"] == "initial"
    second = service.save_revision(actor, base_revision=first)
    newer = SyncRun.objects.create(trigger="manual", configuration_revision=second)
    new, _ = ConfigurationService().selected_for_run(newer)
    assert new["REDFISH_USER"] == "next"
    assert second.secret_versions["REDFISH_USER"] != first.secret_versions["REDFISH_USER"]
    assert "secret" not in json.dumps(second.catalog_payload)


@pytest.mark.usefixtures("db", "stored_credential")
def test_catalog_save_preserves_legacy_general_credential_snapshot(actor, monkeypatch):
    from netbox_sync_plugin.catalog import CatalogService
    legacy = SyncCredential.objects.get(name="NETBOX_TOKEN").current_version
    initial = activate_initial()
    monkeypatch.setenv("NETBOX_SYNC_ENCRYPTION_KEYS", json.dumps({"test": CredentialStore.generate_key()}))
    monkeypatch.setenv("NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY", "test")
    credential = CredentialStore().replace_parts(
        "Network readers", "username_password", {"username": "reader", "password": "secret"}, actor)
    SyncCollectorProfile.objects.create(name="Core", family="cisco", credential=credential,
                                       addresses=["192.0.2.1/32"], primary_port=22)
    revision = CatalogService().save_revision(actor, initial)
    assert revision.secret_versions["NETBOX_TOKEN"] == str(legacy.uuid)
    assert revision.secret_versions["CISCO_USER"] == str(credential.current_version.uuid)
    assert revision.secret_versions["CISCO_PASS"] == str(credential.current_version.uuid)


@pytest.mark.usefixtures("db", "stored_credential")
def test_catalog_save_keeps_raw_legacy_secrets_not_replaced_by_profiles(actor, monkeypatch):
    from netbox_sync_plugin.catalog import CatalogService
    monkeypatch.setenv("NETBOX_SYNC_ENCRYPTION_KEYS", json.dumps({"test": CredentialStore.generate_key()}))
    monkeypatch.setenv("NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY", "test")
    legacy_storage = SyncCredential.objects.create(name="STORAGE_USER")
    legacy_storage.current_version = SyncCredentialVersion.objects.create(
        credential=legacy_storage, key_id="test", ciphertext="raw-user")
    legacy_storage.save(update_fields=("current_version",))
    storage_pass = SyncCredential.objects.create(name="STORAGE_PASS")
    storage_pass.current_version = SyncCredentialVersion.objects.create(
        credential=storage_pass, key_id="test", ciphertext="raw-pass")
    storage_pass.save(update_fields=("current_version",))
    initial = activate_initial(STORAGE_RANGES=["192.0.2.20/32"], STORAGE_USER=True,
                               STORAGE_PASS=True)
    initial.credential_versions.add(SyncCredential.objects.get(name="NETBOX_TOKEN").current_version)
    credential = CredentialStore().replace_parts(
        "Reader", "username_password", {"username": "reader", "password": "secret"}, actor)
    profile = SyncCollectorProfile.objects.create(
        name="Temporary", family="redfish", credential=credential,
        addresses=["192.0.2.1/32"], primary_port=443)
    first = CatalogService().save_revision(actor, initial)
    profile.delete()
    revision = CatalogService().save_revision(actor, first)
    assert revision.secret_versions["STORAGE_USER"] == str(legacy_storage.current_version.uuid)
    assert revision.secret_versions["STORAGE_PASS"] == str(storage_pass.current_version.uuid)
    assert revision.payload["REDFISH_USER"] == {"configured": False}
    assert revision.payload["STORAGE_USER"] == {"configured": True}


@pytest.mark.usefixtures("db", "stored_credential")
def test_catalog_save_preserves_legacy_assetexplorer_pair(actor, monkeypatch):
    from netbox_sync_plugin.catalog import CatalogService
    monkeypatch.setenv("NETBOX_SYNC_ENCRYPTION_KEYS", json.dumps({"test": CredentialStore.generate_key()}))
    monkeypatch.setenv("NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY", "test")
    api_key = CredentialStore().replace("AE_API_KEY", "legacy-key", actor)
    initial = activate_initial(AE_URL="https://assetexplorer.test", AE_API_KEY=True)
    initial.credential_versions.add(api_key)
    revision = CatalogService().save_revision(actor, initial)
    assert revision.payload["AE_API_KEY"] == {"configured": True}
    assert revision.payload["AE_URL"] == "https://assetexplorer.test"
    assert revision.secret_versions["AE_API_KEY"] == str(api_key.uuid)


@pytest.mark.usefixtures("db")
def test_reusable_credentials_keep_uuid_during_encryption_key_rotation(actor, monkeypatch):
    old_key = CredentialStore.generate_key()
    new_key = CredentialStore.generate_key()
    monkeypatch.setenv("NETBOX_SYNC_ENCRYPTION_KEYS", json.dumps({"old": old_key, "new": new_key}))
    monkeypatch.setenv("NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY", "old")
    credential = CredentialStore().replace_parts(
        "Reusable reader", "username_password", {"username": "reader", "password": "secret"}, actor)
    version_uuid = credential.current_version.uuid
    monkeypatch.setenv("NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY", "new")
    assert CredentialStore().rotate() == 1
    credential.current_version.refresh_from_db()
    assert credential.current_version.uuid == version_uuid
    assert credential.current_version.key_id == "new"
    assert CredentialStore().decrypt_parts(credential.current_version) == {
        "username": "reader", "password": "secret"}


@pytest.mark.usefixtures("db", "stored_credential")
def test_disabled_default_role_restores_schema_default(actor):
    from netbox_sync_plugin.catalog import CatalogService
    initial = activate_initial(DEFAULT_ROLE_NAME="Legacy role")
    mapping = SyncMapping.objects.create(
        kind="default_role", name="Default device role", key="DEFAULT_ROLE_NAME", value="Compute")
    first = CatalogService().save_revision(actor, initial)
    assert first.payload["DEFAULT_ROLE_NAME"] == "Compute"
    mapping.enabled = False
    mapping.save()
    revision = CatalogService().save_revision(actor, first)
    assert revision.payload["DEFAULT_ROLE_NAME"] == PUBLIC_SPECS["DEFAULT_ROLE_NAME"].default
    mapping.enabled = True
    mapping.save()
    enabled = CatalogService().save_revision(actor, revision)
    mapping.delete()
    deleted = CatalogService().save_revision(actor, enabled)
    assert deleted.payload["DEFAULT_ROLE_NAME"] == PUBLIC_SPECS["DEFAULT_ROLE_NAME"].default


@pytest.mark.usefixtures("db")
def test_mapping_validation_rejects_bad_watts_and_unknown_role(actor):
    with pytest.raises(ValidationError):
        SyncMapping(kind="power_override", name="invalid", key="x", value="-1").full_clean()
    with pytest.raises(ValidationError):
        SyncMapping(kind="default_role", name="invalid", key="INVENTED_ROLE", value="Server").full_clean()


@pytest.mark.usefixtures("db")
def test_catalog_projection_uses_historical_snapshot_without_rotating_credentials(actor):
    from netbox_sync_plugin.catalog import CatalogService
    CredentialStore().replace("NETBOX_TOKEN", "legacy-token", actor)
    initial = activate_initial()
    credential = CredentialStore().replace_parts(
        "Reader", "username_password", {"username": "old-user", "password": "old-pass"}, actor)
    profile = SyncCollectorProfile.objects.create(
        name="Original", family="cisco", credential=credential,
        addresses=["192.0.2.1/32"], primary_port=22)
    first = CatalogService().save_revision(actor, initial)
    profile.name = "Renamed"
    profile.addresses = ["198.51.100.1/32"]
    profile.save()
    restored = CatalogService.candidate_values(first.catalog_payload)
    assert restored["CISCO_RANGES"] == ["192.0.2.1/32"]
    assert restored["CISCO_USER"] is True
    assert restored["CISCO_PASS"] is True
    assert first.secret_versions["CISCO_USER"] == str(credential.current_version.uuid)


@pytest.mark.usefixtures("db")
def test_legacy_revision_run_and_clone_keep_original_version_after_rotation(actor, monkeypatch):
    monkeypatch.setenv("NETBOX_SYNC_ENCRYPTION_KEYS", json.dumps({"test": CredentialStore.generate_key()}))
    monkeypatch.setenv("NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY", "test")
    store = CredentialStore()
    original = store.replace("NETBOX_TOKEN", "old-token", actor)
    service = ConfigurationService(sync_service=SuccessfulReconciliation())
    initial = activate_initial(service)
    pending = service.save(values(schedule_enabled=True), actor, initial)
    store.replace("NETBOX_TOKEN", "new-token", actor)
    retry = service.retry_activation(pending, actor)
    assert retry.revision == pending
    pending_run = SyncRun.objects.create(trigger="manual", configuration_revision=pending)
    pending_environment, _ = ConfigurationService().selected_for_run(pending_run)
    assert pending_environment["NETBOX_TOKEN"] == "old-token"
    run = SyncRun.objects.create(trigger="manual", configuration_revision=initial)
    environment, _ = ConfigurationService().selected_for_run(run)
    assert environment["NETBOX_TOKEN"] == "old-token"
    clone = ConfigurationService().save(
        initial.payload, actor, initial, source="clone",
        secret_versions=ConfigurationService.version_references(initial))
    clone_run = SyncRun.objects.create(trigger="manual", configuration_revision=clone)
    cloned_environment, _ = ConfigurationService().selected_for_run(clone_run)
    assert cloned_environment["NETBOX_TOKEN"] == "old-token"
    assert clone.secret_versions["NETBOX_TOKEN"] == str(original.uuid)


@pytest.mark.usefixtures("db")
def test_enabled_family_profiles_allow_independent_credentials_and_ports(actor):
    store = CredentialStore()
    first_credential = store.replace_parts(
        "First", "username_password", {"username": "one", "password": "one"}, actor)
    second_credential = store.replace_parts(
        "Second", "username_password", {"username": "two", "password": "two"}, actor)
    SyncCollectorProfile.objects.create(
        name="Core", family="cisco", credential=first_credential,
        addresses=["192.0.2.1/32"], primary_port=22)
    different = SyncCollectorProfile(
        name="Lab", family="cisco", credential=second_credential,
        addresses=["198.51.100.1/32"], primary_port=2222)
    different.full_clean()
    different.save()
    vc1 = SyncCollectorProfile(
        name="vCenter HQ", family="vcenter", credential=first_credential,
        addresses=["vc-hq.example.com"], primary_port=443,
        options={"dc_site_map": "dc1:Site1", "cabling_enabled": True})
    vc2 = SyncCollectorProfile(
        name="vCenter DR", family="vcenter", credential=second_credential,
        addresses=["vc-dr.example.com"], primary_port=8443,
        options={"dc_site_map": "dc2:Site2", "cabling_enabled": False})
    vc1.full_clean()
    vc1.save()
    vc2.full_clean()
    vc2.save()
    assert SyncCollectorProfile.objects.filter(family="vcenter").count() == 2


def test_collector_rejects_overlaps_and_ports_from_another_family(actor):
    credential = CredentialStore().replace_parts(
        "Reader", "username_password", {"username": "reader", "password": "secret"}, actor)
    original = SyncCollectorProfile(name="Core", family="cisco", credential=credential,
                                    addresses=["192.0.2.0/24"], primary_port=22)
    original.full_clean()
    original.save()
    overlap = SyncCollectorProfile(name="Lab", family="cisco", credential=credential,
                                   addresses=["192.0.2.10/32"], primary_port=22)
    with pytest.raises(ValidationError, match="overlaps"):
        overlap.full_clean()
    original.addresses = ["198.51.100.0/24"]
    original.full_clean()
    original.additional_ports = {"REDFISH_PORT": 443}
    with pytest.raises(ValidationError, match="supported collector ports"):
        original.full_clean()


@pytest.mark.usefixtures("db")
def test_clone_and_retry_keep_historical_structured_versions(actor, monkeypatch):
    monkeypatch.setenv("NETBOX_SYNC_ENCRYPTION_KEYS", json.dumps({"test": CredentialStore.generate_key()}))
    monkeypatch.setenv("NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY", "test")
    from netbox_sync_plugin.catalog import CatalogService
    from netbox_sync_plugin.models import SyncConfigurationActivation
    CredentialStore().replace("NETBOX_TOKEN", "legacy-token", actor)
    initial = activate_initial()
    credential = CredentialStore().replace_parts(
        "Reader", "username_password", {"username": "old-user", "password": "old-pass"}, actor)
    SyncCollectorProfile.objects.create(name="Core", family="cisco", credential=credential,
                                        addresses=["192.0.2.1/32"], primary_port=22)
    first = CatalogService().save_revision(actor, initial)
    CredentialStore().replace_parts(
        "Reader", "username_password", {"username": "new-user", "password": "new-pass"}, actor)
    clone = ConfigurationService().save(
        first.payload, actor, first, source="clone",
        secret_versions=first.secret_versions, catalog_payload=first.catalog_payload)
    run = SyncRun.objects.create(trigger="manual", configuration_revision=clone)
    environment, _ = ConfigurationService().selected_for_run(run)
    assert environment["CISCO_USER"] == "old-user"
    assert environment["CISCO_PASS"] == "old-pass"
    pending = ConfigurationService().save(
        {**first.payload, "schedule_enabled": True}, actor, clone, source="catalog",
        secret_versions=first.secret_versions, catalog_payload=first.catalog_payload)
    SyncConfigurationActivation.objects.filter(revision=pending).update(status="failed")
    activation = ConfigurationService().retry_activation(pending, actor)
    assert activation.revision == pending
    retry_run = SyncRun.objects.create(trigger="manual", configuration_revision=pending)
    retried, _ = ConfigurationService().selected_for_run(retry_run)
    assert retried["CISCO_USER"] == "old-user"
