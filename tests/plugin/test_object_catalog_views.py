"""Object catalog CRUD, credential links, CSRF, and secret redaction."""
import json
import uuid

import pytest
from django.db import connection
from django.test import Client
from django.urls import reverse

from netbox_sync_plugin.credentials import CredentialStore
from netbox_sync_plugin.models import (
    SyncCollectorProfile, SyncConfigurationRevision, SyncConfigurationState, SyncCredential,
    SyncMapping,
)
from tests.plugin.configuration_test_support import (
    db_fixture as db, django_user_model_fixture as django_user_model,
    session_table, settings_fixture as native_urlconf,
)
from tests.plugin.test_configuration import configuration_tables, stored_credential


pytestmark = pytest.mark.usefixtures("configuration_tables", "native_urlconf", "session_table")


def url(name, object_uuid=None):
    return reverse("plugins:netbox_sync_plugin:" + name, args=(object_uuid,) if object_uuid else None)


@pytest.fixture
def admin_client(db, django_user_model, monkeypatch):
    monkeypatch.setenv("NETBOX_SYNC_ENCRYPTION_KEYS", json.dumps({"test": CredentialStore.generate_key()}))
    monkeypatch.setenv("NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY", "test")
    from netbox_sync_plugin import configuration_views, catalog_views
    monkeypatch.setattr(configuration_views, "queue_activation", lambda pk: None)
    monkeypatch.setattr(catalog_views, "queue_activation", lambda pk: None)
    user = django_user_model.objects.create_superuser(username="catalog-admin", password="test-password")
    client = Client(enforce_csrf_checks=True)
    client.force_login(user)
    client.user = user
    return client


def post(client, target, data):
    response = client.get(target)
    if response.status_code == 405:
        response = client.get(url("credentials"))
    assert response.status_code == 200
    token = response.cookies["csrftoken"].value
    return client.post(target, {**data, "csrfmiddlewaretoken": token})


def test_credentials_list_add_and_write_only_edit(admin_client):
    response = admin_client.get(url("credentials"))
    assert response.status_code == 200 and "+ Add credential" in response.content.decode()
    target = url("credential_add")
    response = post(admin_client, target, {"name": "Server administrators", "kind": "username_password",
                                          "username": "synthetic-user", "password": "synthetic-pass", "confirm": "yes"})
    assert response.status_code == 302, getattr(response, "context_data", {}).get("form", {}).errors
    credential = SyncCredential.objects.get(name="Server administrators")
    response = admin_client.get(url("credentials"))
    assert b"Server administrators" in response.content
    assert b"synthetic-user" not in response.content and b"synthetic-pass" not in response.content
    response = admin_client.get(url("credential_edit", credential.uuid))
    assert b"synthetic-user" not in response.content and b"synthetic-pass" not in response.content
    assert b"Retain the current write-only values" in response.content
    response = post(admin_client, url("credential_edit", credential.uuid), {
        "name": "Server administrators renamed", "kind": "username_password", "username": "", "password": ""})
    assert response.status_code == 200
    credential.refresh_from_db()
    assert credential.name == "Server administrators"
    response = post(admin_client, url("credential_edit", credential.uuid), {
        "name": "Server administrators renamed", "kind": "username_password", "username": "", "password": "",
        "confirm": "yes"})
    assert response.status_code == 302
    credential.refresh_from_db()
    assert credential.name == "Server administrators renamed"
    assert SyncConfigurationRevision.objects.count() == 0


def test_rename_and_secret_change_keep_credential_identity(admin_client):
    from tests.plugin.test_configuration import activate_initial
    from netbox_sync_plugin.catalog import CatalogService
    from netbox_sync_plugin.configuration import ConfigurationService
    CredentialStore().replace("NETBOX_TOKEN", "synthetic-token", admin_client.user)
    initial = activate_initial()
    credential = CredentialStore().replace_parts(
        "Reader", "username_password", {"username": "old-user", "password": "old-pass"},
        admin_client.user)
    profile = SyncCollectorProfile.objects.create(
        name="Core", family="cisco", credential=credential,
        addresses=["192.0.2.1/32"], primary_port=22)
    identity = credential.uuid
    response = post(admin_client, url("credential_edit", credential.uuid), {
        "name": "Renamed reader", "kind": "username_password",
        "username": "new-user", "password": "new-pass", "confirm": "yes"})
    assert response.status_code == 302
    credential.refresh_from_db()
    profile.refresh_from_db()
    assert credential.uuid == identity and credential.name == "Renamed reader"
    assert profile.credential == credential
    assert CredentialStore().decrypt_parts(credential.current_version) == {
        "username": "new-user", "password": "new-pass"}
    revision = CatalogService().save_revision(admin_client.user, initial)
    assert revision.secret_versions["CISCO_USER"] == str(credential.current_version.uuid)
    assert ConfigurationService().current() is not None


def test_duplicate_reserved_and_legacy_credential_names_are_rejected(admin_client):
    credential = CredentialStore().replace_parts(
        "Reader", "username_password", {"username": "reader", "password": "old"}, admin_client.user)
    original = credential.current_version
    response = post(admin_client, url("credential_add"), {
        "name": "Reader", "kind": "api_token", "value": "injected", "confirm": "yes"})
    assert response.status_code == 200
    credential.refresh_from_db()
    assert credential.current_version == original and credential.kind == "username_password"
    response = post(admin_client, url("credential_add"), {
        "name": "CISCO_USER", "kind": "username_password", "username": "bad", "password": "bad",
        "confirm": "yes"})
    assert response.status_code == 200
    assert not SyncCredential.objects.filter(name="CISCO_USER").exists()
    response = post(admin_client, url("credential_edit", credential.uuid), {
        "name": "CISCO_USER", "kind": "username_password", "username": "", "password": ""})
    assert response.status_code == 200
    credential.refresh_from_db()
    assert credential.name == "Reader"


def test_legacy_credential_object_routes_require_dedicated_legacy_rotation(admin_client):
    from netbox_sync_plugin.config_schema import SECRET_SPECS
    for name in ("NETBOX_TOKEN", "AE_API_KEY", "CISCO_USER", "CISCO_PASS"):
        credential = CredentialStore().replace(name, "original", admin_client.user)
        credential = SyncCredential.objects.get(name=name)
        original = credential.current_version
        assert admin_client.get(url("credential_edit", credential.uuid)).status_code == 404
        assert admin_client.get(url("credential_rotate", credential.uuid)).status_code == 404
        response = admin_client.post(url("credential_edit", credential.uuid), {
            "name": "Renamed legacy", "kind": "username_password", "username": "", "password": "",
            "confirm": "yes", "csrfmiddlewaretoken": admin_client.get(url("credentials")).cookies["csrftoken"].value})
        assert response.status_code == 404
        credential.refresh_from_db()
        assert credential.name == name and credential.current_version == original


def test_partial_secret_edit_and_invalid_username_response_are_safe(admin_client):
    credential = CredentialStore().replace_parts(
        "Reader", "username_password", {"username": "reader", "password": "old"}, admin_client.user)
    response = post(admin_client, url("credential_edit", credential.uuid), {
        "name": "Reader", "kind": "username_password", "username": "", "password": "only-password",
        "confirm": "yes"})
    assert response.status_code == 200
    credential.refresh_from_db()
    assert CredentialStore().decrypt_parts(credential.current_version)["password"] == "old"
    response = post(admin_client, url("credential_add"), {
        "name": "", "kind": "username_password", "username": "sensitive-submitted-user",
        "password": "sensitive-submitted-pass", "confirm": "yes"})
    assert response.status_code == 200
    content = response.content.decode()
    assert "sensitive-submitted-user" not in content and "sensitive-submitted-pass" not in content


def test_out_of_range_address_row_is_rejected(configured_client):
    credential = CredentialStore().replace_parts(
        "Reader", "username_password", {"username": "reader", "password": "secret"},
        configured_client.user)
    response = post(configured_client, url("collector_add"), {
        "name": "Injected row", "family": "cisco", "enabled": "on",
        "credential": str(credential.uuid), "primary_port": "22",
        "addresses-TOTAL_FORMS": "1", "addresses-INITIAL_FORMS": "0",
        "addresses-MIN_NUM_FORMS": "0", "addresses-MAX_NUM_FORMS": "1000",
        "addresses-0-address": "192.0.2.1/32", "addresses-999-address": "198.51.100.1/32",
        "confirm": "yes"})
    assert response.status_code == 200
    assert not SyncCollectorProfile.objects.filter(name="Injected row").exists()


def test_general_api_credentials_are_selectable_and_can_be_cleared(stored_credential, admin_client):
    from tests.plugin.test_configuration import activate_initial
    from netbox_sync_plugin.catalog import CatalogService
    CredentialStore().replace("AE_API_KEY", "legacy-key", admin_client.user)
    initial = activate_initial(AE_URL="https://assetexplorer.test", AE_API_KEY=True)
    token = CredentialStore().replace_parts("NetBox synchronization", "api_token", {"value": "token"}, admin_client.user)
    api_key = CredentialStore().replace_parts("AssetExplorer synchronization", "api_key", {"value": "key"}, admin_client.user)
    state = SyncConfigurationState.objects.get(key="default")
    state.assetexplorer_credential = api_key
    state.save(update_fields=("assetexplorer_credential",))
    base = CatalogService().save_revision(admin_client.user, initial)
    response = post(admin_client, url("general_credentials"), {
        "netbox_credential": str(token.uuid), "assetexplorer_credential": "", "confirm": "yes"})
    assert response.status_code == 302, getattr(response, "context_data", {}).get("form", {}).errors
    state.refresh_from_db()
    assert state.netbox_credential == token and state.assetexplorer_credential is None
    revision = SyncConfigurationRevision.objects.latest("number")
    assert revision.payload["AE_API_KEY"] == {"configured": False}
    assert revision.payload["AE_URL"] == ""
    assert "AE_API_KEY" not in revision.secret_versions
    assert revision.payload["NETBOX_TOKEN"] == {"configured": True}


@pytest.fixture
def configured_client(admin_client):
    from tests.plugin.test_configuration import activate_initial
    CredentialStore().replace("NETBOX_TOKEN", "synthetic-token", admin_client.user)
    activate_initial()
    return admin_client


def test_general_and_legacy_form_saves_keep_exact_object_references(configured_client):
    from tests.plugin.test_configuration_views import general_data
    credential = CredentialStore().replace_parts(
        "Reader", "username_password", {"username": "old-user", "password": "old-pass"},
        configured_client.user)
    profile = SyncCollectorProfile.objects.create(
        name="Core", family="cisco", credential=credential,
        addresses=["192.0.2.1/32"], primary_port=22)
    response = post(configured_client, url("collector_edit", profile.uuid), {
        "name": "Core", "family": "cisco", "enabled": "on", "credential": str(credential.uuid),
        "primary_port": "22", "addresses-TOTAL_FORMS": "1", "addresses-INITIAL_FORMS": "0",
        "addresses-MIN_NUM_FORMS": "0", "addresses-MAX_NUM_FORMS": "1000",
        "addresses-0-address": "192.0.2.1/32", "confirm": "yes"})
    assert response.status_code == 302
    base = SyncConfigurationRevision.objects.latest("number")
    pinned = base.secret_versions["CISCO_USER"]
    response = post(configured_client, url("general_settings"), general_data(
        LOG_LEVEL="DEBUG", base_revision_id=str(base.uuid)))
    assert response.status_code == 302, getattr(response, "context_data", {}).get("form", {}).errors
    general = SyncConfigurationRevision.objects.latest("number")
    assert general.secret_versions["CISCO_USER"] == pinned
    assert general.catalog_payload["collectors"][0]["uuid"] == str(profile.uuid)
    response = post(configured_client, url("general_settings"), general_data(
        LOG_LEVEL="INFO", base_revision_id=str(general.uuid)))
    assert response.status_code == 302
    assert SyncConfigurationRevision.objects.latest("number").secret_versions["CISCO_USER"] == pinned


def test_collector_reuse_filter_rows_and_pending_revision(configured_client):
    admin_client = configured_client
    initial_revisions = SyncConfigurationRevision.objects.count()
    credential = CredentialStore().replace_parts("Network read-only", "username_password",
                                                {"username": "reader", "password": "secret"}, admin_client.user)
    api = CredentialStore().replace_parts("Token object", "api_token", {"value": "not-compatible"}, admin_client.user)
    target = url("collector_add")
    response = admin_client.get(target)
    body = response.content.decode()
    assert str(credential.uuid) in body and str(api.uuid) not in body
    assert "addresses-0-address" in body
    data = {"name": "Core network", "family": "cisco", "enabled": "on", "credential": str(credential.uuid),
            "primary_port": "22", "addresses-TOTAL_FORMS": "2", "addresses-INITIAL_FORMS": "0",
            "addresses-MIN_NUM_FORMS": "0", "addresses-MAX_NUM_FORMS": "1000",
            "addresses-0-address": "192.0.2.0/30", "addresses-1-address": "198.51.100.10/32", "confirm": "yes"}
    response = post(admin_client, target, data)
    assert response.status_code == 302, getattr(response, "context_data", {}).get("form", {}).errors
    profile = SyncCollectorProfile.objects.get(name="Core network")
    assert profile.addresses == ["192.0.2.0/30", "198.51.100.10/32"]
    assert SyncConfigurationRevision.objects.count() == initial_revisions + 1
    blank_data = {key: value for key, value in data.items() if key != "addresses-1-address"}
    response = post(admin_client, target, {**blank_data, "name": "Lab network",
                                         "addresses-0-address": "",
                                         "addresses-TOTAL_FORMS": "1", "enabled": ""})
    assert response.status_code == 302
    assert SyncCollectorProfile.objects.count() == 2
    response = admin_client.get(url("collectors"))
    assert "Network read-only" in response.content.decode()
    assert b"secret" not in response.content
    assert SyncConfigurationRevision.objects.count() == initial_revisions + 2


def test_disabled_collector_allows_only_blank_address_rows(configured_client):
    credential = CredentialStore().replace_parts(
        "Reader", "username_password", {"username": "reader", "password": "secret"},
        configured_client.user)
    response = post(configured_client, url("collector_add"), {
        "name": "Disabled lab", "family": "cisco", "credential": str(credential.uuid),
        "primary_port": "22", "addresses-TOTAL_FORMS": "1", "addresses-INITIAL_FORMS": "0",
        "addresses-MIN_NUM_FORMS": "0", "addresses-MAX_NUM_FORMS": "1000",
        "addresses-0-address": "", "confirm": "yes"})
    assert response.status_code == 302, getattr(response, "context_data", {}).get("form", {}).errors
    profile = SyncCollectorProfile.objects.get(name="Disabled lab")
    assert profile.enabled is False and profile.addresses == []


def test_object_posts_reject_injected_fields_and_invalid_management_data(configured_client):
    credential = CredentialStore().replace_parts(
        "Reader", "username_password", {"username": "reader", "password": "secret"},
        configured_client.user)
    data = {"name": "Injected", "family": "cisco", "enabled": "on",
            "credential": str(credential.uuid), "primary_port": "22",
            "addresses-TOTAL_FORMS": "1", "addresses-INITIAL_FORMS": "0",
            "addresses-MIN_NUM_FORMS": "0", "addresses-MAX_NUM_FORMS": "1000",
            "addresses-0-address": "192.0.2.1/32", "confirm": "yes"}
    response = post(configured_client, url("collector_add"), {**data, "is_superuser": "on"})
    assert response.status_code == 200
    assert not SyncCollectorProfile.objects.filter(name="Injected").exists()
    response = post(configured_client, url("collector_add"), {**data, "addresses-unexpected": "value"})
    assert response.status_code == 200
    assert not SyncCollectorProfile.objects.filter(name="Injected").exists()
    response = post(configured_client, url("collector_add"), {
        **data, "add_address": "1", "addresses-TOTAL_FORMS": "broken"})
    assert response.status_code == 200
    assert not SyncCollectorProfile.objects.filter(name="Injected").exists()
    response = post(configured_client, url("mapping_add") + "?kind=site_keyword", {
        "kind": "site_keyword", "name": "Injected", "key": "london", "value": "London",
        "confirm": "yes", "unexpected": "value"})
    assert response.status_code == 200
    assert not SyncMapping.objects.filter(name="Injected").exists()


def test_collector_edit_saves_family_specific_ports(configured_client):
    credential = CredentialStore().replace_parts(
        "Firewall reader", "username_password", {"username": "reader", "password": "secret"},
        configured_client.user)
    profile = SyncCollectorProfile.objects.create(
        name="Edge", family="fortigate", credential=credential,
        addresses=["192.0.2.10/32"], primary_port=443)
    response = post(configured_client, url("collector_edit", profile.uuid), {
        "name": "Edge", "family": "fortigate", "enabled": "on",
        "credential": str(credential.uuid), "primary_port": "8443",
        "additional_FORTIGATE_SSH_PORT": "2222", "addresses-TOTAL_FORMS": "1",
        "addresses-INITIAL_FORMS": "0", "addresses-MIN_NUM_FORMS": "0",
        "addresses-MAX_NUM_FORMS": "1000", "addresses-0-address": "192.0.2.10/32",
        "confirm": "yes"})
    assert response.status_code == 302, getattr(response, "context_data", {}).get("form", {}).errors
    profile.refresh_from_db()
    assert profile.primary_port == 8443
    assert profile.additional_ports == {"FORTIGATE_SSH_PORT": 2222}
    revision = SyncConfigurationRevision.objects.latest("number")
    assert revision.payload["FORTIGATE_PORT"] == 8443
    assert revision.payload["FORTIGATE_SSH_PORT"] == 2222


def test_collector_no_js_add_row_and_invalid_values(configured_client):
    admin_client = configured_client
    credential = CredentialStore().replace_parts("Reader", "username_password",
                                                {"username": "reader", "password": "secret"}, admin_client.user)
    target = url("collector_add")
    data = {"name": "Core", "family": "cisco", "credential": str(credential.uuid), "primary_port": "22",
            "addresses-TOTAL_FORMS": "1", "addresses-INITIAL_FORMS": "0", "addresses-MIN_NUM_FORMS": "0",
            "addresses-MAX_NUM_FORMS": "1000", "addresses-0-address": "192.0.2.1/32"}
    response = post(admin_client, target, {**data, "add_address": "1"})
    assert response.status_code == 200 and len(response.context_data["address_formset"].forms) == 2
    assert SyncCollectorProfile.objects.count() == 0
    response = post(admin_client, target, {**data, "addresses-TOTAL_FORMS": "broken", "confirm": "yes"})
    assert response.status_code == 200 and SyncCollectorProfile.objects.count() == 0


def test_mapping_objects_typed_forms_and_deletion(configured_client):
    admin_client = configured_client
    target = url("mapping_add") + "?kind=site_keyword"
    response = post(admin_client, target, {"kind": "site_keyword", "name": "London keyword", "key": "london",
                                         "value": "London", "confirm": "yes"})
    assert response.status_code == 302, getattr(response, "context_data", {}).get("form", {}).errors
    mapping = SyncMapping.objects.get(kind="site_keyword")
    assert mapping.value == "London"
    response = admin_client.get(url("mappings") + "?kind=site_keyword")
    assert b"London keyword" in response.content
    response = post(admin_client, url("mapping_delete", mapping.uuid), {"confirm": "yes"})
    assert response.status_code == 302 and SyncMapping.objects.count() == 0


def test_referenced_credential_cannot_be_deleted_and_post_only(admin_client):
    credential = CredentialStore().replace_parts("Reader", "username_password",
                                                {"username": "reader", "password": "secret"}, admin_client.user)
    profile = SyncCollectorProfile.objects.create(name="Core", family="cisco", credential=credential,
                                                 addresses=["192.0.2.1/32"], primary_port=22)
    target = url("credential_delete", credential.uuid)
    assert admin_client.get(target).status_code == 405
    response = post(admin_client, target, {"confirm": "yes"})
    assert response.status_code == 302
    response = admin_client.get(url("credentials"))
    assert SyncCredential.objects.filter(pk=credential.pk).exists()
    assert b"used by a collector" in response.content
    assert SyncConfigurationRevision.objects.count() == 0


def test_rotation_requires_confirmation_and_preserves_versions(admin_client):
    credential = CredentialStore().replace_parts("Reader", "username_password",
                                                {"username": "reader", "password": "old"}, admin_client.user)
    previous = credential.current_version
    target = url("credential_rotate", credential.uuid)
    response = post(admin_client, target, {"username": "next", "password": "new", "confirm": "no"})
    assert response.status_code == 200 and credential.current_version == previous
    response = post(admin_client, target, {"username": "next", "password": "new", "confirm": "yes"})
    assert response.status_code == 302
    credential.refresh_from_db()
    assert credential.current_version != previous
    assert CredentialStore().decrypt_parts(previous)["password"] == "old"


def test_non_superuser_cannot_view_or_write_objects(db, django_user_model):
    user = django_user_model.objects.create_user(username="ordinary", password="test-password")
    client = Client(enforce_csrf_checks=True)
    client.force_login(user)
    assert client.get(url("collectors")).status_code in (302, 403)
    assert client.post(url("collector_add"), {"name": "bad"}).status_code in (302, 403)


def test_storage_collector_edit_accepts_base_revision_id(configured_client):
    credential = CredentialStore().replace_parts(
        "Imported Storage", "username_password", {"username": "storage-user", "password": "storage-pass"},
        configured_client.user)
    profile = SyncCollectorProfile.objects.create(
        name="Imported Storage", family="storage", credential=credential,
        addresses=["192.0.2.50/32"], primary_port=443, options={"auth_hash": "sha256"})
    base = SyncConfigurationRevision.objects.latest("number")
    response = post(configured_client, url("collector_edit", profile.uuid), {
        "name": "Imported Storage", "family": "storage", "enabled": "on",
        "credential": str(credential.uuid), "primary_port": "443", "auth_hash": "sha256",
        "addresses-TOTAL_FORMS": "1", "addresses-INITIAL_FORMS": "1",
        "addresses-MIN_NUM_FORMS": "1", "addresses-MAX_NUM_FORMS": "1000",
        "addresses-0-address": "192.0.2.50/32",
        "base_revision_id": str(base.uuid), "confirm": "yes"})
    assert response.status_code == 302, getattr(response, "context_data", {}).get("form", {}).errors
    profile.refresh_from_db()
    assert profile.options == {"auth_hash": "sha256"}
