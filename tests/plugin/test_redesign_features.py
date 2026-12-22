"""Tests for the Control Center 6-tab redesign, multi-vCenter sources, and new JSON/run APIs."""
import json

import pytest
from django.core.exceptions import ValidationError
from django.test import Client
from django.urls import reverse

from netbox_sync.collectors.vcenter import configured_vcenters
from netbox_sync.vcenter_sync import _load_dc_site_map
from netbox_sync_plugin.catalog import CatalogService
from netbox_sync_plugin.catalog_forms import CollectorForm, collector_family_schemas
from netbox_sync_plugin.configuration import ConfigurationService
from netbox_sync_plugin.credentials import CredentialStore
from netbox_sync_plugin.models import (
    SyncCollectorProfile, SyncConfigurationRevision, SyncConnectionTest, SyncRun,
)
from tests.plugin.configuration_test_support import (
    db_fixture as db, django_user_model_fixture as django_user_model,
    session_table, settings_fixture as native_urlconf,
)
from tests.plugin.test_configuration import activate_initial, configuration_tables


pytestmark = pytest.mark.usefixtures("configuration_tables", "native_urlconf", "session_table")


def _url(name, *args):
    return reverse("plugins:netbox_sync_plugin:" + name, args=args or None)


@pytest.fixture
def admin_client(db, django_user_model, monkeypatch):
    monkeypatch.setenv("NETBOX_SYNC_ENCRYPTION_KEYS", json.dumps({"test": CredentialStore.generate_key()}))
    monkeypatch.setenv("NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY", "test")
    from netbox_sync_plugin import configuration_views, catalog_views
    monkeypatch.setattr(configuration_views, "queue_activation", lambda pk: None)
    monkeypatch.setattr(catalog_views, "queue_activation", lambda pk: None)
    user = django_user_model.objects.create_superuser(username="redesign-admin", password="test-password")
    client = Client(enforce_csrf_checks=True)
    client.force_login(user)
    client.user = user
    return client


def test_collector_family_schemas_and_dynamic_form():
    schemas = collector_family_schemas()
    assert "vcenter" in schemas
    assert schemas["vcenter"]["address_mode"] == "vcenter"
    assert schemas["vcenter"]["default_port"] == 443
    assert "additional_FORTIGATE_SSH_PORT" in schemas["fortigate"]["extra_fields"]
    assert "strict_host_key" in schemas["san_switch"]["extra_fields"]
    assert "auth_hash" in schemas["storage"]["extra_fields"]

    vc_form = CollectorForm(initial={"family": "vcenter"})
    assert vc_form.fields["primary_port"].initial == 443
    fg_form = CollectorForm(initial={"family": "fortigate"})
    assert "additional_FORTIGATE_SSH_PORT" in fg_form.fields


@pytest.mark.usefixtures("db")
def test_multi_vcenter_sources_compile_and_redact(monkeypatch):
    monkeypatch.setenv("NETBOX_SYNC_ENCRYPTION_KEYS", json.dumps({"test": CredentialStore.generate_key()}))
    monkeypatch.setenv("NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY", "test")
    from django.contrib.auth import get_user_model
    actor = get_user_model().objects.create(username="vc-actor")
    store = CredentialStore()
    store.replace("NETBOX_TOKEN", "synthetic-nb-token", actor)
    base = activate_initial()
    c1 = store.replace_parts("vc-cred-1", "username_password", {"username": "vcuser1", "password": "vcpass1"}, actor)
    c2 = store.replace_parts("vc-cred-2", "username_password", {"username": "vcuser2", "password": "vcpass2"}, actor)

    p1 = SyncCollectorProfile(
        name="vCenter HQ", family="vcenter", enabled=True, credential=c1,
        addresses=["vc-hq.example.com"], primary_port=443,
        options={"dc_site_map": "dc1:Site1", "cabling_enabled": True, "ethernet_enabled": True, "ilo_enabled": False},
    )
    p1.full_clean()
    p1.save()

    p2 = SyncCollectorProfile(
        name="vCenter DR", family="vcenter", enabled=True, credential=c2,
        addresses=["vc-dr.example.com"], primary_port=8443,
        options={"dc_site_map": "dc2:Site2", "cabling_enabled": False, "ethernet_enabled": True, "ilo_enabled": True},
    )
    p2.full_clean()
    p2.save()

    dup = SyncCollectorProfile(
        name="Duplicate vCenter", family="vcenter", enabled=True, credential=c1,
        addresses=["vc-hq.example.com"], primary_port=443,
    )
    with pytest.raises(ValidationError, match="overlaps"):
        dup.full_clean()

    rev = CatalogService().save_revision(actor, base)
    assert rev.payload["VCENTERS"] == [["vCenter-HQ", "vc-hq.example.com"], ["vCenter-DR", "vc-dr.example.com"]]
    assert rev.payload["VCENTER_DC_SITE_MAP"] == [["dc1", "Site1"], ["dc2", "Site2"]]

    run = SyncRun.objects.create(trigger="manual", stage="vcenter", target_ip="vc-dr.example.com",
                                 target_family="vcenter", configuration_revision=rev)
    env, redact = ConfigurationService(worker=True).selected_for_run(run)
    entries = json.loads(env["NETBOX_SYNC_VCENTERS_JSON"])
    assert len(entries) == 1
    assert entries[0]["host"] == "vc-dr.example.com"
    assert entries[0]["port"] == 8443
    assert entries[0]["username"] == "vcuser2"
    assert entries[0]["password"] == "vcpass2"
    assert "vcpass2" not in redact("failed auth vcpass2")

    monkeypatch.setenv("NETBOX_SYNC_VCENTERS_JSON", json.dumps(entries))
    loaded = configured_vcenters()
    assert len(loaded) == 1 and loaded[0]["port"] == 8443 and loaded[0]["username"] == "vcuser2"
    dc_map = _load_dc_site_map()
    assert dc_map["dc2"] == "Site2"


def test_control_center_six_tabs_polling_source_run_and_export(admin_client, monkeypatch):
    CredentialStore().replace("NETBOX_TOKEN", "nb-secret", admin_client.user)
    activate_initial()
    cred = CredentialStore().replace_parts(
        "VC Auth", "username_password", {"username": "vc-u", "password": "vc-p"}, admin_client.user)
    resp = admin_client.get(_url("collectors"))
    csrf = resp.cookies["csrftoken"].value

    # Create vcenter source through HTTP form view
    create_resp = admin_client.post(_url("collector_add"), {
        "csrfmiddlewaretoken": csrf,
        "name": "vCenter Branch",
        "family": "vcenter",
        "enabled": "on",
        "credential": str(cred.uuid),
        "primary_port": "443",
        "dc_site_map": "branch:BranchSite",
        "cabling_enabled": "on",
        "ethernet_enabled": "on",
        "addresses-TOTAL_FORMS": "1",
        "addresses-INITIAL_FORMS": "0",
        "addresses-MIN_NUM_FORMS": "1",
        "addresses-MAX_NUM_FORMS": "1000",
        "addresses-0-address": "vc-branch.example.com",
        "confirm": "yes",
    })
    assert create_resp.status_code == 302, getattr(create_resp, "context_data", {}).get("form", {}).errors
    source = SyncCollectorProfile.objects.get(name="vCenter Branch")
    assert source.family == "vcenter" and source.options["dc_site_map"] == [["branch", "BranchSite"]]

    # Verify all 6 tabs appear and credentials rows are clickable to edit
    creds_resp = admin_client.get(_url("credentials"))
    creds_html = creds_resp.content.decode()
    assert "Operations" in creds_html and "Sources" in creds_html and "Mappings" in creds_html
    assert "Diagnostics &amp; Audit" in creds_html
    assert _url("credential_edit", cred.uuid) in creds_html

    # Verify RunSourceView dispatches targeted vcenter sync
    calls = []
    from netbox_sync_plugin import views
    monkeypatch.setattr(views.SyncService, "enqueue", lambda self, **kw: (calls.append(kw), SyncRun(pk=99, status="queued"))[1])
    run_resp = admin_client.post(_url("collector_run", source.uuid), {
        "csrfmiddlewaretoken": csrf, "confirm": "yes",
    })
    assert run_resp.status_code == 302
    assert calls[-1]["stage"] == "vcenter" and calls[-1]["target_ip"] == "vc-branch.example.com"

    # Verify status JSON polling endpoints
    ops_json = admin_client.get(_url("operations_status"))
    assert ops_json.status_code == 200 and ops_json.json()["has_active"] is False

    test_json = admin_client.get(_url("connection_tests_status"))
    assert test_json.status_code == 200 and "checks" in test_json.json()

    # Verify redacted config export omits secret values
    export_resp = admin_client.get(_url("export_configuration"))
    assert export_resp.status_code == 200
    body = export_resp.content.decode()
    assert "nb-secret" not in body and "vc-p" not in body
    exported = json.loads(body)
    assert exported["revision_number"] >= 1


def test_migration_0006_backfills_legacy_vcenters(monkeypatch):
    import importlib
    from django.apps import apps
    from django.contrib.auth import get_user_model
    from django.db import connection
    from netbox_sync_plugin.models import SyncConfigurationState

    monkeypatch.setenv("NETBOX_SYNC_ENCRYPTION_KEYS", json.dumps({"test": CredentialStore.generate_key()}))
    monkeypatch.setenv("NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY", "test")
    actor = get_user_model().objects.create(username="mig-actor")
    store = CredentialStore()
    store.replace("NETBOX_TOKEN", "nb-token", actor)
    vc_cred = store.replace_parts("Imported vCenter", "username_password", {"username": "u", "password": "p"}, actor)
    state, _ = SyncConfigurationState.objects.get_or_create(key="default")
    state.vcenter_credential = vc_cred
    state.save()
    SyncConfigurationRevision.objects.create(
        number=1,
        status="active",
        payload={
            "NETBOX_URL": "https://netbox.test",
            "VCENTERS": [["hq", "vc-hq.corp.local"], ["dr", "vc-dr.corp.local"]],
            "VCENTER_DC_SITE_MAP": [["dc1", "Site1"]],
            "VCENTER_SYNC_ENABLED": True,
            "HOST_CABLING_ENABLED": True,
            "HOST_ETHERNET_ENABLED": False,
            "HOST_ILO_ENABLED": True,
        },
        credential_names=["NETBOX_TOKEN"],
        created_by=actor,
    )

    mig_mod = importlib.import_module("netbox_sync_plugin.migrations.0006_vcenter_collector_sources")
    with connection.schema_editor() as editor:
        mig_mod.backfill_vcenter_sources(apps, editor)
        # Idempotent second call must not create duplicates
        mig_mod.backfill_vcenter_sources(apps, editor)

    vcs = list(SyncCollectorProfile.objects.filter(family="vcenter").order_by("position"))
    assert len(vcs) == 2
    assert vcs[0].addresses == ["vc-hq.corp.local"]
    assert vcs[1].addresses == ["vc-dr.corp.local"]
    assert vcs[0].options["dc_site_map"] == [["dc1", "Site1"]]
    assert vcs[0].options["ethernet_enabled"] is False


@pytest.mark.usefixtures("db")
def test_non_vcenter_multi_credential_profiles_compile_and_resolve(monkeypatch):
    from django.contrib.auth import get_user_model
    from netbox_sync.config import resolve_collector_profile
    from netbox_sync.collectors.fortigate import FortiGateSession
    from netbox_sync.collectors.redfish import RedfishSession

    monkeypatch.setenv("NETBOX_SYNC_ENCRYPTION_KEYS", json.dumps({"test": CredentialStore.generate_key()}))
    monkeypatch.setenv("NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY", "test")
    actor = get_user_model().objects.create(username="multi-col-actor")
    store = CredentialStore()
    store.replace("NETBOX_TOKEN", "nb-secret-token", actor)
    base = activate_initial()
    c_a = store.replace_parts("SiteA Auth", "username_password", {"username": "userA", "password": "passA"}, actor)
    c_b = store.replace_parts("SiteB Auth", "username_password", {"username": "userB", "password": "passB"}, actor)

    SyncCollectorProfile.objects.create(
        name="Site A Redfish", family="redfish", enabled=True, credential=c_a,
        addresses=["10.10.0.0/24"], primary_port=443)
    SyncCollectorProfile.objects.create(
        name="Site B Redfish", family="redfish", enabled=True, credential=c_b,
        addresses=["10.20.0.0/24"], primary_port=8443)
    SyncCollectorProfile.objects.create(
        name="Branch FortiGate", family="fortigate", enabled=True, credential=c_b,
        addresses=["10.20.1.1/32"], primary_port=4433,
        additional_ports={"FORTIGATE_SSH_PORT": 2222})

    rev = CatalogService().save_revision(actor, base)
    run = SyncRun.objects.create(trigger="manual", stage="pipeline", configuration_revision=rev)
    env, redact = ConfigurationService(worker=True).selected_for_run(run)
    assert "NETBOX_SYNC_COLLECTOR_PROFILES_JSON" in env
    assert "passA" not in redact("err passA") and "passB" not in redact("err passB")

    monkeypatch.setenv("NETBOX_SYNC_COLLECTOR_PROFILES_JSON", env["NETBOX_SYNC_COLLECTOR_PROFILES_JSON"])
    creds_a, port_a, _, _ = resolve_collector_profile("redfish", "10.10.0.5", ("def", "def"), 443)
    creds_b, port_b, _, _ = resolve_collector_profile("redfish", "10.20.0.5", ("def", "def"), 443)
    assert creds_a == ("userA", "passA") and port_a == 443
    assert creds_b == ("userB", "passB") and port_b == 8443
    rf_b = RedfishSession("10.20.0.5")
    assert rf_b.base == "https://10.20.0.5:8443" and rf_b.username == "userB" and rf_b.password == "passB"

    creds_fg, port_fg, ssh_fg, _ = resolve_collector_profile("fortigate", "10.20.1.1", ("def", "def"), 443, 22)
    assert creds_fg == ("userB", "passB") and port_fg == 4433 and ssh_fg == 2222
    monkeypatch.setattr(FortiGateSession, "_login", lambda self: None)
    fg = FortiGateSession("10.20.1.1", 443)
    assert fg.base == "https://10.20.1.1:4433" and fg.username == "userB"

