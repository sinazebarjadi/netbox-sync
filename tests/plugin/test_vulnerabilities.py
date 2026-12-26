"""Tests for passive vulnerability intelligence, correlation, independent schedules, views, permissions, and MCP."""
import json
from types import SimpleNamespace

import pytest
from django.contrib.auth.models import Permission
from django.contrib.contenttypes.models import ContentType
from django.db import connection
from django.test import Client
from django.urls import reverse

from netbox_sync.vuln import (
    compare_versions, correlate_advisory, extract_fingerprints, parse_version_tuple,
)
from netbox_sync.vuln.feeds import (
    AdvisoryRecord, fetch_cisco_psirt, fetch_cisa_kev, fetch_fortinet_psirt,
    fetch_nvd_api, fetch_vendor_feed, probe_feed,
)
from netbox_sync_plugin.credentials import CredentialStore
from netbox_sync_plugin.models import (
    DeviceVulnerability, SyncCredential, VulnerabilityAdvisory, VulnerabilityScanRun,
    VulnerabilitySource, VulnerabilityState,
)
from netbox_sync_plugin.template_extensions import (
    DeviceVulnerabilityExtension, VirtualMachineVulnerabilityExtension,
)
from netbox_sync_plugin.vuln_services import VulnerabilityService
from tests.plugin.configuration_test_support import (
    db_fixture as db, django_user_model_fixture as django_user_model,
    session_table, settings_fixture as native_urlconf,
)
from tests.plugin.test_configuration import configuration_tables


pytestmark = pytest.mark.usefixtures("configuration_tables", "native_urlconf", "session_table")


def _url(name, *args):
    return reverse("plugins:netbox_sync_plugin:" + name, args=args or None)


def _csrf_token(client, url):
    resp = client.get(url)
    return resp.cookies["csrftoken"].value


@pytest.fixture
def enc_env(monkeypatch):
    monkeypatch.setenv("NETBOX_SYNC_ENCRYPTION_KEYS", json.dumps({"test": CredentialStore.generate_key()}))
    monkeypatch.setenv("NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY", "test")


@pytest.fixture
def content_type_table():
    with connection.schema_editor() as editor:
        editor.create_model(ContentType)
    yield
    ContentType.objects.all().delete()
    with connection.schema_editor() as editor:
        editor.delete_model(ContentType)


@pytest.fixture
def admin_client(db, django_user_model, enc_env):
    user = django_user_model.objects.create_superuser(username="vuln-admin", password="test-password")
    client = Client(enforce_csrf_checks=True)
    client.force_login(user)
    client.user = user
    return client


def _fake_device(obj_id=101, name="fw-core-01", mfr="Fortinet", model="FortiGate-200F", cf=None):
    return SimpleNamespace(
        id=obj_id,
        name=name,
        site=SimpleNamespace(name="DC1"),
        role=SimpleNamespace(name="Firewall"),
        device_type=SimpleNamespace(model=model, manufacturer=SimpleNamespace(name=mfr)),
        platform=SimpleNamespace(name="FortiOS"),
        primary_ip4=SimpleNamespace(address="10.0.0.1/24"),
        custom_field_data=cf or {},
    )


def _fake_vm(obj_id=202, name="esx-app-01", guest_os="Ubuntu 22.04.3 LTS", platform_name=None):
    return SimpleNamespace(
        id=obj_id,
        name=name,
        site=SimpleNamespace(name="DC1"),
        role=SimpleNamespace(name="Server"),
        platform=SimpleNamespace(name=platform_name) if platform_name else None,
        primary_ip4=SimpleNamespace(address="10.0.1.10/24"),
        custom_field_data={"vc_guest_os": guest_os},
    )


def test_fingerprint_extraction_and_version_correlation():
    fg = _fake_device(101, "fw-edge", "Fortinet", "FortiGate-200F", {"fortigate_firmware": "v7.2.7 build1577"})
    cisco = _fake_device(102, "sw-core", "Cisco", "C9300-48P", {"cisco_firmware": "17.9.4a"})
    bios = _fake_device(103, "srv-01", "Dell", "PowerEdge R750", {"redfish_bios_version": "1.12.2"})
    vm = _fake_vm(202, "vm-db", "VMware Photon OS 4.0")

    fps = extract_fingerprints(devices=[fg, cisco, bios], vms=[vm])
    assert len(fps) == 3
    assert not any(fp.object_type == "virtual_machine" for fp in fps)
    fg_fp = next(fp for fp in fps if fp.device_name == "fw-edge")
    assert fg_fp.vendor == "fortinet"
    assert fg_fp.product == "fortios"
    assert fg_fp.version == "7.2.7"

    assert parse_version_tuple("7.2.7") < parse_version_tuple("7.2.8")
    assert compare_versions("7.2.7", "7.2.8") == -1
    assert compare_versions("17.9.4a", "17.9.4a") == 0

    ranges = [{"vendor": "fortinet", "product": "fortios", "version_start_including": "7.2.0", "version_end_excluding": "7.2.8"}]
    matched, conf = correlate_advisory(ranges, fg_fp, min_confidence="version_range")
    assert matched is True and conf == "version_range"

    patched_fp = extract_fingerprints(
        devices=[_fake_device(101, "fw-edge", "Fortinet", "FortiGate-200F", {"fortigate_firmware": "v7.2.8"})]
    )[0]
    matched_after, _ = correlate_advisory(ranges, patched_fp, min_confidence="version_range")
    assert matched_after is False

    # Model-only advisory shouldn't trigger unless min_confidence == "model_only"
    model_ranges = [{"vendor": "fortinet", "product": "fortios"}]
    assert correlate_advisory(model_ranges, fg_fp, min_confidence="version_range") == (False, "")
    assert correlate_advisory(model_ranges, fg_fp, min_confidence="model_only") == (True, "model_only")


def test_passive_feed_clients_mocked(monkeypatch):
    class FakeResp:
        def __init__(self, json_data=None, text_data="", status_code=200):
            self._json = json_data
            self.text = text_data
            self.status_code = status_code
            self.content = (text_data or json.dumps(json_data or {})).encode("utf-8")

        def raise_for_status(self):
            if self.status_code >= 400:
                raise RuntimeError(f"HTTP {self.status_code}")

        def json(self):
            return self._json

    class FakeSession:
        def __init__(self):
            self.headers = {}
            self.proxies = {}
            self.verify = True

        def get(self, url, params=None, headers=None, timeout=25):
            if "known_exploited" in url:
                return FakeResp({
                    "catalogVersion": "2026.12.22",
                    "vulnerabilities": [{
                        "cveID": "CVE-2024-21762",
                        "vendorProject": "Fortinet",
                        "product": "FortiOS",
                        "dateAdded": "2024-02-09",
                        "shortDescription": "Out-of-bounds write in FortiOS SSL VPN",
                        "requiredAction": "Upgrade to FortiOS 7.2.8+",
                    }],
                })
            if "nvd.nist.gov" in url:
                return FakeResp({
                    "vulnerabilities": [{
                        "cve": {
                            "id": "CVE-2023-20198",
                            "published": "2023-10-16T17:15:00Z",
                            "descriptions": [{"lang": "en", "value": "Cisco IOS XE web UI privilege escalation"}],
                            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 10.0, "baseSeverity": "CRITICAL"}}]},
                            "configurations": [{
                                "nodes": [{
                                    "cpeMatch": [{
                                        "vulnerable": True,
                                        "criteria": "cpe:2.3:o:cisco:ios_xe:*:*:*:*:*:*:*:*",
                                        "versionStartIncluding": "16.1.0",
                                        "versionEndExcluding": "17.9.4a",
                                    }]
                                }]
                            }],
                        }
                    }]
                })
            if "apix.cisco.com" in url:
                return FakeResp({
                    "advisories": [{
                        "cves": ["CVE-2023-20273"],
                        "sir": "High",
                        "cvssBaseScore": "7.2",
                        "summary": "Command injection vulnerability",
                        "publicationUrl": "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-iosxe",
                        "firstPublished": "2023-10-16",
                        "productNames": ["Cisco IOS XE Software 17.9.3"],
                    }]
                })
            if "fortinet" in url:
                rss = """<rss><channel><item><title>FG-IR-24-015 FortiOS CVE-2024-21762</title><description>SSL VPN issue</description><link>https://fortiguard.com</link><pubDate>Fri, 09 Feb 2024 00:00:00 GMT</pubDate></item></channel></rss>"""
                return FakeResp(text_data=rss)
            return FakeResp({
                "advisories": [{
                    "cve_id": "CVE-2026-9999",
                    "cvss_score": 8.1,
                    "severity": "high",
                    "fixed_version": "Upgrade to 7.2.8",
                    "affected_ranges": [{"vendor": "fortinet", "product": "fortios", "version_end_excluding": "7.2.8"}],
                }]
            })

        def post(self, url, data=None, timeout=25):
            return FakeResp({"access_token": "tok-123"})

    monkeypatch.setattr("netbox_sync.vuln.feeds._session", lambda verify_tls=True, proxy_url="": FakeSession())

    kev_recs, kev_cursor = fetch_cisa_kev("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
    assert kev_recs[0].cve_id == "CVE-2024-21762" and kev_recs[0].is_kev is True and kev_cursor == "2026.12.22"

    nvd_recs, _ = fetch_nvd_api("https://services.nvd.nist.gov/rest/json/cves/2.0", api_key="k")
    assert nvd_recs[0].cve_id == "CVE-2023-20198" and nvd_recs[0].cvss_score == 10.0

    cisco_recs, _ = fetch_cisco_psirt("https://apix.cisco.com/security/advisories/v2/OSType/iosxe", client_id="id", client_secret="sec")
    assert cisco_recs[0].cve_id == "CVE-2023-20273"

    fg_recs, _ = fetch_fortinet_psirt("https://filestore.fortinet.com/product-downloads/psirt/fortinet-psirt.rss")
    assert fg_recs[0].cve_id == "CVE-2024-21762"

    v_recs, _ = fetch_vendor_feed("https://mirror.local/advisories.json", api_token="abc")
    assert v_recs[0].cve_id == "CVE-2026-9999"

    ok, msg = probe_feed("nvd_api", "https://services.nvd.nist.gov/rest/json/cves/2.0")
    assert ok == "succeeded" and "200" in msg


def test_vulnerability_service_execute_correlates_and_automitigates(enc_env, monkeypatch):
    VulnerabilitySource.objects.create(
        name="Local Advisory Mirror",
        provider="vendor_feed",
        url="https://mirror.internal/advisories.json",
        enabled=True,
    )
    advisory_payload = [
        AdvisoryRecord(
            cve_id="CVE-2024-5555",
            cvss_score=9.8,
            severity="critical",
            is_kev=True,
            summary="Remote code execution in FortiOS < 7.2.8",
            fixed_version="7.2.8",
            reference_url="https://nvd.nist.gov/vuln/detail/CVE-2024-5555",
            affected_ranges=[{
                "vendor": "fortinet",
                "product": "fortios",
                "version_start_including": "7.2.0",
                "version_end_excluding": "7.2.8",
            }],
            provider="vendor_feed",
        )
    ]
    monkeypatch.setattr(
        "netbox_sync_plugin.vuln_services.fetch_vendor_feed",
        lambda url, **kw: (advisory_payload, "cursor-1"),
    )

    state_version = {"fw": "7.2.6"}
    svc = VulnerabilityService(
        inventory_fetcher=lambda: (
            [_fake_device(101, "fw-edge-01", "Fortinet", "FortiGate-200F", {"fortigate_firmware": state_version["fw"]})],
            [],
        )
    )

    # First scan detects vulnerable 7.2.6
    scan1 = VulnerabilityScanRun.objects.create(trigger="manual")
    svc.execute(scan1, use_lock=False)
    assert scan1.status == "succeeded"
    assert scan1.findings_open == 1
    assert scan1.findings_new == 1
    finding = DeviceVulnerability.objects.get()
    assert finding.advisory.cve_id == "CVE-2024-5555"
    assert finding.status == "open"
    assert finding.detected_version == "7.2.6"

    # A failed feed cannot confirm remediation even if inventory changed.
    state_version["fw"] = "7.2.8"
    with monkeypatch.context() as patch:
        def unavailable(*args):
            raise RuntimeError("offline")
        patch.setattr(svc, "_fetch_source", unavailable)
        svc.execute(VulnerabilityScanRun.objects.create(trigger="manual"), use_lock=False)
    finding.refresh_from_db()
    assert finding.status == "open"

    # Second scan with upgraded 7.2.8 automatically marks finding mitigated
    state_version["fw"] = "7.2.8"
    scan2 = VulnerabilityScanRun.objects.create(trigger="scheduled")
    svc.execute(scan2, use_lock=False)
    assert scan2.findings_mitigated == 1
    assert scan2.findings_open == 0
    finding.refresh_from_db()
    assert finding.status == "mitigated"
    assert finding.triage_note.startswith("Auto-mitigated")

    # Regression back to 7.2.6 automatically reopens the finding
    state_version["fw"] = "7.2.6"
    scan3 = VulnerabilityScanRun.objects.create(trigger="manual")
    svc.execute(scan3, use_lock=False)
    finding.refresh_from_db()
    assert finding.status == "open"


def test_independent_schedule_reconcile():
    fake_jobs = []

    class FakeJob:
        def __init__(self, interval=None):
            self.interval = interval
            self.status = "scheduled"
            self.scheduled = None
            self.deleted = False

        def delete(self):
            self.deleted = True
            fake_jobs.remove(self)

    class FakeQuerySet(list):
        def filter(self, **kwargs):
            if kwargs.get("interval__isnull") is False:
                return FakeQuerySet([j for j in self if j.interval is not None])
            return self

    class FakeRunner:
        @classmethod
        def get_jobs(cls, instance=None):
            return FakeQuerySet(fake_jobs)

        @classmethod
        def enqueue_once(cls, instance=None, interval=None, **kwargs):
            j = FakeJob(interval=interval)
            fake_jobs.append(j)
            return j

    svc = VulnerabilityService(job_runner=FakeRunner)
    state = svc.get_state()
    state.schedule_enabled = True
    state.interval_minutes = 360
    state.save()
    job = svc.reconcile_schedule(state)
    assert job is not None and len(fake_jobs) == 1 and state.last_enqueue_error == ""

    state.schedule_enabled = False
    state.save()
    svc.reconcile_schedule(state)
    assert len(fake_jobs) == 0


def test_permissions_views_triage_and_template_extension(monkeypatch, db, django_user_model, admin_client, content_type_table):
    from netbox_sync_plugin.models import SyncRun

    adv = VulnerabilityAdvisory.objects.create(
        cve_id="CVE-2025-1111",
        severity="critical",
        cvss_score=9.4,
        is_kev=True,
        summary="Critical auth bypass",
        reference_url="https://nvd.nist.gov/vuln/detail/CVE-2025-1111",
    )
    finding = DeviceVulnerability.objects.create(
        advisory=adv,
        object_kind="device",
        netbox_object_id=42,
        device_name="fw-branch-01",
        site_name="Branch",
        vendor="fortinet",
        model_name="FortiGate-60F",
        detected_version="7.2.4",
        match_confidence="version_range",
        status="open",
    )

    syncrun_ct, _ = ContentType.objects.get_or_create(app_label="netbox_sync_plugin", model="syncrun")
    devvuln_ct, _ = ContentType.objects.get_or_create(app_label="netbox_sync_plugin", model="devicevulnerability")
    perm_view_sync, _ = Permission.objects.get_or_create(
        codename="view_syncrun", content_type=syncrun_ct, defaults={"name": "Can view syncrun"}
    )
    perm_view_vuln, _ = Permission.objects.get_or_create(
        codename="view_devicevulnerability", content_type=devvuln_ct, defaults={"name": "Can view device vulnerability"}
    )
    perm_triage, _ = Permission.objects.get_or_create(
        codename="triage_devicevulnerability", content_type=devvuln_ct, defaults={"name": "Can triage device vulnerabilities"}
    )

    # Run history alone cannot grant access to vulnerability intelligence.
    viewer = django_user_model.objects.create_user(username="ro-viewer", password="pw")
    viewer.user_permissions.add(perm_view_sync)
    ro = Client(enforce_csrf_checks=True)
    ro.force_login(viewer)

    from netbox_sync_plugin.ui_context import control_center_context
    tabs = control_center_context(SimpleNamespace(user=viewer), active_tab="operations")["cc_tabs"]
    assert not any(tab["key"] == "vulnerabilities" for tab in tabs)
    assert ro.get(_url("vulnerabilities")).status_code == 403
    assert ro.get(_url("vulnerabilities_api")).status_code == 403
    viewer.user_permissions.add(perm_view_vuln)
    viewer = django_user_model.objects.get(pk=viewer.pk)
    monkeypatch.setattr("netbox_sync_plugin.vuln_access.visible_asset_ids",
                        lambda user, kind: [42] if kind == "device" else [43])
    hidden = DeviceVulnerability.objects.create(
        advisory=adv, object_kind="vm", netbox_object_id=42, device_name="private-vm")
    assert ro.get(_url("vulnerabilities")).status_code == 200
    ro_html = ro.get(_url("vulnerabilities")).content.decode("utf-8")
    tabs = control_center_context(SimpleNamespace(user=viewer), active_tab="operations")["cc_tabs"]
    assert next(t["badge"] for t in tabs if t["key"] == "vulnerabilities") == 1
    assert "private-vm" not in ro_html
    assert "CVE-2025-1111" in ro_html
    assert ro.get(_url("vulnerabilities_api")).json()["summary"]["open_total"] == 1
    assert 'data-vtab="findings"' in ro_html
    assert 'data-vtab="history"' in ro_html
    assert 'data-vtab="feeds"' not in ro_html
    assert 'vuln-drawer-backdrop' in ro_html
    status_json = ro.get(_url("vulnerabilities_status")).json()
    assert "has_active" in status_json
    assert status_json["open_total"] == 1

    admin_html = admin_client.get(_url("vulnerabilities")).content.decode("utf-8")
    assert 'data-vtab="feeds"' in admin_html
    assert 'vpane-feeds' in admin_html
    api_resp = ro.get(_url("vulnerabilities_api") + "?device=fw-branch")
    assert api_resp.status_code == 200
    assert api_resp.json()["count"] == 1

    # Read-only operator cannot triage, run scan, or manage feeds
    tok = _csrf_token(ro, _url("vulnerabilities"))
    assert ro.post(
        _url("vulnerability_triage", finding.uuid),
        {"status": "acknowledged", "confirm": "yes", "csrfmiddlewaretoken": tok},
    ).status_code == 403
    assert ro.post(
        _url("vulnerability_scan"),
        {"confirm": "yes", "csrfmiddlewaretoken": tok},
    ).status_code == 403
    assert ro.get(_url("vulnerability_feeds")).status_code == 403

    # Device template extension renders for authorized viewer, empty for anonymous
    ext = DeviceVulnerabilityExtension()
    ext.context = {"request": SimpleNamespace(user=viewer), "object": SimpleNamespace(pk=42, name="fw-branch-01")}
    html = ext.right_page()
    assert "CVE-2025-1111" in html and "7.2.4" in html

    ext.context = {"request": SimpleNamespace(user=None), "object": SimpleNamespace(pk=42, name="fw-branch-01")}
    assert ext.right_page() == ""

    # User with triage_devicevulnerability can triage only with confirm=yes
    triager = django_user_model.objects.create_user(username="sec-triager", password="pw")
    triager.user_permissions.add(perm_view_vuln, perm_triage)
    tc = Client(enforce_csrf_checks=True)
    tc.force_login(triager)
    t_tok = _csrf_token(tc, _url("vulnerabilities"))
    assert tc.post(_url("vulnerability_triage", hidden.uuid),
                   {"status": "acknowledged", "confirm": "yes", "csrfmiddlewaretoken": t_tok}).status_code == 404
    # Missing confirm=yes keeps finding open
    tc.post(_url("vulnerability_triage", finding.uuid), {"status": "acknowledged", "csrfmiddlewaretoken": t_tok})
    finding.refresh_from_db()
    assert finding.status == "open"
    # Confirmed triage updates finding
    resp = tc.post(
        _url("vulnerability_triage", finding.uuid),
        {"status": "acknowledged", "triage_note": "Patch window Friday", "confirm": "yes", "csrfmiddlewaretoken": t_tok},
    )
    assert resp.status_code == 302
    finding.refresh_from_db()
    assert finding.status == "acknowledged" and finding.triage_note == "Patch window Friday"

    # Superuser can add & toggle feed cleanly
    a_tok = _csrf_token(admin_client, _url("vulnerability_feeds"))
    add_resp = admin_client.post(
        _url("vulnerability_feed_add"),
        {
            "name": "Internal CISA Mirror",
            "provider": "cisa_kev",
            "url": "",
            "enabled": "on",
            "verify_tls": "on",
            "confirm": "yes",
            "csrfmiddlewaretoken": a_tok,
        },
    )
    assert add_resp.status_code == 302
    src = VulnerabilitySource.objects.get(name="Internal CISA Mirror")
    assert src.enabled is True
    admin_client.post(_url("vulnerability_feed_toggle", src.uuid), {"confirm": "yes", "csrfmiddlewaretoken": a_tok})
    src.refresh_from_db()
    assert src.enabled is False


def test_mcp_vulnerability_tools_read_only(monkeypatch):
    from netbox_sync_mcp import server

    monkeypatch.setenv("NETBOX_URL", "https://netbox.test")
    monkeypatch.setenv("MCP_NETBOX_TOKEN", "ro-token")

    captured = {}

    class FakeResp:
        def raise_for_status(self):
            return None

        def json(self):
            return {
                "summary": {"open_total": 1, "critical_count": 1, "kev_count": 1},
                "count": 1,
                "results": [{"cve_id": "CVE-2024-21762", "device_name": "fw-01"}],
            }

    def fake_get(url, headers=None, params=None, verify=True, timeout=30):
        captured["url"] = url
        captured["params"] = params
        return FakeResp()

    monkeypatch.setattr("netbox_sync_mcp.netbox_api.requests.get", fake_get)

    out = json.loads(server.netbox_device_vulnerabilities(device="fw-01"))
    assert captured["url"].endswith("/api/plugins/netbox-sync/vulnerabilities/")
    assert captured["params"]["device"] == "fw-01"
    assert out["results"][0]["cve_id"] == "CVE-2024-21762"

    summary = json.loads(server.netbox_vulnerability_summary())
    assert summary["summary"]["kev_count"] == 1


def test_nvd_round_robin_versioned_queries_and_cancel_queued_scan(admin_client, monkeypatch):
    # Verify NVD queries interleave vendors and use exact cpeName when version is present
    from netbox_sync.vuln.feeds import _nvd_targets_round_robin
    fps = [
        extract_fingerprints(devices=[_fake_device(1, "sw1", "Cisco", "C9300", {"cisco_firmware": "16.12.9"})])[0],
        extract_fingerprints(devices=[_fake_device(2, "sw2", "Cisco", "C9300", {"cisco_firmware": "15.2"})])[0],
        extract_fingerprints(devices=[_fake_device(3, "fw1", "Fortinet", "FortiGate-200F", {"fortigate_firmware": "7.2.14"})])[0],
        extract_fingerprints(devices=[_fake_device(4, "esx1", "VMware", "ESXi", {"vc_guest_os": ""})])[0]
        if False else SimpleNamespace(vendor="vmware", cpe_prefix="cpe:2.3:o:vmware:esxi", version="8.0"),
    ]
    ordered = _nvd_targets_round_robin(fps)
    assert [t[0] for t in ordered[:3]] == ["cisco", "fortinet", "vmware"]

    calls = []

    class FakeResp:
        status_code = 200

        def raise_for_status(self):
            return None

        def json(self):
            return {"totalResults": 1, "vulnerabilities": []}

    class FakeSess:
        headers = {}

        def get(self, url, params=None, timeout=25):
            calls.append(params)
            return FakeResp()

    monkeypatch.setattr("netbox_sync.vuln.feeds._session", lambda *args, **kw: FakeSess())
    monkeypatch.setattr("netbox_sync.vuln.feeds.time.sleep", lambda s: None)
    recs, cursor = fetch_nvd_api("https://services.nvd.nist.gov/rest/json/cves/2.0", fingerprints=fps, max_queries=3)
    assert cursor.startswith("v2:")
    assert any("cpeName" in c and "fortios:7.2.14" in c["cpeName"] for c in calls)

    # Cancel queued scan endpoint cleanly transitions queued -> cancelled
    scan = VulnerabilityScanRun.objects.create(trigger="manual", status="queued")
    tok = _csrf_token(admin_client, _url("vulnerabilities"))
    resp = admin_client.post(
        _url("vulnerability_scan_cancel", scan.pk),
        {"confirm": "yes", "csrfmiddlewaretoken": tok},
    )
    assert resp.status_code == 302
    scan.refresh_from_db()
    assert scan.status == "cancelled"


def test_extended_fingerprints_and_mikrotik_collector(monkeypatch):
    cam = _fake_device(301, "cam-gate-01", "Hikvision", "DS-2CD1143G0-I", {"cam_firmware": "V5.7.15"})
    ap = _fake_device(302, "ap-lobby-01", "Ubiquiti", "U7PG2", {"wap_firmware": "6.6.73"})
    mt = _fake_device(303, "rtr-branch-01", "MikroTik", "CCR2004", {"mikrotik_firmware": "7.15.3"})
    ftd = _fake_device(304, "ftd-edge-01", "Cisco", "Firepower 1120", {"ftd_firmware": "7.4.1"})
    fweb = _fake_device(305, "waf-edge-01", "Fortinet", "FortiWeb 1000E", {"fortiweb_firmware": "7.2.12"})
    vm25 = _fake_vm(306, "win25-app", "Microsoft Windows Server 2025 (64-bit)")
    vm_rocky = _fake_vm(307, "rocky-db", "Rocky Linux (64-bit)")

    fps = extract_fingerprints(devices=[cam, ap, mt, ftd, fweb], vms=[vm25, vm_rocky])
    by_name = {fp.device_name: fp for fp in fps}
    assert by_name["cam-gate-01"].vendor == "hikvision" and by_name["cam-gate-01"].version == "5.7.15"
    assert by_name["ap-lobby-01"].vendor == "ui" and by_name["ap-lobby-01"].version == "6.6.73"
    assert by_name["rtr-branch-01"].vendor == "mikrotik" and by_name["rtr-branch-01"].version == "7.15.3"
    assert by_name["ftd-edge-01"].product == "secure_firewall_threat_defense" and by_name["ftd-edge-01"].version == "7.4.1"
    assert by_name["waf-edge-01"].product == "fortiweb" and by_name["waf-edge-01"].version == "7.2.12"
    assert "win25-app" not in by_name and "rocky-db" not in by_name

    # OS-level advisory matches only when min_confidence allows os_family
    os_ranges = [{"vendor": "microsoft", "product": "windows_server_2025", "os_level": True}]
    os_fp = SimpleNamespace(vendor="microsoft", product="windows_server_2025", version="2025")
    assert correlate_advisory(os_ranges, os_fp, min_confidence="version_range") == (False, "")
    assert correlate_advisory(os_ranges, os_fp, min_confidence="os_family") == (True, "os_family")

    # MikroTik collector SSH parser
    from netbox_sync.collectors import mikrotik
    monkeypatch.setattr(mikrotik, "is_port_open", lambda ip, port, **kw: True)

    class FakeMtSess:
        def __init__(self, *a, **kw):
            pass

        def run(self, cmd):
            if "resource" in cmd:
                return "version: 7.15.3 (stable)\nboard-name: CCR2004-1G-12S+2XS\n"
            if "routerboard" in cmd:
                return "model: CCR2004-1G-12S+2XS\nserial-number: MT123456\n"
            return "name: rtr-hq-01\n"

        def close(self):
            pass

    monkeypatch.setattr(mikrotik, "MikroTikSession", FakeMtSess)
    probe = mikrotik.probe_mikrotik("192.0.2.50")
    assert probe["firmware"] == "7.15.3" and probe["serial"] == "MT123456" and probe["hostname"] == "rtr-hq-01"


def test_settings_authenticated_proxy_and_worker_resolution(admin_client):
    settings_url = _url("general_settings")
    proxy_post_url = _url("vulnerability_proxy_settings")
    tok = _csrf_token(admin_client, settings_url)

    html = admin_client.get(settings_url).content.decode("utf-8")
    assert "Vulnerability Check Proxy" in html

    # Save authenticated proxy in Settings
    resp = admin_client.post(
        proxy_post_url,
        {
            "proxy_url": "http://proxy.corp:3128",
            "proxy_username": "vuln-bot",
            "proxy_password": "s3cr3t@ProxyPassword",
            "confirm": "yes",
            "csrfmiddlewaretoken": tok,
        },
    )
    assert resp.status_code == 302

    state = VulnerabilityService.get_state()
    assert state.proxy_url == "http://proxy.corp:3128"
    assert state.proxy_credential is not None and state.proxy_credential.name == "VULN_PROXY_AUTH"

    # Settings HTML never leaks saved password
    after_html = admin_client.get(settings_url).content.decode("utf-8")
    assert "s3cr3t@ProxyPassword" not in after_html
    assert "Proxy username/password configured" in after_html

    # Worker resolves URL-encoded proxy credentials cleanly in memory
    src = VulnerabilitySource(name="Test", provider="cisa_kev", url="https://www.cisa.gov/kev.json")
    resolved = VulnerabilityService()._resolve_proxy(src)
    assert resolved == "http://vuln-bot:s3cr3t%40ProxyPassword@proxy.corp:3128"

    from netbox_sync_plugin.vuln_services import _scrub_proxy_secrets
    scrubbed = _scrub_proxy_secrets(f"Failed via {resolved}")
    assert "s3cr3t" not in scrubbed and "[redacted]@" in scrubbed

    # Clear proxy cleanly
    admin_client.post(proxy_post_url, {"clear_proxy": "on", "confirm": "yes", "csrfmiddlewaretoken": tok})
    state.refresh_from_db()
    assert state.proxy_url == "" and state.proxy_credential is None


def test_extended_vendor_and_os_feed_parsers(monkeypatch):
    from netbox_sync.vuln.feeds import (
        fetch_broadcom_vmsa, fetch_debian_tracker, fetch_hikvision_psirt,
        fetch_hpe_bulletin, fetch_microsoft_msrc, fetch_mikrotik_rss,
        fetch_osv_api, fetch_paloalto_api, fetch_redhat_sec,
        fetch_ubuntu_usn, fetch_ubiquiti_sec,
    )

    class FakeResp:
        def __init__(self, *, json_data=None, text_data="", headers=None, status_code=200):
            self._json = json_data
            self.text = text_data
            self.headers = headers or {}
            self.status_code = status_code

        def raise_for_status(self):
            return None

        def json(self):
            return self._json

    class FakeSess:
        headers = {}

        def get(self, url, params=None, headers=None, timeout=25, stream=False):
            if "paloaltonetworks" in url:
                return FakeResp(json_data=[{"cve": ["CVE-2024-3400"], "baseScore": 10.0, "title": "PAN-OS RCE"}])
            if "microsoft" in url and "updates" in url:
                return FakeResp(json_data={"value": [{"DocumentUrl": "https://api.msrc.microsoft.com/cvrf/doc1", "InitialReleaseDate": "2026-12-10"}]})
            if "cvrf/doc1" in url:
                return FakeResp(json_data={"Vulnerability": [{"CVE": "CVE-2026-2001", "Title": {"Value": "Win Server RCE"}}]})
            if "redhat" in url:
                return FakeResp(json_data=[{"CVE": "CVE-2026-3001", "cvss3_score": "7.8", "bugzilla_description": "Kernel bug"}])
            if "ubuntu" in url:
                return FakeResp(json_data={"notices": [{"title": "USN-1", "cves_ids": ["CVE-2026-4001"]}]})
            if "debian" in url:
                return FakeResp(json_data={"openssl": {"CVE-2026-5001": {"releases": {"bookworm": {"status": "open", "urgency": "high"}}}}})
            return FakeResp(text_data="<rss><channel><item><title>Advisory CVE-2026-1001</title><description>Brocade and ESXi</description></item></channel></rss>")

        def post(self, url, json=None, timeout=25):
            return FakeResp(json_data={"vulns": [{"id": "UBUNTU-CVE-2026-6001", "aliases": ["CVE-2026-6001"], "summary": "OSV bug"}]})

    monkeypatch.setattr("netbox_sync.vuln.feeds._session", lambda *a, **kw: FakeSess())

    assert fetch_paloalto_api("")[0][0].cve_id == "CVE-2024-3400"
    assert fetch_broadcom_vmsa("")[0][0].cve_id == "CVE-2026-1001"
    assert fetch_hpe_bulletin("")[0][0].cve_id == "CVE-2026-1001"
    assert fetch_hikvision_psirt("")[0][0].cve_id == "CVE-2026-1001"
    assert fetch_mikrotik_rss("")[0][0].cve_id == "CVE-2026-1001"
    assert fetch_ubiquiti_sec("")[0][0].cve_id == "CVE-2026-1001"
    assert fetch_microsoft_msrc("")[0][0].cve_id == "CVE-2026-2001"
    assert fetch_redhat_sec("")[0][0].cve_id == "CVE-2026-3001"
    assert fetch_ubuntu_usn("")[0][0].cve_id == "CVE-2026-4001"
    assert fetch_debian_tracker("")[0][0].cve_id == "CVE-2026-5001"
    assert fetch_osv_api("")[0][0].cve_id == "CVE-2026-6001"


def test_mikrotik_content_encoded_and_nvd_cna_vendor_feeds(monkeypatch):
    import requests
    from netbox_sync.vuln.feeds import (
        DEFAULT_FEED_URLS, fetch_broadcom_vmsa, fetch_hikvision_psirt,
        fetch_hpe_bulletin, fetch_mikrotik_rss, probe_feed,
    )

    class Resp:
        def __init__(self, *, json_data=None, text_data="", content_type="application/json", status_code=200):
            self._json = json_data
            self.text = text_data
            self.content = text_data.encode("utf-8")
            self.headers = {"Content-Type": content_type}
            self.status_code = status_code

        def raise_for_status(self):
            return None

        def json(self):
            return self._json

    seen_calls = []

    class Sess:
        headers = {}

        def get(self, url, params=None, headers=None, timeout=25, stream=False):
            seen_calls.append((url, params, dict(self.headers)))
            if "mikrotik.com" in url:
                rss = (
                    '<rss xmlns:content="http://purl.org/rss/1.0/modules/content/">'
                    "<channel><item><title>RouterOS 7.24.8</title>"
                    "<description>Summary only</description>"
                    "<content:encoded>&lt;p&gt;Fixed CVE-2026-99362 and CVE-2026-99744&lt;/p&gt;</content:encoded>"
                    "</item></channel></rss>"
                )
                return Resp(text_data=rss, content_type="application/rss+xml")
            if "support.hpe.com" in url:
                raise requests.ReadTimeout("timeout")
            if "services.nvd.nist.gov" in url:
                if params and params.get("startIndex") == 20:
                    payload = {
                        "totalResults": 120,
                        "vulnerabilities": [{"cve": {"id": "CVE-2026-8888", "descriptions": [{"lang": "en", "value": "Newest tail"}]}}],
                    }
                    return Resp(json_data=payload, text_data='{"totalResults": 120}')
                payload = {
                    "totalResults": 120 if "security@vmware.com" in url else 1,
                    "vulnerabilities": [{"cve": {"id": "CVE-2026-7777", "descriptions": [{"lang": "en", "value": "CNA CVE"}]}}],
                }
                return Resp(json_data=payload, text_data='{"totalResults": 1}')
            return Resp(text_data="<rss></rss>", content_type="application/rss+xml")

    monkeypatch.setattr("netbox_sync.vuln.feeds._session", lambda *a, **kw: Sess())
    monkeypatch.setattr("netbox_sync.vuln.feeds.time.sleep", lambda *_: None)

    mt_recs, _ = fetch_mikrotik_rss(DEFAULT_FEED_URLS["mikrotik_rss"])
    assert [r.cve_id for r in mt_recs] == ["CVE-2026-99362", "CVE-2026-99744"]

    vm_recs, _ = fetch_broadcom_vmsa("", api_key="nvd-secret")
    assert vm_recs[0].cve_id == "CVE-2026-8888"
    assert vm_recs[0].provider == "broadcom_vmsa"
    assert vm_recs[0].affected_ranges == [{"vendor": "vmware", "product": "esxi"}]

    hk_recs, _ = fetch_hikvision_psirt("")
    assert hk_recs[0].cve_id == "CVE-2026-7777"
    assert hk_recs[0].affected_ranges == [{"vendor": "hikvision", "product": "ip_camera_firmware"}]

    from netbox_sync.vuln.feeds import fetch_ubiquiti_sec
    ui_recs, _ = fetch_ubiquiti_sec("")
    assert ui_recs[0].cve_id == "CVE-2026-7777"
    assert ui_recs[0].affected_ranges == [{"vendor": "ui", "product": "unifi_network_application"}]

    hpe_recs, _ = fetch_hpe_bulletin("")
    assert hpe_recs[0].cve_id == "CVE-2026-7777"
    assert hpe_recs[0].provider == "hpe_bulletin"
    assert hpe_recs[0].affected_ranges == [{"vendor": "hpe", "product": "proliant_system_rom"}]

    status_val, msg = probe_feed("hikvision_psirt", DEFAULT_FEED_URLS["hikvision_psirt"], api_key="k1")
    assert status_val == "succeeded" and "HTTP 200" in msg
    assert seen_calls[-1][1] == {"resultsPerPage": 1}


def test_migration_0009_updates_only_unmodified_legacy_urls():
    import importlib
    from netbox_sync_plugin.models import VulnerabilitySource

    mig = importlib.import_module("netbox_sync_plugin.migrations.0009_update_vendor_feed_urls")
    VulnerabilitySource.objects.update_or_create(
        provider="ubiquiti_sec",
        defaults={"name": "Ubiquiti Security Advisories", "url": "https://community.ui.com/rss/security-advisories"},
    )
    VulnerabilitySource.objects.update_or_create(
        provider="hikvision_psirt",
        defaults={"name": "Hikvision Security Advisories", "url": "https://mirror.internal/hikvision-custom.json"},
    )
    from django.apps import apps
    from django.db import connection
    mig.update_vendor_feed_urls(apps, connection.schema_editor())

    assert VulnerabilitySource.objects.get(provider="ubiquiti_sec").url == (
        "https://community.ui.com/rss/releases/Security/f3f45fa2-1784-4594-b48d-28baf317b208"
    )
    assert VulnerabilitySource.objects.get(provider="hikvision_psirt").url == (
        "https://mirror.internal/hikvision-custom.json"
    )


def test_job_linked_models_resolve_action_urls_without_no_reverse_match():
    import pytest
    from django.urls import NoReverseMatch
    from netbox_sync_plugin.models import (
        SyncConfigurationRevision, SyncConnectionTest, SyncState,
        VulnerabilitySource, VulnerabilityState,
    )

    v_state, _ = VulnerabilityState.objects.get_or_create(key="default")
    s_state, _ = SyncState.objects.get_or_create(key="default")
    v_src, _ = VulnerabilitySource.objects.update_or_create(
        provider="cisa_kev",
        defaults={"name": "CISA KEV Catalog", "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"},
    )
    rev = SyncConfigurationRevision.objects.create(number=999, payload={}, status="active")
    chk = SyncConnectionTest.objects.create(target="netbox", addresses=[])

    assert v_state.get_absolute_url() == "/plugins/netbox-sync/vulnerabilities/"
    assert v_state._get_action_url("jobs", False, {"pk": v_state.pk}) == "/plugins/netbox-sync/vulnerabilities/"
    assert VulnerabilityState._get_action_url("jobs", False, {"pk": 1}) == "/plugins/netbox-sync/vulnerabilities/"
    assert s_state._get_action_url("jobs", False, {"pk": s_state.pk}) == "/plugins/netbox-sync/operations/"
    assert v_src._get_action_url("jobs", False, {"pk": v_src.pk}) == "/plugins/netbox-sync/vulnerabilities/feeds/"
    assert rev._get_action_url("jobs", False, {"pk": rev.pk}) == "/plugins/netbox-sync/settings/history/"
    assert chk._get_action_url("jobs", False, {"pk": chk.pk}) == "/plugins/netbox-sync/tests/"
    assert str(s_state) == "NetBox synchronization"
    assert str(v_state) == "Vulnerability intelligence"
    assert str(chk) == "Connection test netbox"

    with pytest.raises(NoReverseMatch):
        v_state._get_action_url("delete", False, {"pk": v_state.pk})
    with pytest.raises(NoReverseMatch):
        v_state._get_action_url("jobs", True, {"pk": v_state.pk})


def test_nvd_per_branch_affected_data_prevents_fortios_cross_branch_false_positive():
    from netbox_sync.vuln import correlate_advisory
    from netbox_sync.vuln.feeds import _parse_nvd_payload
    from netbox_sync.vuln.fingerprint import DeviceFingerprint

    payload = {
        "vulnerabilities": [{
            "cve": {
                "id": "CVE-2025-61624",
                "descriptions": [{"lang": "en", "value": "FortiOS 7.2.0..7.2.13 path traversal"}],
                "affected": [{
                    "source": "psirt@fortinet.com",
                    "affectedData": [{
                        "vendor": "Fortinet",
                        "product": "FortiOS",
                        "defaultStatus": "unaffected",
                        "cpes": ["cpe:2.3:o:fortinet:fortios:7.2.13:*:*:*:*:*:*:*"],
                        "versions": [
                            {"version": "7.6.0", "lessThanOrEqual": "7.6.4", "status": "affected"},
                            {"version": "7.4.0", "lessThanOrEqual": "7.4.9", "status": "affected"},
                            {"version": "7.2.0", "lessThanOrEqual": "7.2.13", "status": "affected"},
                            {"version": "7.0.0", "lessThanOrEqual": "7.0.19", "status": "affected"},
                            {"version": "6.4.0", "lessThanOrEqual": "6.4.16", "status": "affected"},
                        ],
                    }],
                }],
                "configurations": [{
                    "nodes": [{
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*",
                                "versionStartIncluding": "6.4.0",
                                "versionEndExcluding": "7.4.10",
                            },
                        ],
                    }],
                }],
            }
        }]
    }
    rec = _parse_nvd_payload(payload)[0]
    fp_7214 = DeviceFingerprint("device", 1, "Afranet-R17-FW-01", "192.168.16.1", "DC", "fortigate", "fortinet", "fortios", "7.2.14", "cpe:2.3:o:fortinet:fortios", "v7.2.14")
    fp_7213 = DeviceFingerprint("device", 2, "Old-FW", "192.168.16.2", "DC", "fortigate", "fortinet", "fortios", "7.2.13", "cpe:2.3:o:fortinet:fortios", "v7.2.13")
    fp_749 = DeviceFingerprint("device", 3, "Mid-FW", "192.168.16.3", "DC", "fortigate", "fortinet", "fortios", "7.4.9", "cpe:2.3:o:fortinet:fortios", "v7.4.9")

    assert correlate_advisory(rec.affected_ranges, fp_7214)[0] is False
    assert correlate_advisory(rec.affected_ranges, fp_7213) == (True, "version_range")
    assert correlate_advisory(rec.affected_ranges, fp_749) == (True, "version_range")


def test_run_vulnerability_scan_view_post_enqueues_and_redirects(admin_client, monkeypatch):
    from netbox_sync_plugin.models import VulnerabilityScanRun

    fake_scan = VulnerabilityScanRun.objects.create(status="queued", trigger="manual")
    fake_scan.newly_enqueued = True
    monkeypatch.setattr(
        "netbox_sync_plugin.vuln_views.VulnerabilityService.enqueue_manual",
        lambda self, requester, confirm: fake_scan,
    )
    tok = _csrf_token(admin_client, _url("vulnerabilities"))
    resp = admin_client.post(_url("vulnerability_scan"), {"confirm": "yes", "csrfmiddlewaretoken": tok})
    assert resp.status_code == 302
    assert resp["Location"].endswith("/plugins/netbox-sync/vulnerabilities/")


def test_hpe_ilo_firmware_collection_and_generation_correlation():
    from netbox_sync.collectors.redfish import _read_bmc_firmware

    class FakeRF:
        def get(self, path):
            if path == "/redfish/v1/Managers/":
                return {"Members": [{"@odata.id": "/redfish/v1/Managers/1"}]}
            return {
                "Model": "iLO 5",
                "FirmwareVersion": "2.70",
                "Oem": {"Hpe": {"ManagerType": "iLO 5"}},
            }

    assert _read_bmc_firmware(FakeRF()) == "iLO 5 v2.70"

    srv = _fake_device(
        201,
        "Afra-Host-04",
        "HPE",
        "HPE DL380 G10",
        {"redfish_enabled": True, "redfish_bios_version": "U30 v2.90 (07/20/2023)", "redfish_ilo_firmware": "iLO 5 v2.70"},
    )
    fps = extract_fingerprints(devices=[srv])
    by_prod = {fp.product: fp for fp in fps}
    assert by_prod["proliant_system_rom"].version == "2.90"
    assert by_prod["integrated_lights-out_5_firmware"].version == "2.70"

    ilo5_range = [{"vendor": "hpe", "product": "integrated_lights-out_5_firmware", "version_end_excluding": "2.71"}]
    ilo4_range = [{"vendor": "hp", "product": "integrated_lights-out_4_firmware", "version_end_excluding": "2.80"}]
    assert correlate_advisory(ilo5_range, by_prod["integrated_lights-out_5_firmware"]) == (True, "version_range")
    assert correlate_advisory(ilo5_range, by_prod["proliant_system_rom"])[0] is False
    assert correlate_advisory(ilo4_range, by_prod["integrated_lights-out_5_firmware"])[0] is False


def test_unifi_ap_and_controller_product_aliases():
    console = _fake_device(301, "unifi-ctrl", "Ubiquiti", "UniFi OS Console", {"unifi_enabled": True, "unifi_version": "7.4.150"})
    ap = _fake_device(302, "Ahwaz_AP1", "Ubiquiti", "U7PG2", {"wap_firmware": "5.2.5.12000"})

    c_fp = extract_fingerprints(devices=[console])[0]
    ap_fp = extract_fingerprints(devices=[ap])[0]

    assert correlate_advisory([{"vendor": "ui", "product": "unifi_network_controller", "version_end_excluding": "7.4.156"}], c_fp) == (True, "version_range")
    assert correlate_advisory([{"vendor": "ubiquiti_networks", "product": "unifi_ap_ac_lite_firmware", "version_end_including": "5.2.7"}], ap_fp) == (True, "version_range")
    assert correlate_advisory([{"vendor": "ui", "product": "u6-lr_firmware", "version_end_excluding": "6.6.65"}], ap_fp) == (True, "version_range")
    assert correlate_advisory([{"vendor": "ui", "product": "unifi_os", "version_end_excluding": "8.0.0"}], c_fp)[0] is False


def test_cisco_ftd_and_fmc_version_and_aliases():
    from netbox_sync.collectors.ftd import _parse_fmc_version

    ver, host = _parse_fmc_version({"items": [{"serverVersion": "7.6.0 (build 1749)", "hostname": "Cisco-FMC"}]})
    assert ver == "7.6.0 (build 1749)" and host == "Cisco-FMC"

    ftd_dev = _fake_device(
        401,
        "Afra-FTD-01",
        "Cisco",
        "Cisco Secure Firewall 3110 Threat Defense",
        {"ftd_ip": "192.168.19.2", "ftd_firmware": "7.6.6"},
    )
    fmc_vm = _fake_vm(402, "Cisco-FMC", "Other 2.6.x Linux (64-bit)")
    fmc_vm.custom_fields = {"fmc_firmware": ver}
    fmc_vm.custom_field_data = {"fmc_firmware": ver}

    fps = extract_fingerprints(devices=[ftd_dev], vms=[fmc_vm])
    by_name = {fp.device_name: fp for fp in fps}
    assert by_name["Afra-FTD-01"].product == "secure_firewall_threat_defense"
    assert by_name["Afra-FTD-01"].cpe_prefix == "cpe:2.3:a:cisco:secure_firewall_threat_defense"
    assert by_name["Afra-FTD-01"].version == "7.6.6"
    assert by_name["Cisco-FMC"].product == "secure_firewall_management_center"
    assert by_name["Cisco-FMC"].cpe_prefix == "cpe:2.3:a:cisco:secure_firewall_management_center"
    assert by_name["Cisco-FMC"].version == "7.6.0"

    assert correlate_advisory(
        [{"vendor": "cisco", "product": "cisco_secure_firewall_threat_defense_(ftd)", "version_end_excluding": "7.6.7"}],
        by_name["Afra-FTD-01"],
    ) == (True, "version_range")
    assert correlate_advisory(
        [{"vendor": "cisco", "product": "firepower_threat_defense", "version_end_excluding": "7.6.7"}],
        by_name["Afra-FTD-01"],
    ) == (True, "version_range")
    assert correlate_advisory(
        [{"vendor": "cisco", "product": "cisco_secure_firewall_management_center_(fmc)", "version": "7.6.0"}],
        by_name["Cisco-FMC"],
    ) == (True, "exact_cpe")
    assert correlate_advisory(
        [{"vendor": "cisco", "product": "firepower_management_center", "version_end_excluding": "7.6.1"}],
        by_name["Cisco-FMC"],
    ) == (True, "version_range")
    assert correlate_advisory(
        [{"vendor": "cisco", "product": "adaptive_security_appliance_software", "version_end_excluding": "9.10"}],
        by_name["Afra-FTD-01"],
    )[0] is False


def test_nvd_product_priority_and_partial_timeout_resilience(monkeypatch):
    import requests
    from netbox_sync.vuln.feeds import _nvd_targets_round_robin

    sw1 = _fake_device(501, "sw1", "Cisco", "C9300", {"cisco_firmware": "17.9.4"})
    sw2 = _fake_device(502, "sw2", "Cisco", "C9300", {"cisco_firmware": "16.12.9"})
    ftd = _fake_device(503, "ftd1", "Cisco", "Cisco Secure Firewall 3110 Threat Defense", {"ftd_firmware": "7.6.6"})
    fmc = _fake_vm(504, "Cisco-FMC", "Other 2.6.x Linux (64-bit)")
    fmc.custom_fields = {"fmc_firmware": "7.6.6"}
    fmc.custom_field_data = {"fmc_firmware": "7.6.6"}
    guest_vm_obj = _fake_vm(505, "ubuntu-vm", "Ubuntu Linux (64-bit)")
    assert extract_fingerprints([], vms=[guest_vm_obj]) == []

    fps = extract_fingerprints(devices=[sw1, sw2, ftd], vms=[fmc])
    guest_fp = SimpleNamespace(
        object_type="virtual_machine",
        family="vcenter",
        vendor="canonical",
        cpe_prefix="cpe:2.3:o:canonical:ubuntu_linux",
        version="22.04",
    )
    ordered = _nvd_targets_round_robin(fps + [guest_fp])
    # Guest OS VMs come after infrastructure appliances and FTD/FMC sit ahead of duplicate ios_xe versions
    assert ordered[-1][1] == "cpe:2.3:o:canonical:ubuntu_linux"
    ftd_idx = next(i for i, t in enumerate(ordered) if "secure_firewall_threat_defense" in t[1])
    fmc_idx = next(i for i, t in enumerate(ordered) if "secure_firewall_management_center" in t[1])
    assert ftd_idx < len(ordered) - 1 and fmc_idx < len(ordered) - 1

    class FakeResp:
        status_code = 200

        def __init__(self, cve_id):
            self._cve = cve_id

        def raise_for_status(self):
            return None

        def json(self):
            return {
                "totalResults": 1,
                "vulnerabilities": [{
                    "cve": {
                        "id": self._cve,
                        "descriptions": [{"lang": "en", "value": "test"}],
                        "configurations": [{
                            "nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:cisco:secure_firewall_threat_defense:7.6.6:*:*:*:*:*:*:*"}]}]
                        }],
                    }
                }],
            }

    calls = {"n": 0}

    class FakeSess:
        headers = {}

        def get(self, url, params=None, timeout=45):
            calls["n"] += 1
            if calls["n"] >= 2:
                raise requests.ReadTimeout("simulated read timeout")
            return FakeResp("CVE-2026-20102")

    monkeypatch.setattr("netbox_sync.vuln.feeds._session", lambda *a, **kw: FakeSess())
    monkeypatch.setattr("netbox_sync.vuln.feeds.time.sleep", lambda s: None)
    recs, cursor = fetch_nvd_api(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        fingerprints=extract_fingerprints(devices=[ftd, sw1]),
        last_cursor="v2:2026-01-01T00:00:00Z:old",
        max_queries=2,
    )
    assert [r.cve_id for r in recs] == ["CVE-2026-20102"]
    assert cursor == "v2:2026-01-01T00:00:00Z:old"


def test_unverified_vm_os_findings_are_auto_mitigated_and_verified_fmc_kept(monkeypatch):
    VulnerabilitySource.objects.all().delete()
    adv_os = VulnerabilityAdvisory.objects.create(
        cve_id="CVE-2025-99991",
        severity="high",
        affected_ranges=[{"vendor": "debian", "product": "debian_linux", "version": "11"}],
    )
    adv_fmc = VulnerabilityAdvisory.objects.create(
        cve_id="CVE-2025-99992",
        severity="critical",
        affected_ranges=[{"vendor": "cisco", "product": "secure_firewall_management_center", "version": "7.6.6"}],
    )
    DeviceVulnerability.objects.create(
        advisory=adv_os,
        object_kind="vm",
        netbox_object_id=601,
        device_name="debian-guest",
        vendor="debian",
        model_name="Debian GNU/Linux 11 (64-bit)",
        detected_version="11",
        match_confidence="exact_cpe",
        status="open",
    )
    vm_guest = _fake_vm(601, "debian-guest", "Debian GNU/Linux 11 (64-bit)")
    vm_fmc = _fake_vm(602, "Cisco-FMC", "Other 2.6.x Linux (64-bit)")
    vm_fmc.custom_fields = {"fmc_firmware": "7.6.6 (build 115)"}
    vm_fmc.custom_field_data = {"fmc_firmware": "7.6.6 (build 115)"}

    svc = VulnerabilityService(inventory_fetcher=lambda: ([], [vm_guest, vm_fmc]))
    scan = VulnerabilityScanRun.objects.create(trigger="manual", status="queued")
    svc.execute(scan, use_lock=False)
    scan.refresh_from_db()
    assert scan.status == "succeeded"

    f_os = DeviceVulnerability.objects.get(advisory=adv_os, object_kind="vm", netbox_object_id=601)
    assert f_os.status == "mitigated"
    assert "retired" in f_os.triage_note

    f_fmc = DeviceVulnerability.objects.get(advisory=adv_fmc, object_kind="vm", netbox_object_id=602)
    assert f_fmc.status == "open"


def test_cisco_ios_train_parsing_and_iosxe_false_positive_prevention():
    from netbox_sync.vuln.feeds import _format_nvd_cpe_version
    from netbox_sync.vuln.fingerprint import extract_clean_version

    assert extract_clean_version("15.2(2)E7") == "15.2(2)e7"
    assert extract_clean_version("15.0(2)EX5") == "15.0(2)ex5"
    assert extract_clean_version("U30 v2.90 (07/20/2023)") == "2.90"
    assert extract_clean_version("7.6.0 (build 1749)") == "7.6.0"

    assert _format_nvd_cpe_version("cpe:2.3:o:cisco:ios", "15.2(7)e10") == r"15.2\(7\)e10"
    assert _format_nvd_cpe_version("cpe:2.3:o:cisco:ios_xe", "17.09.05") == "17.9.5"
    assert _format_nvd_cpe_version("cpe:2.3:o:cisco:ios_xe", "17.18.04") == "17.18.4"
    assert _format_nvd_cpe_version("cpe:2.3:o:cisco:ios_xe", "17.09.04a") == "17.9.4a"

    sw_ios = _fake_device(701, "Ahvaz-SW", "Cisco", "WS-C2960X-48TS-L", {"cisco_firmware": "15.2(7)E10"})
    sw_xe = _fake_device(702, "Core-C9200L", "Cisco", "C9200L-48T-4X", {"cisco_firmware": "17.18.04"})
    fps = {fp.device_name: fp for fp in extract_fingerprints([sw_ios, sw_xe])}

    ios_fp = fps["Ahvaz-SW"]
    xe_fp = fps["Core-C9200L"]
    assert ios_fp.product == "ios" and ios_fp.version == "15.2(7)e10"
    assert xe_fp.product == "ios_xe" and xe_fp.version == "17.18.04"

    # Generic base 15.2 exact_cpe and other IOS trains (T/S/M) must not match Catalyst E-train 15.2(7)e10
    assert correlate_advisory([{"vendor": "cisco", "product": "ios", "version": "15.2"}], ios_fp) == (False, "")
    assert correlate_advisory([{"vendor": "cisco", "product": "ios", "version_end_including": r"15.4\(1\)t"}], ios_fp) == (False, "")
    assert correlate_advisory([{"vendor": "cisco", "product": "ios", "version_end_including": r"15.9\(3\)m11"}], ios_fp) == (False, "")
    # Same E-train match and exact match work
    assert correlate_advisory([{"vendor": "cisco", "product": "ios", "version": r"15.2\(7\)e10"}], ios_fp) == (True, "exact_cpe")
    assert correlate_advisory(
        [{"vendor": "cisco", "product": "ios", "version_start_including": "15.2(7)e", "version_end_excluding": "15.2(7)e11"}],
        ios_fp,
    ) == (True, "version_range")

    # Classic IOS must never match IOS XE products
    assert correlate_advisory([{"vendor": "cisco", "product": "ios_xe", "version_end_including": "15.4(3)s"}], ios_fp) == (False, "")
    assert correlate_advisory([{"vendor": "cisco", "product": "cisco_ios_xe_software", "version": "15.2(7)e10"}], ios_fp) == (False, "")

    # Unbounded start-only range (CVE-2019-12660) must not trigger under version_range policy
    unbounded_12660 = [{"vendor": "cisco", "product": "ios_xe", "version_start_including": "16.1.1"}]
    assert correlate_advisory(unbounded_12660, xe_fp, min_confidence="version_range") == (False, "")
    assert correlate_advisory(unbounded_12660, xe_fp, min_confidence="os_family") == (True, "os_family")


def test_brocade_san_and_hpe_msa_storage_matching():
    san = _fake_device(
        801,
        "Afra-SANSwitch-01",
        "Brocade",
        "170.5",
        {"san_switch_enabled": True, "san_switch_firmware": "v9.1.1d1"},
    )
    msa2042 = _fake_device(
        802,
        "Afra-Primary Storage(MSA 2042)",
        "HP",
        "HPE MSA 2040",
        {"storage_enabled": True, "storage_firmware": "GL225P002-02"},
    )
    msa2052 = _fake_device(
        803,
        "Afra-tertiary-Storage(MSA 2052)",
        "HPE",
        "HPE MSA 2050",
        {"storage_enabled": True, "storage_firmware": "VL270P008"},
    )
    msa2062 = _fake_device(
        804,
        "Afra-Secondary Storage(MSA 2062)",
        "HPE",
        "MSA 2060 FC",
        {"storage_enabled": True, "storage_firmware": "IN210P002"},
    )
    fps = {fp.device_name: fp for fp in extract_fingerprints([san, msa2042, msa2052, msa2062])}

    san_fp = fps["Afra-SANSwitch-01"]
    assert san_fp.vendor == "broadcom" and san_fp.product == "fabric_operating_system" and san_fp.version == "9.1.1d1"
    assert correlate_advisory(
        [{"vendor": "broadcom", "product": "fabric_operating_system", "version_start_including": "9.1.0", "version_end_excluding": "9.1.1d7"}],
        san_fp,
    ) == (True, "version_range")
    assert correlate_advisory(
        [{"vendor": "brocade", "product": "fabric_os", "version_end_excluding": "9.2.0"}],
        san_fp,
    ) == (True, "version_range")

    assert fps["Afra-Primary Storage(MSA 2042)"].product == "msa_2040_san_storage_firmware"
    assert fps["Afra-Primary Storage(MSA 2042)"].version == "gl225p002-02"
    assert fps["Afra-tertiary-Storage(MSA 2052)"].product == "msa_2050_san_storage_firmware"
    assert fps["Afra-tertiary-Storage(MSA 2052)"].version == "vl270p008"
    assert fps["Afra-Secondary Storage(MSA 2062)"].product == "msa_2060_storage_firmware"
    assert fps["Afra-Secondary Storage(MSA 2062)"].version == "in210p002"

    # CVE-2023-30910 (< IN210R004) matches MSA 2062 IN210P002 cleanly without cross-matching 2042/2052
    cve_30910 = [
        {"vendor": "hewlett_packer_enterprise_(hpe)", "product": "hpe_msa_controller", "version_start_including": "0", "version_end_excluding": "in210r004"},
        {"vendor": "hpe", "product": "msa_2060_storage_firmware", "version_end_excluding": "in210r004"},
    ]
    assert correlate_advisory(cve_30910, fps["Afra-Secondary Storage(MSA 2062)"]) == (True, "version_range")
    assert correlate_advisory(cve_30910, fps["Afra-Primary Storage(MSA 2042)"]) == (False, "")
    assert correlate_advisory(cve_30910, fps["Afra-tertiary-Storage(MSA 2052)"]) == (False, "")

    # CVE-2017-8959 (<= GL220P008) should not match patched GL225P002-02 or MSA 2050 VL270P008
    msa_range_2017 = [{"vendor": "hp", "product": "msa_2040_san_storage_firmware", "version_end_including": "gl220p008"}]
    assert correlate_advisory(msa_range_2017, fps["Afra-Primary Storage(MSA 2042)"]) == (False, "")
    assert correlate_advisory(msa_range_2017, fps["Afra-tertiary-Storage(MSA 2052)"]) == (False, "")
    # An unpatched GL225 build matches <= gl225p008 cleanly, while cross-train MSA advisories never leak
    assert correlate_advisory(
        [{"vendor": "hp", "product": "msa_2040_san_storage_firmware", "version_end_including": "gl225p008"}],
        fps["Afra-Primary Storage(MSA 2042)"],
    ) == (True, "version_range")
    assert correlate_advisory(
        [{"vendor": "hpe", "product": "msa_storage", "version_end_including": "vl270p009"}],
        fps["Afra-Primary Storage(MSA 2042)"],
    ) == (False, "")


def test_nvr_and_camera_separation_and_prefixed_bounds():
    dh_nvr = _fake_device(901, "NVR-01", "Dahua", "DH-NVR2108HS-S2", {"nvr_firmware": "4.002.0000000.3"})
    dh_cam = _fake_device(902, "Cam-01", "Dahua", "DH-IPC-HFW2531", {"cam_firmware": "1213.8.8.231103"})
    hk_cam = _fake_device(903, "Cam-02", "Hikvision", "DS-2CD2046G2-IU", {"cam_firmware": "5.7.21"})
    unv_nvr = _fake_device(904, "UNV-01", "Uniview", "NVR301-04S2-P4", {"nvr_firmware": "3610.23.9.210601"})

    fps = {fp.device_name: fp for fp in extract_fingerprints([dh_nvr, dh_cam, hk_cam, unv_nvr])}
    assert fps["NVR-01"].product == "nvr_firmware"
    assert fps["Cam-01"].product == "ip_camera_firmware"
    assert fps["Cam-02"].product == "ip_camera_firmware"
    assert fps["UNV-01"].product == "nvr_firmware"

    # CVE-2017-3223 uses dh_ipc-... prefix bounds and ip_camera_firmware — must not match numeric NVR/camera versions
    cve_3223 = [
        {"vendor": "dahuasecurity", "product": "ip_camera_firmware", "version_end_excluding": "dh_ipc-ack-themis_eng_p_v2.400.0000.14.r.20170713.bin"},
    ]
    assert correlate_advisory(cve_3223, fps["NVR-01"]) == (False, "")
    assert correlate_advisory(cve_3223, fps["Cam-01"]) == (False, "")

    # NVR and IP camera advisories stay strictly separated
    assert correlate_advisory(
        [{"vendor": "dahua", "product": "ip_camera_firmware", "version_end_excluding": "5.0.0"}],
        fps["NVR-01"],
    ) == (False, "")
    assert correlate_advisory(
        [{"vendor": "dahua", "product": "nvr", "version_end_excluding": "5.0.0"}],
        fps["NVR-01"],
    ) == (True, "version_range")

    # Model-specific Hikvision / Uniview CPE matches when model matches and version is in range
    assert correlate_advisory(
        [{"vendor": "hikvision", "product": "ds-2cd2046g2-iu\\/sl_firmware", "version_end_excluding": "5.7.22"}],
        fps["Cam-02"],
    ) == (True, "version_range")
    assert correlate_advisory(
        [{"vendor": "hikvision", "product": "ds-2cd2032-i_firmware", "version_end_excluding": "5.7.22"}],
        fps["Cam-02"],
    ) == (False, "")


def test_ruckus_build_unifi_inc_and_hpe_ilo_gen_matching():
    zd_vuln = _fake_device(911, "Ruckus-Controller_01", "Ruckus", "ZD1200", {"wlc_firmware": "10.5.1.0 build 276"})
    zd_fixed = _fake_device(912, "Ruckus-Controller_02", "Ruckus", "ZD1200", {"wlc_firmware": "10.5.1.0 build 279"})
    zd_ap = _fake_device(913, "Ruckus-AP-01", "Ruckus", "R550", {"wap_firmware": "10.5.1.0 build 276"})
    unifi_ctrl = _fake_device(914, "unifi-ctrl", "Ubiquiti", "UniFi OS Console", {"unifi_version": "10.3.1"})
    ilo5 = _fake_device(915, "Afra-Host-04", "HPE", "HPE DL380 G10", {"redfish_ilo_firmware": "iLO 5 v3.21"})
    ilo4 = _fake_device(916, "Afra-Host-01", "HPE", "HPE DL380 G9", {"redfish_ilo_firmware": "iLO 4 v2.82"})

    fps = {fp.device_name: fp for fp in extract_fingerprints([zd_vuln, zd_fixed, zd_ap, unifi_ctrl, ilo5, ilo4])}
    assert fps["Ruckus-Controller_01"].version == "10.5.1.0.276"
    assert fps["Ruckus-Controller_02"].version == "10.5.1.0.279"

    zd_cve = [{"vendor": "ruckuswireless", "product": "ruckus_zonedirector", "version_end_excluding": "10.5.1.0.279"}]
    assert correlate_advisory(zd_cve, fps["Ruckus-Controller_01"]) == (True, "version_range")
    assert correlate_advisory(zd_cve, fps["Ruckus-Controller_02"]) == (False, "")
    assert correlate_advisory(zd_cve, fps["Ruckus-AP-01"]) == (False, "")

    unifi_cve = [{"vendor": "ubiquiti_inc", "product": "unifi_network_application", "version_end_excluding": "10.4.57"}]
    assert correlate_advisory(unifi_cve, fps["unifi-ctrl"]) == (True, "version_range")

    cve_155706 = [
        {"vendor": "hewlett_packard_enterprise_(hpe)", "product": "hpe_integrated_lights-out", "version_start_including": "ilo 7 1.19.00", "version_end_including": "1.25.02"},
        {"vendor": "hewlett_packard_enterprise_(hpe)", "product": "hpe_integrated_lights-out", "version_start_including": "ilo 6 1.10", "version_end_including": "1.79"},
        {"vendor": "hewlett_packard_enterprise_(hpe)", "product": "hpe_integrated_lights-out", "version_start_including": "ilo 5 1.35", "version_end_including": "3.22"},
    ]
    assert correlate_advisory(cve_155706, fps["Afra-Host-04"]) == (True, "version_range")
    assert correlate_advisory(cve_155706, fps["Afra-Host-01"]) == (False, "")


def test_cve_2024_48884_fortiweb_per_branch_override_excludes_7213(monkeypatch):
    from netbox_sync.vuln import normalize_advisory_ranges
    from netbox_sync.vuln.feeds import _parse_nvd_payload
    from netbox_sync_plugin.vuln_models import (
        DeviceVulnerability,
        VulnerabilityAdvisory,
        VulnerabilityScanRun,
        VulnerabilitySource,
    )

    payload = {
        "vulnerabilities": [{
            "cve": {
                "id": "CVE-2024-48884",
                "descriptions": [{"lang": "en", "value": "Fortinet csfd path traversal"}],
                "configurations": [{
                    "nodes": [{
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:fortinet:fortiweb:*:*:*:*:*:*:*:*",
                                "versionStartIncluding": "6.4.0",
                                "versionEndExcluding": "7.4.5",
                            },
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:fortinet:fortiweb:7.6.0:*:*:*:*:*:*:*",
                            },
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:o:fortinet:fortios:7.4.0:*:*:*:*:*:*:*",
                            },
                        ],
                    }],
                }],
            }
        }]
    }
    rec = _parse_nvd_payload(payload)[0]
    fortios_entries = [r for r in rec.affected_ranges if r.get("product") == "fortios"]
    assert fortios_entries == [{"vendor": "fortinet", "product": "fortios", "version": "7.4.0"}]

    for ver, exp_conf in (
        ("6.4.15", "version_range"),
        ("7.0.12", "version_range"),
        ("7.2.12", "version_range"),
        ("7.4.4", "version_range"),
        ("7.6.0", "exact_cpe"),
    ):
        fp = _fake_device(601, f"fw-{ver}", "Fortinet", "FortiWeb 1000E", {"fortiweb_firmware": ver})
        fp_obj = extract_fingerprints([fp])[0]
        assert correlate_advisory(rec.affected_ranges, fp_obj) == (True, exp_conf), ver

    for ver in ("7.0.13", "7.2.13", "7.4.5", "7.6.1"):
        fp = _fake_device(602, f"fw-{ver}", "Fortinet", "FortiWeb 1000E", {"fortiweb_firmware": ver})
        fp_obj = extract_fingerprints([fp])[0]
        assert correlate_advisory(rec.affected_ranges, fp_obj) == (False, ""), ver

    # Cached DB advisory with legacy coarse NVD range is normalized and mitigated on scan
    VulnerabilityAdvisory.objects.filter(cve_id="CVE-2024-48884").delete()
    src, _ = VulnerabilitySource.objects.get_or_create(
        name="nvd-test-48884",
        defaults={"provider": "nvd_api", "enabled": False},
    )
    adv = VulnerabilityAdvisory.objects.create(
        cve_id="CVE-2024-48884",
        severity="high",
        source_provider="nvd_api",
        affected_ranges=[
            {"vendor": "fortinet", "product": "fortiweb", "version_start_including": "6.4.0", "version_end_excluding": "7.4.5"},
            {"vendor": "fortinet", "product": "fortiweb", "version": "7.6.0"},
        ],
    )
    dev_7213 = _fake_device(611, "FortiWeb-Azadegan", "Fortinet", "FortiWeb 1000E", {"fortiweb_firmware": "7.2.13"})
    dev_7212 = _fake_device(612, "FortiWeb-Legacy", "Fortinet", "FortiWeb 1000E", {"fortiweb_firmware": "7.2.12"})
    stale = DeviceVulnerability.objects.create(
        advisory=adv,
        source=src,
        object_kind="device",
        netbox_object_id=611,
        device_name="FortiWeb-Azadegan",
        vendor="fortinet",
        model_name="FortiWeb 1000E",
        detected_version="7.2.13",
        match_confidence="version_range",
        status="open",
    )

    monkeypatch.setattr("netbox_sync_plugin.vuln_services.VulnerabilitySource.objects.filter", lambda **kw: VulnerabilitySource.objects.none())

    svc = VulnerabilityService(inventory_fetcher=lambda: ([dev_7213, dev_7212], []))
    scan = VulnerabilityScanRun.objects.create(status="queued", trigger="manual")
    svc.execute(scan, use_lock=False)

    adv.refresh_from_db()
    stale.refresh_from_db()
    assert adv.affected_ranges == normalize_advisory_ranges("CVE-2024-48884", adv.affected_ranges)
    assert stale.status == "mitigated"
    assert DeviceVulnerability.objects.get(advisory=adv, netbox_object_id=612).status == "open"









def test_advisory_candidates_preserve_vendor_aliases_without_duplicate_work():
    from netbox_sync.vuln import matcher
    hp = SimpleNamespace(vendor="hpe", product="ilo")
    other = SimpleNamespace(vendor="cisco", product="ios")
    index = matcher.FingerprintIndex([hp, other])
    assert list(index.candidates([{"vendor": "hp"}, {"vendor": "HPE"}])) == [hp]


def test_feed_url_defaults_to_https():
    from netbox_sync_plugin.vuln_forms import VulnerabilitySourceForm
    assert VulnerabilitySourceForm().fields["url"].clean("example.test/feed") == "https://example.test/feed"


def test_fingerprint_index_filters_product_buckets_and_runs_concurrent_non_nvd_feeds(monkeypatch):
    from netbox_sync.vuln import matcher
    from netbox_sync.vuln.feeds import AdvisoryRecord
    from netbox_sync_plugin.vuln_models import (
        DeviceVulnerability,
        VulnerabilityAdvisory,
        VulnerabilityScanRun,
        VulnerabilitySource,
    )

    f_ios = SimpleNamespace(vendor="fortinet", product="fortios", model_name="FortiGate 60F")
    f_web = SimpleNamespace(vendor="fortinet", product="fortiweb", model_name="FortiWeb 1000F")
    h_cam = SimpleNamespace(vendor="hikvision", product="ip_camera_firmware", model_name="DS-2CD2046G2-IU/SL")
    idx = matcher.FingerprintIndex([f_ios, f_web, h_cam])
    assert list(idx.candidates([{"vendor": "fortinet", "product": "fortiweb"}])) == [f_web]
    assert list(idx.candidates([{"vendor": "hikvision", "product": "ds-2cd2046g2-iu\\/sl_firmware"}])) == [h_cam]

    VulnerabilitySource.objects.all().delete()
    VulnerabilityAdvisory.objects.all().delete()
    DeviceVulnerability.objects.all().delete()
    VulnerabilitySource.objects.create(name="nvd-conc", provider="nvd_api", enabled=True)
    VulnerabilitySource.objects.create(name="kev-conc", provider="cisa_kev", enabled=True)
    VulnerabilitySource.objects.create(name="mtk-conc", provider="mikrotik_rss", enabled=True)

    dev = _fake_device(701, "gw-01", "Fortinet", "FortiGate 60F", {"fortigate_firmware": "7.2.0"})
    calls = []
    monkeypatch.setattr(
        "netbox_sync_plugin.vuln_services.fetch_nvd_api",
        lambda url, **kw: (calls.append("nvd_api") or [
            AdvisoryRecord(
                cve_id="CVE-2026-10001",
                severity="high",
                cvss_score=8.1,
                affected_ranges=[{"vendor": "fortinet", "product": "fortios", "version_start_including": "7.2.0", "version_end_excluding": "7.2.5"}],
                provider="nvd_api",
            )
        ], "cur-nvd"),
    )
    monkeypatch.setattr(
        "netbox_sync_plugin.vuln_services.fetch_cisa_kev",
        lambda url, **kw: (calls.append("cisa_kev") or [
            AdvisoryRecord(
                cve_id="CVE-2026-10001",
                is_kev=True,
                severity="critical",
                affected_ranges=[{"vendor": "fortinet", "product": "fortios"}],
                provider="cisa_kev",
            )
        ], "cur-kev"),
    )
    monkeypatch.setattr(
        "netbox_sync_plugin.vuln_services.fetch_mikrotik_rss",
        lambda url, **kw: (calls.append("mikrotik_rss") or [], "cur-mtk"),
    )

    svc = VulnerabilityService(inventory_fetcher=lambda: ([dev], []))
    scan = VulnerabilityScanRun.objects.create(trigger="manual", status="queued")
    svc.execute(scan, use_lock=False)
    scan.refresh_from_db()
    assert scan.status == "succeeded"
    assert set(calls) == {"nvd_api", "cisa_kev", "mikrotik_rss"}
    finding = DeviceVulnerability.objects.get(netbox_object_id=701, advisory__cve_id="CVE-2026-10001")
    assert finding.status == "open"
    assert finding.advisory.is_kev is True
