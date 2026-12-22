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


def _fake_vm(obj_id=202, name="esx-app-01", guest_os="Ubuntu 22.04.3 LTS"):
    return SimpleNamespace(
        id=obj_id,
        name=name,
        site=SimpleNamespace(name="DC1"),
        role=SimpleNamespace(name="Server"),
        platform=SimpleNamespace(name="Ubuntu"),
        primary_ip4=SimpleNamespace(address="10.0.1.10/24"),
        custom_field_data={"vc_guest_os": guest_os},
    )


def test_fingerprint_extraction_and_version_correlation():
    fg = _fake_device(101, "fw-edge", "Fortinet", "FortiGate-200F", {"fortigate_firmware": "v7.2.7 build1577"})
    cisco = _fake_device(102, "sw-core", "Cisco", "C9300-48P", {"cisco_firmware": "17.9.4a"})
    bios = _fake_device(103, "srv-01", "Dell", "PowerEdge R750", {"redfish_bios_version": "1.12.2"})
    vm = _fake_vm(202, "vm-db", "VMware Photon OS 4.0")

    fps = extract_fingerprints(devices=[fg, cisco, bios], vms=[vm])
    assert len(fps) >= 4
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


def test_permissions_views_triage_and_template_extension(db, django_user_model, admin_client, content_type_table):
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

    # Read-only operator with view_syncrun can view dashboard, status, API, and Device badge
    viewer = django_user_model.objects.create_user(username="ro-viewer", password="pw")
    viewer.user_permissions.add(perm_view_sync)
    ro = Client(enforce_csrf_checks=True)
    ro.force_login(viewer)

    assert ro.get(_url("vulnerabilities")).status_code == 200
    ro_html = ro.get(_url("vulnerabilities")).content.decode("utf-8")
    assert "CVE-2025-1111" in ro_html
    assert 'data-vtab="findings"' in ro_html
    assert 'data-vtab="history"' in ro_html
    assert 'data-vtab="feeds"' not in ro_html
    assert 'vuln-drawer-backdrop' in ro_html
    status_json = ro.get(_url("vulnerabilities_status")).json()
    assert "has_active" in status_json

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
