"""Tests for the unified scanner: family skipping and the probe pool."""
import pytest

import netbox_sync.scanner as scanner


def _fail_probe(ip):
    raise AssertionError(f"probe must not be called for {ip}")


@pytest.fixture
def no_families(monkeypatch):
    for attr in ("BMC_RANGES", "STORAGE_RANGES", "SAN_RANGES", "CISCO_RANGES",
                 "FORTIGATE_RANGES", "RUCKUS_RANGES", "UNIFI_RANGES",
                 "FORTIWEB_RANGES", "FMC_RANGES"):
        monkeypatch.setattr(scanner, attr, [])
    for fn in ("probe_redfish", "probe_storage", "probe_san_switch",
               "probe_cisco_switch", "probe_fortigate", "probe_ruckus",
               "probe_unifi", "probe_fortiweb", "probe_ftd"):
        monkeypatch.setattr(scanner, fn, _fail_probe)


def test_scan_all_skips_disabled_families(no_families):
    found = scanner.scan_all()
    assert found == {"servers": [], "storage": [], "san_switches": [],
                     "cisco_switches": [], "fortigates": [], "fortiwebs": [],
                     "ftds": [], "ruckus": [], "hikvision_nvrs": [], "unifi": [],
                     "dahua_nvrs": [], "unv_nvrs": []}


def test_scan_all_collects_found_devices(monkeypatch, no_families):
    monkeypatch.setattr(scanner, "BMC_RANGES", ["192.0.2.0/30"])
    def fake_probe(ip):
        if ip == "192.0.2.1":
            return {"ip": ip, "host": f"{ip}:443", "serial": "S1",
                    "model": "HPE DL360 G10", "hostname": "srv1",
                    "manufacturer": "HPE"}
        return None
    monkeypatch.setattr(scanner, "probe_redfish", fake_probe)

    found = scanner.scan_all()
    assert [s["ip"] for s in found["servers"]] == ["192.0.2.1"]
    assert found["storage"] == []


# ── offline sweep gating ─────────────────────────────────────────────────────

import netbox_sync.sync as sync_mod
import netbox_sync.netbox as nbx
from tests.test_netbox_sync import FakeEndpoint, FakeRecord, _fake_api


def test_offline_sweep_skipped_when_family_disabled(monkeypatch):
    """A disabled family (empty ranges) must not touch its NetBox devices —
    otherwise disabling a family would offline its fleet after
    OFFLINE_THRESHOLD runs."""
    devices_ep = FakeEndpoint([
        FakeRecord(1, cf_redfish_enabled=True,
                   custom_fields={"bmc_ip": "192.0.2.5"}),
    ])
    calls = []
    monkeypatch.setattr(sync_mod, "_check_offline", lambda *a: calls.append(a))

    sync_mod._offline_sweep(_fake_api(devices=devices_ep), False,
                            "cf_redfish_enabled", "bmc_ip", set(),
                            nbx.mark_server_offline, "Server")
    assert calls == []


def test_offline_sweep_processes_devices_when_enabled(monkeypatch):
    devices_ep = FakeEndpoint([
        FakeRecord(1, name="srv1", cf_redfish_enabled=True,
                   custom_fields={"bmc_ip": "192.0.2.5"}),
        FakeRecord(2, name="srv2", cf_redfish_enabled=True,
                   custom_fields={"bmc_ip": "192.0.2.6/32"}),
    ])
    calls = []
    monkeypatch.setattr(sync_mod, "_check_offline", lambda *a: calls.append(a))

    sync_mod._offline_sweep(_fake_api(devices=devices_ep), True,
                            "cf_redfish_enabled", "bmc_ip", {"192.0.2.5"},
                            nbx.mark_server_offline, "Server")
    # both devices examined; the /32 suffix is stripped to a bare IP
    assert [c[0] for c in calls] == ["192.0.2.5", "192.0.2.6"]
    assert {c[2] for c in calls} == {1, 2}   # dev ids

def test_offline_sweep_scopes_by_manufacturer(monkeypatch):
    """The NVR vendors share the nvr_* custom fields; a Dahua sweep must never
    examine Hikvision devices (or it would offline them on sight)."""
    hik = FakeRecord(1, name="nvr-hik", cf_nvr_enabled=True,
                     custom_fields={"nvr_ip": "192.168.230.66"})
    hik.manufacturer = type("M", (), {"name": "Hikvision"})()
    dah = FakeRecord(2, name="nvr-dahua", cf_nvr_enabled=True,
                     custom_fields={"nvr_ip": "192.168.252.5"})
    dah.manufacturer = type("M", (), {"name": "Dahua"})()
    devices_ep = FakeEndpoint([hik, dah])
    calls = []
    monkeypatch.setattr(sync_mod, "_check_offline", lambda *a: calls.append(a))

    sync_mod._offline_sweep(_fake_api(devices=devices_ep), True,
                            "cf_nvr_enabled", "nvr_ip", set(),
                            lambda *a: None, "Dahua NVRs", mfr="Dahua")
    assert [c[0] for c in calls] == ["192.168.252.5"]   # only the Dahua NVR


def test_offline_sweep_without_mfr_keeps_legacy_behavior(monkeypatch):
    dev = FakeRecord(1, name="nvr-hik", cf_nvr_enabled=True,
                     custom_fields={"nvr_ip": "192.168.230.66"})
    devices_ep = FakeEndpoint([dev])
    calls = []
    monkeypatch.setattr(sync_mod, "_check_offline", lambda *a: calls.append(a))

    sync_mod._offline_sweep(_fake_api(devices=devices_ep), True,
                            "cf_nvr_enabled", "nvr_ip", set(),
                            lambda *a: None, "Hikvision NVRs")
    assert len(calls) == 1

def test_persisted_scan_misses_survive_fresh_sweeps_and_merge_fields():
    nbx._scan_fail_counts.clear()
    dev = FakeRecord(1, name="srv1", cf_redfish_enabled=True,
                     custom_fields={"bmc_ip": "192.0.2.5", "scan_misses": 1,
                                    "owner": "preserved"})
    api = _fake_api(devices=FakeEndpoint([dev]))
    offlined = []
    for expected, expected_offlined in ((0, [1]), (1, [1])):
        sync_mod._offline_sweep(api, True, "cf_redfish_enabled", "bmc_ip",
                                set(), lambda i, n: offlined.append(i), "Server")
        nbx._scan_fail_counts.clear()
        assert dev.custom_fields["scan_misses"] == expected
        assert dev.custom_fields["owner"] == "preserved"
        assert offlined == expected_offlined
    assert offlined == [1]
    assert all(set(p["custom_fields"]) == {"bmc_ip", "scan_misses", "owner"}
               for p in api.dcim.devices.updated)


def test_sweep_hit_and_write_failure_have_safe_miss_behavior(monkeypatch):
    nbx._scan_fail_counts.clear()
    hit = FakeRecord(1, name="srv1", cf_redfish_enabled=True,
                     custom_fields={"bmc_ip": "192.0.2.5", "scan_misses": 2})
    api = _fake_api(devices=FakeEndpoint([hit]))
    sync_mod._offline_sweep(api, True, "cf_redfish_enabled", "bmc_ip",
                            {"192.0.2.5"}, lambda i, n: None, "Server")
    assert hit.custom_fields["scan_misses"] == 0

    def fail_update(values):
        raise RuntimeError("write failed")
    monkeypatch.setattr(api.dcim.devices, "update", fail_update)
    offlined = []
    sync_mod._offline_sweep(api, True, "cf_redfish_enabled", "bmc_ip",
                            set(), lambda i, n: offlined.append(i), "Server")
    assert offlined == []


def test_successful_normal_ensure_resets_durable_misses_immediately(monkeypatch):
    """A normal hit must not wait for the later offline sweep to clear state."""
    from tests.test_netbox_sync import FakeEndpoint, FakeRecord
    existing = FakeRecord(7, name="server-one", serial="SERIAL-ONE",
                          custom_fields={"bmc_ip": "192.0.2.5", "scan_misses": 2,
                                         "owner": "preserved"})
    endpoint = FakeEndpoint([existing])
    monkeypatch.setattr(nbx, "get_netbox", lambda: _fake_api(devices=endpoint))
    monkeypatch.setattr(nbx, "get_or_create_manufacturer", lambda name: 1)
    monkeypatch.setattr(nbx, "get_or_create_role", lambda *args: 2)
    monkeypatch.setattr(nbx, "get_or_create_site", lambda name: 3)
    monkeypatch.setattr(nbx, "get_or_create_device_type", lambda *args: 4)
    monkeypatch.setattr(nbx, "find_device", lambda *args, **kwargs: existing)

    result = nbx._ensure_device(
        probe={"ip": "192.0.2.5", "hostname": "server-one", "serial": "SERIAL-ONE"},
        manufacturer="HPE", role_name="Server", prefix="server",
        cf={"bmc_ip": "192.0.2.5", "redfish_enabled": True})

    assert result == 7
    assert existing.custom_fields["scan_misses"] == 0
    assert existing.custom_fields["owner"] == "preserved"


def test_direct_ap_camera_and_ruckus_ensures_reset_durable_misses(monkeypatch):
    from tests.test_netbox_sync import FakeEndpoint, FakeRecord
    for ensure_name, args in (
        ("ensure_ap_device", ({"mac": "00:11:22:33:44:55", "name": "ap-one", "ip": "192.0.2.5"}, "wlc")),
        ("ensure_camera_device", ({"serial": "CAM-ONE", "channel": 1, "name": "cam-one", "ip": "192.0.2.5", "online": True}, "nvr-one")),
        ("ensure_ruckus_device", ({"ip": "192.0.2.5", "hostname": "wlc-one", "serial": "WLC-ONE"}, "primary", None)),
    ):
        identity_fields = {
            "ensure_ap_device": {"wap_mac": "00:11:22:33:44:55"},
            "ensure_camera_device": {"cam_serial": "CAM-ONE"},
            "ensure_ruckus_device": {},
        }[ensure_name]
        existing = FakeRecord(7, name="device-one",
                              custom_fields={"scan_misses": 2, "owner": "preserved",
                                             **identity_fields})
        endpoint = FakeEndpoint([existing])
        monkeypatch.setattr(nbx, "get_netbox", lambda: _fake_api(devices=endpoint))
        monkeypatch.setattr(nbx, "get_or_create_manufacturer", lambda name: 1)
        monkeypatch.setattr(nbx, "get_or_create_role", lambda *args: 2)
        monkeypatch.setattr(nbx, "get_or_create_site", lambda name: 3)
        monkeypatch.setattr(nbx, "get_or_create_device_type", lambda *args: 4)
        monkeypatch.setattr(nbx, "find_device", lambda *args, **kwargs: existing)
        getattr(nbx, ensure_name)(*args)
        assert existing.custom_fields["scan_misses"] == 0, ensure_name
        assert existing.custom_fields["owner"] == "preserved", ensure_name


def test_legacy_six_argument_offline_counter_is_unchanged():
    nbx._scan_fail_counts.clear()
    offlined = []
    nbx._check_offline("192.0.2.8", set(), 8, "legacy", lambda i, n: offlined.append(i), "Legacy")
    assert nbx._scan_fail_counts["192.0.2.8"] == 1
    assert offlined == []
    nbx._scan_fail_counts.clear()


def test_process_nvrs_sweep_keeps_camera_when_channel_still_reported(monkeypatch):
    """Serial fetch failed (503) but the channel is still in the list ->
    the camera must NOT be marked offline."""
    existing = FakeRecord(5, name="C3", serial="",
                          custom_fields={"cam_nvr": "NVR1", "cam_enabled": True,
                                         "cam_serial": "S1", "cam_channel": 3})
    api = _fake_api(devices=FakeEndpoint([existing]))
    offlined = []
    monkeypatch.setattr(sync_mod, "mark_camera_offline",
                        lambda i, n: offlined.append((i, n)))
    monkeypatch.setattr(sync_mod, "ensure_camera_device", lambda *a, **k: 99)
    monkeypatch.setattr(sync_mod, "ensure_primary_ip", lambda *a, **k: None)

    data = {"summary": {"name": "NVR1", "model": "M", "firmware": "F"},
            "cameras": [{"channel": 3, "serial": None, "name": "C3",
                         "online": True, "ip": None}]}
    api.dcim.inventory_items = FakeEndpoint([])   # no pre-existing HDDs
    sync_mod.process_nvrs([{"ip": "10.0.0.9"}], lambda ip: data,
                          lambda probe: 7, "Test", {}, {}, api)
    assert offlined == []


def test_process_nvrs_sweep_offlines_missing_camera_after_threshold(monkeypatch):
    """Serial not reported AND channel not listed -> offline only after
    OFFLINE_THRESHOLD consecutive misses, like every other family."""
    existing = FakeRecord(5, name="C9", serial="",
                          custom_fields={"cam_nvr": "NVR1", "cam_enabled": True,
                                         "cam_serial": "S9", "cam_channel": 9})
    api = _fake_api(devices=FakeEndpoint([existing]))
    offlined = []
    monkeypatch.setattr(sync_mod, "mark_camera_offline",
                        lambda i, n: offlined.append((i, n)))
    monkeypatch.setattr(sync_mod, "ensure_camera_device", lambda *a, **k: 99)
    monkeypatch.setattr(sync_mod, "ensure_primary_ip", lambda *a, **k: None)

    data = {"summary": {"name": "NVR1", "model": "M", "firmware": "F"},
            "cameras": [{"channel": 3, "serial": "S1", "name": "C3",
                         "online": True, "ip": None}]}
    api.dcim.inventory_items = FakeEndpoint([])   # no pre-existing HDDs
    sync_mod.process_nvrs([{"ip": "10.0.0.9"}], lambda ip: data,
                          lambda probe: 7, "Test", {}, {}, api)
    assert offlined == []
    assert existing.custom_fields["scan_misses"] == 1
    sync_mod.process_nvrs([{"ip": "10.0.0.9"}], lambda ip: data,
                          lambda probe: 7, "Test", {}, {}, api)
    assert offlined == [(5, "C9")]



def test_unreachable_nvr_camera_misses_also_respect_threshold(monkeypatch):
    """One failed NVR collect must not offline its whole camera set."""
    existing = FakeRecord(6, name="C6", serial="",
                          custom_fields={"cam_nvr": "NVR1", "cam_enabled": True,
                                         "cam_serial": "S6", "cam_channel": 6})
    api = _fake_api(devices=FakeEndpoint([existing]))
    offlined = []
    monkeypatch.setattr(sync_mod, "mark_camera_offline",
                        lambda i, n: offlined.append((i, n)))
    monkeypatch.setattr(sync_mod, "ensure_hikvision_device", lambda probe: 7)
    monkeypatch.setattr(sync_mod, "ensure_primary_ip", lambda *a, **k: None)

    def broken(ip):
        raise RuntimeError("collection failed")

    probe = {"ip": "10.0.0.10", "hostname": "NVR1"}
    sync_mod.process_nvrs([probe], broken,
                          lambda hp: 7, "Hikvision", {}, {}, api)
    assert offlined == []
    assert existing.custom_fields["scan_misses"] == 1
    sync_mod.process_nvrs([probe], broken,
                          lambda hp: 7, "Hikvision", {}, {}, api)
    assert offlined == [(6, "C6")]

# ── NVR-name uniqueness / collect retry / dahua tolerance ───────────────────

def test_process_nvrs_collect_failure_still_creates_nvr(monkeypatch):
    """Probe succeeded but collection failed (restricted account / 403):
    the NVR device must still be ensured, with no camera work at all."""
    ensured = []
    updated = []
    api = _fake_api(devices=FakeEndpoint([]))
    monkeypatch.setattr(sync_mod, "ensure_primary_ip", lambda *a, **k: None)
    monkeypatch.setattr(sync_mod, "ensure_camera_device",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError))
    api.dcim.devices.update = lambda rows: updated.extend(rows)

    def collect(ip):
        raise RuntimeError("403 Forbidden")

    sync_mod.process_nvrs(
        [{"ip": "10.0.0.66", "model": "NVR4X", "firmware": "1.0",
          "hostname": "dahua-10-0-0-66"}],
        collect, lambda probe: ensured.append(probe) or 7,
        "Dahua", {}, {}, api)
    assert ensured and ensured[0]["ip"] == "10.0.0.66"
    assert updated and updated[0]["status"] == "active"
    assert updated[0]["custom_fields"]["nvr_ip"] == "10.0.0.66"



def test_unique_nvr_name_generic_falls_back_to_qualified():
    # unconfigured Hikvision deviceName is "Network Video Recorder"
    assert sync_mod._unique_nvr_name("Network Video Recorder", None,
                                     "10.31.20.2", "Hikvision") \
        == "hikvision-nvr-10-31-20-2"
    # unique names are kept
    assert sync_mod._unique_nvr_name("NXP-NVR", None, "1.1.1.1",
                                     "Hikvision") == "NXP-NVR"
    # generic summary falls back to a configured hostname
    assert sync_mod._unique_nvr_name("NVR", "site-recorder",
                                     "1.1.1.1", "Dahua") == "site-recorder"


def test_process_nvrs_retries_collect_once(monkeypatch):
    calls = {"n": 0}

    def flaky_collect(ip):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("transient timeout")
        return {"summary": {"name": "NVR1"}, "cameras": []}

    api = _fake_api(devices=FakeEndpoint())
    api.dcim.inventory_items = FakeEndpoint([])
    monkeypatch.setattr(sync_mod, "ensure_primary_ip", lambda *a, **k: None)
    monkeypatch.setattr(sync_mod.time, "sleep", lambda s: None)
    live = sync_mod.process_nvrs([{"ip": "10.0.0.9"}], flaky_collect,
                                 lambda probe: 7, "Test", {}, {}, api)
    assert calls["n"] == 2
    assert live == {"10.0.0.9"}


def test_dahua_probe_tolerates_forbidden_machine_name(monkeypatch):
    """The Netbox account gets 403 on getMachineName — the probe must still
    succeed with the dahua-<ip> fallback name."""
    import netbox_sync.collectors.dahua as dahua

    class _FakeSession:
        def __init__(self, *a, **k): pass
        def get(self, path):
            if "getMachineName" in path:
                import requests
                raise requests.HTTPError("403 Authority:check failure")
            if "getSystemInfo" in path:
                return "serialNumber=SN1\ndeviceType=31\nupdateSerial=NVR6XX\n"
            if "getDeviceClass" in path:
                return "class=NVR\n"
            if "getSoftwareVersion" in path:
                return "version=4.0\n"
            raise RuntimeError(path)
        def logout(self): pass

    monkeypatch.setattr(dahua, "DahuaSession", _FakeSession)
    monkeypatch.setattr(dahua, "is_port_open", lambda *a, **k: True)
    out = dahua.probe_dahua("192.168.252.2")
    assert out["serial"] == "SN1"
    assert out["hostname"] == "dahua-192-168-252-2"
    assert out["firmware"] == "4.0"

def test_get_or_create_site_falls_back_to_slug(monkeypatch):
    """'SiteB' requested while 'siteb' (same slug, different case) exists ->
    reuse, never a slug-collision create."""
    existing = FakeRecord(19, name="Siteb", slug="siteb")
    sites_ep = FakeEndpoint([existing])
    monkeypatch.setattr(nbx, "get_netbox",
                        lambda: _fake_api(sites=sites_ep))
    nbx._SITE_CACHE.clear()

    assert nbx.get_or_create_site("SiteB") == 19
    assert sites_ep.created == []


def test_hikvision_probe_qualifies_generic_devicename(monkeypatch):
    import netbox_sync.collectors.hikvision as hk

    class _FakeSession:
        def __init__(self, *a, **k): pass
        def get(self, path):
            return ("<DeviceInfo><deviceName>Network Video Recorder</deviceName>"
                    "<model>DS-9664NI-M8</model><serialNumber>SER1</serialNumber>"
                    "</DeviceInfo>")
        def logout(self): pass

    monkeypatch.setattr(hk, "HikvisionSession", _FakeSession)
    monkeypatch.setattr(hk, "is_port_open", lambda *a, **k: True)
    out = hk.probe_hikvision("10.31.20.2")
    assert out["hostname"] == "hikvision-10-31-20-2"


def test_scanner_excludes_overlapping_ips_across_all_families(monkeypatch):
    import netbox_sync.scanner as scanner

    probed = []
    for name in (
        "BMC_RANGES", "STORAGE_RANGES", "SAN_RANGES", "CISCO_RANGES",
        "FORTIGATE_RANGES",
    ):
        monkeypatch.setattr(scanner, name, [])
    for name in (
        "FORTIWEB_RANGES", "FMC_RANGES", "RUCKUS_RANGES", "UNIFI_RANGES",
        "DAHUA_RANGES", "UNV_RANGES", "HIKVISION_RANGES",
    ):
        monkeypatch.setattr(scanner, name, ["192.0.2.1/32"])

    monkeypatch.setattr(scanner, "probe_fortiweb", lambda ip: (probed.append(("fortiweb", ip)), {"ip": ip, "model": "FWB", "serial": "S1"})[1])
    monkeypatch.setattr(scanner, "probe_ftd", lambda ip: (probed.append(("ftd", ip)), {"ip": ip})[1])
    monkeypatch.setattr(scanner, "probe_ruckus", lambda ip: (probed.append(("ruckus", ip)), {"ip": ip, "model": "ZD", "serial": "S2"})[1])
    monkeypatch.setattr(scanner, "probe_unifi", lambda ip: (probed.append(("unifi", ip)), {"ip": ip, "model": "UDM", "serial": "S3"})[1])
    monkeypatch.setattr(scanner, "probe_dahua", lambda ip: (probed.append(("dahua", ip)), {"ip": ip, "model": "NVR", "serial": "S4"})[1])
    monkeypatch.setattr(scanner, "probe_unv", lambda ip: (probed.append(("unv", ip)), {"ip": ip, "model": "UNV", "serial": "S5"})[1])
    monkeypatch.setattr(scanner, "probe_hikvision", lambda ip: (probed.append(("hikvision", ip)), {"ip": ip, "model": "HIK", "serial": "S6"})[1])

    found = scanner.scan_all()
    assert probed == [("fortiweb", "192.0.2.1")]
    assert len(found["fortiwebs"]) == 1


def test_offline_misses_only_for_actual_targets():
    from unittest.mock import Mock
    from types import SimpleNamespace
    import netbox_sync.sync as sync
    import netbox_sync.netbox as nb
    api = Mock()
    api.dcim.devices.filter.return_value = [
        SimpleNamespace(id=i, name=str(i), status="active",
                        custom_fields={"cisco_ip": ip, "scan_misses": nb.OFFLINE_THRESHOLD - 1})
        for i, ip in enumerate(["192.0.2.1", "198.51.100.1"])]
    marked = []
    sync._offline_sweep(api, {"192.0.2.1"}, "cf_cisco_enabled", "cisco_ip", set(),
                        lambda pk, name: marked.append(pk), "Cisco switches")
    assert marked == [0]


def test_ruckus_offline_requires_full_cluster_scope():
    cluster = {"192.0.2.1": {"primary": "192.0.2.2", "secondary": "192.0.2.3"}}
    fields = {"wlc_vip": "192.0.2.1"}
    targets = {"192.0.2.1", "192.0.2.2", "192.0.2.3"}
    assert not sync_mod._ruckus_missing(fields, cluster, {"192.0.2.1"}, set())
    assert not sync_mod._ruckus_missing(fields, cluster, targets, {"192.0.2.2"})
    assert sync_mod._ruckus_missing(fields, cluster, targets, set())
    assert not sync_mod._ruckus_missing({"wlc_ip": "198.51.100.1"}, cluster, targets, set())


def test_overlapping_ranges_only_count_submitted_probes(monkeypatch, no_families):
    monkeypatch.setattr(scanner, "BMC_RANGES", ["192.0.2.0/30"])
    monkeypatch.setattr(scanner, "CISCO_RANGES", ["192.0.2.0/30"])
    monkeypatch.setattr(scanner, "probe_redfish", lambda ip: (
        dict(ip=ip, model="test", serial="123") if ip == "192.0.2.1" else None))
    monkeypatch.setattr(scanner, "probe_cisco_switch", lambda ip: None)
    found = scanner.scan_all()
    assert found.attempted["cisco_switches"] == {"192.0.2.2"}
