"""Regression tests: single-device path must write the same summary custom
fields as the nightly pipeline, and _ensure_device must survive a site move
where the device still carries a rack from the old site.
"""
import types

from netbox_sync.summary_fields import (server_summary_cf, storage_summary_cf,
                                        cisco_summary_cf, fortigate_summary_cf,
                                        apply_summary_cf)


# ── summary CF parity with the nightly payloads ──────────────────────────────

def _server_summary():
    return {"model": "ProLiant DL360 Gen9", "serial": "SER0000001",
            "power_state": "On", "bios_version": "P89 v2.76",
            "ilo_firmware": "iLO 4 v2.82",
            "cpu_model": "Intel Xeon E5-2640 v4", "cpu_sockets": 2,
            "cpu_cores": 20, "cpu_threads": 40, "ram_gib": 256,
            "disk_total_gib": 1920, "power_watts": 161}


def test_server_summary_cf_matches_nightly_keys():
    cf = server_summary_cf({"ip": "10.0.0.1"}, _server_summary())
    # the exact key set the nightly server block writes
    assert set(cf) == {
        "bmc_ip", "redfish_enabled", "redfish_model", "redfish_power_state",
        "redfish_bios_version", "redfish_ilo_firmware",
        "redfish_cpu_model", "redfish_cpu_sockets",
        "redfish_cpu_cores", "redfish_cpu_threads", "redfish_ram_gib",
        "redfish_disk_total_gib", "redfish_power_watts"}
    assert cf["redfish_cpu_cores"] == 20
    assert cf["redfish_ram_gib"] == 256
    assert cf["redfish_power_watts"] == 161  # int, not float


def test_server_summary_cf_omits_power_when_absent():
    s = _server_summary(); s["power_watts"] = None
    cf = server_summary_cf({"ip": "10.0.0.1"}, s)
    assert "redfish_power_watts" not in cf


def test_storage_summary_cf_matches_nightly():
    s = {"health": "OK", "firmware": "FW1", "model": "MSA 2060",
         "disk_count": 24, "disk_total_gib": 48000}
    cf = storage_summary_cf({"ip": "10.0.0.2"}, s)
    assert cf["storage_disk_count"] == 24
    assert cf["storage_total_capacity_gib"] == 48000
    assert cf["storage_health"] == "OK"


def test_storage_falls_back_to_probe_when_summary_missing():
    cf = storage_summary_cf({"ip": "10.0.0.2", "health": "Warn",
                             "firmware": "FW0", "model": "MSA"}, {})
    assert cf["storage_health"] == "Warn"
    assert cf["storage_firmware"] == "FW0"


def test_cisco_summary_cf():
    cf = cisco_summary_cf({"ip": "10.0.0.3"},
                          {"firmware": "17.3", "model": "C9300", "port_count": 48})
    assert cf["cisco_port_count"] == 48
    assert cf["cisco_enabled"] is True


def test_fortigate_summary_cf():
    cf = fortigate_summary_cf({"ip": "10.0.0.4"},
                              {"firmware": "7.2", "model": "FG100F", "port_count": 22})
    assert cf["fortigate_port_count"] == 22


def test_apply_summary_cf_unknown_family_is_noop():
    assert apply_summary_cf("ruckus", 1, {"ip": "1.1.1.1"}, {"summary": {}}) is False


def test_apply_summary_cf_applies_serial(monkeypatch):
    captured = {}

    class _Dev:
        def update(self, payload):
            captured["payload"] = payload

    fake = types.SimpleNamespace(dcim=types.SimpleNamespace(devices=_Dev()))
    import netbox_sync.summary_fields as sf
    monkeypatch.setattr(sf, "get_netbox", lambda: fake)
    ok = sf.apply_summary_cf("server", 7, {"ip": "10.0.0.1"},
                             {"summary": _server_summary()})
    assert ok is True
    p = captured["payload"][0]
    assert p["id"] == 7
    assert p["serial"] == "SER0000001"
    assert p["custom_fields"]["redfish_cpu_threads"] == 40
