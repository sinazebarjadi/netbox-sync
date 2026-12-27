"""The sync layer must never create a NetBox device for an empty NVR channel.

Collectors (Hikvision/Dahua/UNV) each try to drop empty slots, but this is the
shared boundary every NVR family passes through — so the guard belongs here
too. An empty slot has no IP, no serial, no model and no MAC.
"""
import netbox_sync.sync as sync_mod
from netbox_sync.sync import _is_empty_camera_slot
from tests.test_scanner import FakeEndpoint, FakeRecord, _fake_api


def test_empty_slot_detection():
    assert _is_empty_camera_slot({"channel": 17, "name": "IPCamera 17",
                                  "ip": None, "serial": None, "model": None,
                                  "mac": None}) is True
    assert _is_empty_camera_slot({"channel": 17, "name": "IPCamera 17",
                                  "ip": "192.0.2.5", "serial": None,
                                  "model": None, "mac": None}) is False
    assert _is_empty_camera_slot({"channel": 17, "name": "IPCamera 17",
                                  "ip": None, "serial": "ABC",
                                  "model": None, "mac": None}) is False
    assert _is_empty_camera_slot({"channel": 17, "name": "x",
                                  "ip": None, "serial": None,
                                  "model": "DS-2CD", "mac": None}) is False
    assert _is_empty_camera_slot({"channel": 17, "name": "x",
                                  "ip": None, "serial": None,
                                  "model": None, "mac": "b4:0b:44:12:ab:cd"}) is False


def test_process_nvrs_skips_empty_channels(monkeypatch):
    """An empty channel in data["cameras"] must not reach ensure_camera_device."""
    existing = FakeRecord(5, name="C3", serial="S1",
                          custom_fields={"cam_nvr": "NVR1", "cam_enabled": True,
                                         "cam_serial": "S1", "cam_channel": 3})
    api = _fake_api(devices=FakeEndpoint([existing]))
    ensured = []
    monkeypatch.setattr(sync_mod, "ensure_camera_device",
                        lambda cam, nvr, **k: ensured.append(cam) or 99)
    monkeypatch.setattr(sync_mod, "ensure_primary_ip", lambda *a, **k: None)
    api.dcim.inventory_items = FakeEndpoint([])

    data = {"summary": {"name": "NVR1", "model": "M", "firmware": "F"},
            "cameras": [
                {"channel": 3, "serial": "S1", "name": "C3",
                 "online": True, "ip": "192.0.2.30"},
                # empty channel that slipped past a collector
                {"channel": 17, "serial": None, "name": "IPCamera 17",
                 "online": False, "ip": None, "model": None, "mac": None},
            ]}
    sync_mod.process_nvrs([{"ip": "10.0.0.9"}], lambda ip: data,
                          lambda probe: 7, "Test", {}, {}, api)

    assert [c["channel"] for c in ensured] == [3]
