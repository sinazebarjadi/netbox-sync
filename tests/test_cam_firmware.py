"""Camera firmware custom field: collectors (Hikvision/Dahua/UNV) supply
cam["firmware"]; ensure_camera_device must persist it as cam_firmware, and
the field must be registered in the custom-field schema.
"""
from types import SimpleNamespace

import netbox_sync.netbox as nbx
from tests.test_netbox_sync import FakeEndpoint, FakeRecord, _fake_api


def _patch_common(monkeypatch, devices_ep):
    monkeypatch.setattr(nbx, "get_netbox",
                        lambda: _fake_api(devices=devices_ep))
    monkeypatch.setattr(nbx, "get_or_create_manufacturer", lambda name: 5)
    monkeypatch.setattr(nbx, "get_or_create_role", lambda name, color: 51)
    monkeypatch.setattr(nbx, "get_or_create_site", lambda name: 7)
    monkeypatch.setattr(nbx, "get_or_create_device_type", lambda m, mfr: 77)
    monkeypatch.setattr(nbx, "resolve_site", lambda name, ip: "S")
    monkeypatch.setattr(nbx, "find_device", lambda serial, role_name=None: None)


def test_camera_firmware_written(monkeypatch):
    devices_ep = FakeEndpoint([])
    _patch_common(monkeypatch, devices_ep)

    cam = {"name": "Entrance", "channel": 3, "ip": "10.0.0.51",
           "model": "IPC-HFW5442E", "serial": "ABC123",
           "firmware": "V2.840.0000000.0.R", "online": True}
    nbx.ensure_camera_device(cam, "dahua-nvr", manufacturer="Dahua")

    cf = devices_ep.created[0]["custom_fields"]
    assert cf["cam_firmware"] == "V2.840.0000000.0.R"


def test_camera_firmware_omitted_when_absent(monkeypatch):
    devices_ep = FakeEndpoint([])
    _patch_common(monkeypatch, devices_ep)

    cam = {"name": "Yard", "channel": 4, "ip": "10.0.0.52",
           "model": "DS-2CD1143G0-I", "serial": "XYZ999",
           "online": True}   # no firmware key at all
    nbx.ensure_camera_device(cam, "hikvision-nvr")

    cf = devices_ep.created[0]["custom_fields"]
    assert "cam_firmware" not in cf


def test_cam_firmware_field_registered():
    names = [n for n, _t, _l in nbx.CUSTOM_FIELDS]
    assert "cam_firmware" in names
