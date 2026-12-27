"""Empty/unconfigured NVR channels must never reach NetBox.

An empty channel has no IP, no serial and no model — only a generic slot
label like "IPCamera 17", "Camera 01" or "Channel15". Those are unpopulated
NVR slots, not cameras, so every collector must drop them and the sync layer
must refuse to create a device for them even if one slips through.
"""
import netbox_sync.collectors.hikvision as hk


def test_placeholder_detects_generic_ipcam_labels():
    """A slot named "IPCamera 17" with no IP/serial/model is empty."""
    for name in ("IPCamera 17", "IPCamera 46", "IP Camera 3", "IPCAMERA 12",
                 "Camera 01", "Camera 12", "Camera", "Channel15",
                 "Channel 15", "IP Channel 7"):
        cam = {"channel": "1", "name": name, "ip": None,
               "model": None, "serial": None}
        assert hk._is_placeholder_camera(cam) is True, name


def test_placeholder_keeps_camera_with_any_identifier():
    """A real camera always has at least one of IP, serial or model."""
    cases = [
        {"name": "IPCamera 17", "ip": "192.0.2.10", "serial": None, "model": None},
        {"name": "IPCamera 17", "ip": None, "serial": "ABC123", "model": None},
        {"name": "IPCamera 17", "ip": None, "serial": None, "model": "DS-2CD"},
        {"name": None, "ip": "192.0.2.11", "serial": None, "model": None},
    ]
    for cam in cases:
        assert hk._is_placeholder_camera(cam) is False, cam


def test_placeholder_rejects_named_slot_without_ip_or_serial():
    """A leftover custom title with no IP/serial/model is still an empty slot —
    a camera name alone is not evidence a camera is attached (Hikvision keeps a
    configured channel's IP even when the camera is merely offline)."""
    cam = {"name": "Entrance", "ip": None, "serial": None, "model": None}
    assert hk._is_placeholder_camera(cam) is True


def test_placeholder_rejects_empty_payload():
    assert hk._is_placeholder_camera({}) is True
    assert hk._is_placeholder_camera({"name": None, "ip": None,
                                      "serial": None, "model": None}) is True


def test_collect_drops_empty_channels_from_camera_list(monkeypatch):
    """hikvision_collect must not include empty slots in data["cameras"]."""
    class _FakeSession:
        def __init__(self, *a, **k): pass
        def get(self, path):
            if path == "/ISAPI/System/deviceInfo":
                return "<DeviceInfo><deviceName>NVR</deviceName></DeviceInfo>"
            if path == "/ISAPI/ContentMgmt/InputProxy/channels":
                # channel 3 = real camera, channel 17 = empty slot
                return ("<InputProxyChannelList>"
                        "<InputProxyChannel><id>3</id><name>C3</name>"
                        "<sourceInputPortDescriptor><ipAddress>192.0.2.30</ipAddress>"
                        "<model>DS-2CD2143G2-I</model>"
                        "<serialNumber>DS-2CD2143G2-I20210101AAWRL12345678</serialNumber>"
                        "</sourceInputPortDescriptor></InputProxyChannel>"
                        "<InputProxyChannel><id>17</id><name>IPCamera 17</name>"
                        "</InputProxyChannel>"
                        "</InputProxyChannelList>")
            if path == "/ISAPI/ContentMgmt/InputProxy/channels/status":
                return "<InputProxyChannelStatusList/>"
            if path.endswith("/deviceInfo"):
                # Only the real channel (3) answers; an empty slot 404s.
                if "/channels/17/" in path:
                    raise RuntimeError("empty channel")
                return ("<DeviceInfo><serialNumber>DS-2CD2143G2-I20210101AAWRL12345678</serialNumber>"
                        "<macAddress>b4:0b:44:12:ab:cd</macAddress></DeviceInfo>")
            raise RuntimeError(path)
        def logout(self): pass

    monkeypatch.setattr(hk, "HikvisionSession", _FakeSession)
    monkeypatch.setattr(hk.time, "sleep", lambda s: None)

    out = hk.hikvision_collect("10.0.0.1")
    names = [c.get("name") for c in out["cameras"]]
    assert "IPCamera 17" not in names
    assert len(out["cameras"]) == 1
    assert out["cameras"][0]["serial"] == "L12345678"
