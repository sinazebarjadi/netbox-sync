"""Camera serials must always be stored in the normalized hardware form.

The NVR reports a combined string like
    DS-2CD1143G0-I20211208AAWRJ21083400
whose real hardware serial is everything after AWR/BWR (J21083400). If a
per-channel deviceInfo call fails, the raw combined string used to leak
through and NetBox ended up with:
  * the full model+date+serial blob in cam_serial, and
  * a stale cam_serial that never re-synced even though device.serial was right.
"""
import netbox_sync.netbox as nbx
from netbox_sync.collectors.hikvision import _extract_camera_serial

RAW = "DS-2CD1143G0-I20211208AAWRJ21083400"
REAL = "J21083400"


def test_extract_serial_handles_quoted_and_plain_forms():
    assert _extract_camera_serial(RAW) == REAL
    assert _extract_camera_serial(f'"{RAW}"') == REAL
    assert _extract_camera_serial(REAL) == REAL
    assert _extract_camera_serial(None) is None
    assert _extract_camera_serial("") == ""


# ── ensure_camera_device is the last line of defence ────────────────────────

def _fake_api(devices):
    from types import SimpleNamespace

    class _EP:
        def __init__(self, items): self.items = list(items); self.created = []; self.updated = []
        def filter(self, **kw):
            out = [d for d in self.items if not getattr(d, "deleted", False)]
            for k, v in kw.items():
                if k in ("site_id", "role_id"):
                    out = [d for d in out if getattr(d, k, None) == v]
                elif k == "name":
                    out = [d for d in out if d.name == v]
            return out
        def get(self, **kw):
            m = self.filter(**kw)
            return m[0] if m else None
        def create(self, payload):
            self.created.append(payload)
            rec = SimpleNamespace(id=5000, name=payload.get("name"),
                                  serial=payload.get("serial"),
                                  custom_fields=payload.get("custom_fields", {}),
                                  site_id=payload.get("site"), role_id=payload.get("role"))
            self.items.append(rec)
            return rec
        def update(self, payloads, current=None):
            self.updated.extend(payloads)
            for p in payloads:
                if current is not None and "custom_fields" in p:
                    current.custom_fields = p["custom_fields"]

    ep = _EP(devices)
    return SimpleNamespace(dcim=SimpleNamespace(devices=ep)), ep


def _wire(monkeypatch, ep, site_id=7):
    from types import SimpleNamespace
    if not hasattr(ep, "items"):
        pass
    api = SimpleNamespace(dcim=SimpleNamespace(devices=ep))
    monkeypatch.setattr(nbx, "get_netbox", lambda: api)
    monkeypatch.setattr(nbx, "get_or_create_manufacturer", lambda n: 5)
    monkeypatch.setattr(nbx, "get_or_create_role", lambda n, *a: 51)
    monkeypatch.setattr(nbx, "get_or_create_site", lambda n: site_id)
    monkeypatch.setattr(nbx, "get_or_create_device_type", lambda *a, **k: 77)
    monkeypatch.setattr(nbx, "get_or_create_platform", lambda *a, **k: None)
    monkeypatch.setattr(nbx, "resolve_site", lambda name, ip: "S")
    monkeypatch.setattr(nbx, "_device_endpoint", lambda api: api.dcim.devices)


def test_camera_device_never_stores_raw_combined_serial(monkeypatch):
    """Even if a collector leaks the combined string, the stored serial must
    be the extracted hardware serial."""
    from types import SimpleNamespace
    devices = []
    _wire(monkeypatch, devices)
    api, ep = _fake_api(devices)
    _wire(monkeypatch, ep)

    cam = {"channel": 7, "name": "F01 Stairs", "ip": "192.0.2.91",
           "model": "DS-2CD1143G0-I", "serial": RAW, "online": True,
           "manufacturer": "Hikvision"}
    nbx.ensure_camera_device(cam, "NXP-NVR", manufacturer="Hikvision")

    assert ep.created, "camera should be created"
    created = ep.created[0]
    assert created["serial"] == REAL
    assert created["custom_fields"]["cam_serial"] == REAL


def test_camera_device_syncs_stale_cam_serial_on_update(monkeypatch):
    """The real production case: device.serial is already the correct hardware
    serial, but cam_serial still holds the raw combined blob, and this run's
    collector returned NO serial (proxied deviceInfo failed). The stale
    cam_serial must be repaired from device.serial — otherwise it never heals."""
    from types import SimpleNamespace
    existing = SimpleNamespace(
        id=9942, name="Camera 01", site_id=7, role_id=51,
        role=SimpleNamespace(name="Camera"),
        serial=REAL,
        custom_fields={"cam_serial": RAW, "cam_nvr": "HQ-NVR", "cam_channel": 5})
    api, ep = _fake_api([existing])
    _wire(monkeypatch, ep, site_id=7)
    # serial is empty this run -> find_device won't match; slot match must adopt
    monkeypatch.setattr(nbx, "find_device", lambda serial, role_name=None: None)

    cam = {"channel": 5, "name": "Camera 01", "ip": "192.0.2.50",
           "model": "DS-2CD2T43G2-2I", "serial": None, "online": True,
           "manufacturer": "Hikvision"}
    dev_id = nbx.ensure_camera_device(cam, "HQ-NVR", manufacturer="Hikvision")

    assert dev_id == 9942, "must adopt the existing camera, not duplicate it"
    assert ep.created == [], "no duplicate camera may be created"
    assert ep.updated, "existing camera must be updated"
    assert ep.updated[-1]["custom_fields"]["cam_serial"] == REAL


def test_camera_slot_match_does_not_cross_nvr(monkeypatch):
    """Channel numbers repeat across NVRs, so a slot match must also verify the
    NVR: a camera on channel 5 of NVR-A must never adopt NVR-B's channel 5."""
    from types import SimpleNamespace
    other = SimpleNamespace(
        id=7001, name="Camera 01", site_id=7, role_id=51,
        role=SimpleNamespace(name="Camera"),
        serial=REAL,
        custom_fields={"cam_serial": REAL, "cam_nvr": "OTHER-NVR",
                       "cam_channel": 5})
    api, ep = _fake_api([other])
    _wire(monkeypatch, ep, site_id=7)
    monkeypatch.setattr(nbx, "find_device", lambda serial, role_name=None: None)

    cam = {"channel": 5, "name": "Camera 01", "ip": "192.0.2.50",
           "model": "DS-2CD2T43G2-2I", "serial": None, "online": True,
           "manufacturer": "Hikvision"}
    dev_id = nbx.ensure_camera_device(cam, "HQ-NVR", manufacturer="Hikvision")

    assert dev_id != 7001
    assert ep.created, "a camera for HQ-NVR must be created"
