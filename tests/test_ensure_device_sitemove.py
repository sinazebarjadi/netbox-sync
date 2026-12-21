"""Regression: _ensure_device must survive moving a device to a new site when
it still carries a rack/U position from the old site.

NetBox validates the whole device object on PATCH, so updating `site` while
`rack` still points at the old site's rack returns:
    400 {'rack': ['Rack Rack-3 does not belong to site DC-East.']}
The ensure path must retry once with rack/position/face cleared.
"""
import types

import netbox_sync.netbox as nbx


class _FakeDevices:
    """Records every update() payload; fails the first site-move PATCH with
    the exact NetBox rack/site validation error."""

    def __init__(self):
        self.updates = []
        self._fail_first = True

    def update(self, payload):
        self.updates.append(payload)
        if self._fail_first and any("site" in p for p in payload):
            self._fail_first = False
            raise Exception(
                "The request failed with code 400 Bad Request: "
                "{'rack': ['Rack Rack-3 does not belong to site DC-East.']}")
        return []


class _Existing:
    id = 42
    name = "srv-web-12"


def _patch_common(monkeypatch, devices_ep):
    fake_api = types.SimpleNamespace(
        dcim=types.SimpleNamespace(devices=devices_ep))
    monkeypatch.setattr(nbx, "get_netbox", lambda: fake_api)
    monkeypatch.setattr(nbx, "get_or_create_manufacturer", lambda n: 1)
    monkeypatch.setattr(nbx, "get_or_create_role", lambda n, c="9e9e9e": 2)
    monkeypatch.setattr(nbx, "get_or_create_site", lambda n: 99)
    monkeypatch.setattr(nbx, "get_or_create_device_type", lambda m, mid, mm=None: 3)
    monkeypatch.setattr(nbx, "resolve_site", lambda host, ip: "DC-East")
    # Pretend serial lookup finds the existing racked device in the OLD site
    monkeypatch.setattr(nbx, "find_device", lambda serial, role_name=None: _Existing())


def test_site_move_clears_stale_rack_and_retries(monkeypatch):
    dev = _FakeDevices()
    _patch_common(monkeypatch, dev)

    dev_id = nbx.ensure_server_device(
        {"ip": "10.0.0.49", "hostname": "srv-web-12",
         "model": "ProLiant DL360 Gen9", "serial": "SER0000001",
         "manufacturer": "HPE"})

    assert dev_id == 42
    # first PATCH (raised), second PATCH with rack/position/face cleared
    assert len(dev.updates) == 2
    retry = dev.updates[1][0]
    assert retry["rack"] is None
    assert retry["position"] is None
    assert retry["face"] is None
    assert retry["site"] == 99  # still targeting the NEW site


def test_non_rack_error_is_reraised(monkeypatch):
    class _Boom:
        def update(self, payload):
            raise Exception("500 Internal Server Error: db down")

    _patch_common(monkeypatch, _Boom())
    try:
        nbx.ensure_server_device(
            {"ip": "10.0.0.49", "hostname": "h", "model": "m",
             "serial": "SER0000001", "manufacturer": "HPE"})
        assert False, "expected the unrelated error to propagate"
    except Exception as e:
        assert "db down" in str(e)
