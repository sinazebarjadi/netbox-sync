"""Change-log coverage for management-IP changes and status flips."""
from types import SimpleNamespace

import netbox_sync.change_log as cl
import netbox_sync.netbox as nb


def _capture(monkeypatch):
    rows = []
    monkeypatch.setattr(cl, "_WRITER", rows.append)
    monkeypatch.setattr(cl, "_RUN_ID", None)
    return rows


def test_mark_offline_is_recorded(monkeypatch):
    rows = _capture(monkeypatch)
    updates = []
    api = SimpleNamespace(dcim=SimpleNamespace(
        devices=SimpleNamespace(update=lambda p: updates.extend(p))))
    monkeypatch.setattr(nb, "get_netbox", lambda: api)
    nb._mark_offline(5, "host-5", "redfish_enabled", "Server")
    assert len(rows) == 1
    r = rows[0]
    assert (r["category"], r["action"]) == ("status", "offline")
    assert r["device"] == "host-5" and r["device_id"] == 5


def test_device_seen_again_is_recorded_online(monkeypatch):
    rows = _capture(monkeypatch)
    monkeypatch.setattr(nb, "_scan_fail_counts", {"10.0.0.5": 1})
    nb._check_offline("10.0.0.5", {"10.0.0.5"}, 5, "host-5",
                      lambda *a: None, "Server")
    assert len(rows) == 1
    r = rows[0]
    assert (r["category"], r["action"]) == ("status", "online")
    assert r["device"] == "host-5"


def test_primary_ip_change_is_recorded(monkeypatch):
    rows = _capture(monkeypatch)
    ip_rec = SimpleNamespace(id=10, assigned_object_id=None,
                             assigned_object_type=None)
    iface = SimpleNamespace(id=11)
    dev = SimpleNamespace(name="host-7",
                          primary_ip4=SimpleNamespace(address="10.0.0.1/32"))
    device_updates = []
    api = SimpleNamespace(
        ipam=SimpleNamespace(ip_addresses=SimpleNamespace(
            filter=lambda **kw: [ip_rec],
            update=lambda p: None)),
        dcim=SimpleNamespace(
            interfaces=SimpleNamespace(get=lambda **kw: iface),
            devices=SimpleNamespace(get=lambda **kw: dev,
                                    update=lambda p: device_updates.extend(p))))
    monkeypatch.setattr(nb, "get_netbox", lambda: api)
    nb.ensure_primary_ip(7, "10.0.0.2", "host-7")
    assert len(rows) == 1
    r = rows[0]
    assert (r["category"], r["action"]) == ("ip", "changed")
    assert r["before"] == "10.0.0.1/32" and r["after"] == "10.0.0.2"
    assert r["device"] == "host-7"
