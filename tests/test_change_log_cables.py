"""Change-log coverage for cable create/move in the cabling paths."""
from types import SimpleNamespace

import netbox_sync.change_log as cl
import netbox_sync.collectors.cisco as cisco
import netbox_sync.host_cabling as hc


class Term(dict):
    def __init__(self, iface_id):
        super().__init__(object_id=iface_id)


class Cable:
    _next = 100
    def __init__(self, a, b, description=""):
        self.id = Cable._next
        Cable._next += 1
        self.a_terminations = [Term(a)]
        self.b_terminations = [Term(b)]
        self.description = description
        self.deleted = False

    def delete(self):
        self.deleted = True


class EP:
    def __init__(self, cables, ifaces):
        self._cables = cables
        self._ifaces = ifaces

    def filter(self, **kw):
        if "device_id" in kw:
            dev = kw["device_id"]
            return [c for c in self._cables if not c.deleted and
                    dev in (getattr(c, "_dev", None),)]
        if "interface_id" in kw:
            iid = kw["interface_id"]
            return [c for c in self._cables if not c.deleted and
                    iid in (c.a_terminations[0]["object_id"], c.b_terminations[0]["object_id"])]
        return []

    def get(self, **kw):
        if "id" in kw:
            return self._ifaces.get(kw["id"])
        if "device_id" in kw and "name" in kw:
            for i in self._ifaces.values():
                if getattr(getattr(i, "device", None), "id", None) == kw["device_id"] \
                        and i.name == kw["name"]:
                    return i
        return None

    def create(self, payload):
        a = payload["a_terminations"][0]["object_id"]
        b = payload["b_terminations"][0]["object_id"]
        c = Cable(a, b, payload.get("description", ""))
        c._dev = 7          # the host in these tests owns iface 21
        self._cables.append(c)
        return c

    def update(self, payloads):
        for p in payloads:
            for c in self._cables:
                if c.id == p["id"]:
                    if "a_terminations" in p:
                        c.a_terminations = [Term(p["a_terminations"][0]["object_id"])]
                        c.b_terminations = [Term(p["b_terminations"][0]["object_id"])]
                    if "description" in p:
                        c.description = p["description"]
        return True


class Iface:
    def __init__(self, iid, name, device):
        self.id = iid
        self.name = name
        self.device = device


def _api(cables, ifaces):
    return SimpleNamespace(dcim=SimpleNamespace(cables=EP(cables, ifaces),
                                                interfaces=EP([], ifaces)))


def _capture(monkeypatch):
    rows = []
    monkeypatch.setattr(cl, "_WRITER", rows.append)
    monkeypatch.setattr(cl, "_RUN_ID", None)
    return rows


def test_device_cable_creation_is_recorded(monkeypatch):
    rows = _capture(monkeypatch)
    dev = SimpleNamespace(id=1, name="ap-1")
    swif = Iface(50, "Gi1/0/5", SimpleNamespace(id=2, name="sw-1"))
    api = _api([], {50: swif})
    monkeypatch.setattr(cisco.netbox, "get_netbox", lambda: api)
    mac_map = {"aa:bb:cc:dd:ee:01": ("10.0.0.2", "Gi1/0/5", 5)}
    assert cisco.sync_device_cable(dev, 11, "wifig", "aa:bb:cc:dd:ee:01",
                                   mac_map, {"10.0.0.2": {"dev_id": 2, "name": "sw-1"}},
                                   "ap") is True
    assert len(rows) == 1
    r = rows[0]
    assert (r["category"], r["action"]) == ("cable", "created")
    assert r["device"] == "ap-1" and r["peer_device"] == "sw-1"
    assert "Gi1/0/5" in r["object_desc"]


def test_device_cable_rerun_records_nothing(monkeypatch):
    rows = _capture(monkeypatch)
    dev = SimpleNamespace(id=1, name="ap-1")
    swif = Iface(50, "Gi1/0/5", SimpleNamespace(id=2, name="sw-1"))
    cables = []
    api = _api(cables, {50: swif})
    mac_map = {"aa:bb:cc:dd:ee:01": ("10.0.0.2", "Gi1/0/5", 5)}
    swb = {"10.0.0.2": {"dev_id": 2, "name": "sw-1"}}
    from netbox_sync import netbox as nb
    monkeypatch.setattr(nb, "get_netbox", lambda: api)
    monkeypatch.setattr(cisco.netbox, "get_netbox", lambda: api)
    cisco.sync_device_cable(dev, 11, "wifig", "aa:bb:cc:dd:ee:01", mac_map, swb, "ap")
    rows.clear()
    cisco.sync_device_cable(dev, 11, "wifig", "aa:bb:cc:dd:ee:01", mac_map, swb, "ap")
    assert rows == []


def test_reconcile_cable_creation_and_move_are_recorded(monkeypatch):
    rows = _capture(monkeypatch)
    host = SimpleNamespace(id=7, name="esxi-7")
    pe1 = Iface(60, "Te1/0/1", SimpleNamespace(id=3, name="tor-3"))
    api = _api([], {60: pe1})
    monkeypatch.setattr(hc.netbox, "get_netbox", lambda: api)
    monkeypatch.setattr(hc, "get_netbox", lambda: api)
    assert hc._reconcile_cable(api, host, 21, 60, "netbox-sync: host data", "vmnic0 <-> tor-3 Te1/0/1")
    assert rows[-1]["category"] == "cable" and rows[-1]["action"] == "created"
    # move to another peer interface
    pe2 = Iface(61, "Te1/0/2", SimpleNamespace(id=3, name="tor-3"))
    api.dcim.interfaces._ifaces[61] = pe2
    assert hc._reconcile_cable(api, host, 21, 61, "netbox-sync: host data", "vmnic0 <-> tor-3 Te1/0/2")
    assert rows[-1]["action"] == "moved"
    assert "Te1/0/1" in rows[-1]["before"] and "Te1/0/2" in rows[-1]["after"]
