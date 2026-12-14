"""Tests for host ethernet cabling: switch classification and interface naming.

Task 2: _get_switch_type and _rename_host_interface.
"""
import netbox_sync.host_cabling as hc


def _mk_api():
    class Rec:
        def __init__(self, **kw):
            self.__dict__.update(kw)

    class Endpoint:
        def __init__(self):
            self.items = {}
            self._next = 1

        def get(self, **lookup):
            for it in self.items.values():
                ok = True
                for k, v in lookup.items():
                    if k == "device_id":
                        if getattr(it, "device", None) != v:
                            ok = False
                    elif getattr(it, k, None) != v:
                        ok = False
                if ok:
                    return it
            return None

        def filter(self, **lookup):
            return [it for it in self.items.values() if all(getattr(it, k, None) == v for k, v in lookup.items())]

        def create(self, payload):
            rec = Rec(id=self._next, **payload)
            self.items[self._next] = rec
            self._next += 1
            return rec

        def update(self, payload):
            for p in (payload if isinstance(payload, list) else [payload]):
                rid = p.get("id")
                if rid in self.items:
                    for k, v in p.items():
                        if k != "id":
                            setattr(self.items[rid], k, v)
            return True

        def all(self):
            return list(self.items.values())

    api = type("API", (), {
        "dcim": type("DCIM", (), {
            "devices": Endpoint(),
            "interfaces": Endpoint(),
            "cables": Endpoint(),
        })
    })()
    return api


def test_get_switch_type_data():
    """ToR/Core switches -> 'data'."""
    assert hc._get_switch_type({"name": "R17-ToR-SW"}) == "data"
    assert hc._get_switch_type({"name": "Core-SW-01"}) == "data"
    assert hc._get_switch_type({"name": "NXP-Core"}) == "data"
    assert hc._get_switch_type({"name": "ToR-SW"}) == "data"


def test_get_switch_type_mgmt():
    """OOB switches -> 'mgmt'."""
    assert hc._get_switch_type({"name": "R17-OOB-SW"}) == "mgmt"
    assert hc._get_switch_type({"name": "OOB-SW"}) == "mgmt"
    assert hc._get_switch_type({"name": "oob-sw-01"}) == "mgmt"
    assert hc._get_switch_type({"name": "R2-OOB-SW"}) == "mgmt"


def test_rename_host_interface_to_ilo():
    """Rename vmnic6 -> iLO when OOB."""
    api = _mk_api()
    dev = api.dcim.devices.create({"name": "H1"})
    iface = api.dcim.interfaces.create({"device": dev.id, "name": "vmnic6", "type": "10gbase-x-sfpp"})
    hc._rename_host_interface(api, dev.id, "vmnic6", "iLO")
    updated = api.dcim.interfaces.get(device_id=dev.id, name="iLO")
    assert updated is not None
    assert updated.id == iface.id
    assert api.dcim.interfaces.get(device_id=dev.id, name="vmnic6") is None


def test_rename_host_interface_to_ilo2_when_ilo_exists():
    """Second OOB port becomes iLO-2."""
    api = _mk_api()
    dev = api.dcim.devices.create({"name": "H1"})
    api.dcim.interfaces.create({"device": dev.id, "name": "iLO", "type": "1000base-t"})
    iface2 = api.dcim.interfaces.create({"device": dev.id, "name": "vmnic7", "type": "10gbase-x-sfpp"})
    hc._rename_host_interface(api, dev.id, "vmnic7", "iLO")
    assert api.dcim.interfaces.get(device_id=dev.id, name="iLO-2") is not None
    assert api.dcim.interfaces.get(device_id=dev.id, name="iLO-2").id == iface2.id
    assert api.dcim.interfaces.get(device_id=dev.id, name="vmnic7") is None
