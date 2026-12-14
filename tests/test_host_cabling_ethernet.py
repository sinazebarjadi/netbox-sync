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


# ── Task 3: sync_host_ethernet ────────────────────────────────────────────────


def _patch_host_cabling_api(monkeypatch, api):
    monkeypatch.setattr(hc.netbox, "get_netbox", lambda: api)
    monkeypatch.setattr(hc, "get_netbox", lambda: api)


def test_sync_host_ethernet_creates_data_cable_to_po(monkeypatch):
    """Data vmnic -> ToR Po cable."""
    api = _mk_api()
    _patch_host_cabling_api(monkeypatch, api)
    host = api.dcim.devices.create({"name": "afra-host-04.snapp.net"})
    sw = api.dcim.devices.create({"name": "R17-ToR-SW"})
    api.dcim.interfaces.create({"device": sw.id, "name": "Po1", "type": "10gbase-x-sfpp"})

    adapters = [{
        "host_name": "afra-host-04.snapp.net", "vcenter": "afra",
        "nics": [{"name": "vmnic0", "mac": "48:df:37:70:f2:e0", "speed_mb": 10000}],
        "fc_hbas": [],
    }]
    mac_map = {"48:df:37:70:f2:e0": ("192.168.17.1", "Po1", None)}
    switch_by_ip = {"192.168.17.1": {"dev_id": sw.id, "name": "R17-ToR-SW"}}

    summary = hc.sync_host_ethernet(adapters, mac_map, switch_by_ip)
    assert summary["data_cables"] == 1
    assert len(api.dcim.cables.items) == 1
    cable = list(api.dcim.cables.items.values())[0]
    assert "netbox-sync: host data" in (cable.description or "")
    assert "vmnic0" in (cable.description or "")


def test_sync_host_ethernet_creates_mgmt_cable_to_oob_po_and_renames(monkeypatch):
    """OOB vmnic -> renamed iLO, cable mgmt."""
    api = _mk_api()
    _patch_host_cabling_api(monkeypatch, api)
    host = api.dcim.devices.create({"name": "afra-host-04.snapp.net"})
    sw = api.dcim.devices.create({"name": "R17-OOB-SW"})
    api.dcim.interfaces.create({"device": sw.id, "name": "Po1", "type": "10gbase-x-sfpp"})

    adapters = [{
        "host_name": "afra-host-04.snapp.net", "vcenter": "afra",
        "nics": [{"name": "vmnic6", "mac": "48:df:37:70:f2:e0", "speed_mb": 10000}],
        "fc_hbas": [],
    }]
    mac_map = {"48:df:37:70:f2:e0": ("192.168.17.248", "Po1", None)}
    switch_by_ip = {"192.168.17.248": {"dev_id": sw.id, "name": "R17-OOB-SW"}}

    summary = hc.sync_host_ethernet(adapters, mac_map, switch_by_ip)
    assert summary["mgmt_cables"] == 1
    assert summary["data_cables"] == 0
    # interface renamed to iLO
    assert api.dcim.interfaces.get(device_id=host.id, name="iLO") is not None
    assert api.dcim.interfaces.get(device_id=host.id, name="vmnic6") is None
    cable = list(api.dcim.cables.items.values())[0]
    assert "netbox-sync: host mgmt" in (cable.description or "")
    assert "iLO" in (cable.description or "")


def test_sync_host_ethernet_second_oob_port_becomes_ilo2(monkeypatch):
    """Two OOB ports -> iLO and iLO-2."""
    api = _mk_api()
    _patch_host_cabling_api(monkeypatch, api)
    host = api.dcim.devices.create({"name": "afra-host-04.snapp.net"})
    sw = api.dcim.devices.create({"name": "R17-OOB-SW"})
    api.dcim.interfaces.create({"device": sw.id, "name": "Po1", "type": "10gbase-x-sfpp"})
    api.dcim.interfaces.create({"device": sw.id, "name": "Po2", "type": "10gbase-x-sfpp"})

    adapters = [{
        "host_name": "afra-host-04.snapp.net", "vcenter": "afra",
        "nics": [
            {"name": "vmnic6", "mac": "48:df:37:70:f2:e0", "speed_mb": 10000},
            {"name": "vmnic7", "mac": "48:df:37:70:f2:e1", "speed_mb": 10000},
        ],
        "fc_hbas": [],
    }]
    mac_map = {
        "48:df:37:70:f2:e0": ("192.168.17.248", "Po1", None),
        "48:df:37:70:f2:e1": ("192.168.17.248", "Po2", None),
    }
    switch_by_ip = {"192.168.17.248": {"dev_id": sw.id, "name": "R17-OOB-SW"}}

    summary = hc.sync_host_ethernet(adapters, mac_map, switch_by_ip)
    assert summary["mgmt_cables"] == 2
    assert api.dcim.interfaces.get(device_id=host.id, name="iLO") is not None
    assert api.dcim.interfaces.get(device_id=host.id, name="iLO-2") is not None


def test_sync_host_ethernet_dedupes_alias_macs(monkeypatch):
    """Two vmnics sharing a MAC -> only one cable."""
    api = _mk_api()
    _patch_host_cabling_api(monkeypatch, api)
    host = api.dcim.devices.create({"name": "afra-host-04.snapp.net"})
    sw = api.dcim.devices.create({"name": "R17-ToR-SW"})
    api.dcim.interfaces.create({"device": sw.id, "name": "Po1", "type": "10gbase-x-sfpp"})

    adapters = [{
        "host_name": "afra-host-04.snapp.net", "vcenter": "afra",
        "nics": [
            {"name": "vmnic0", "mac": "48:df:37:70:f2:e0", "speed_mb": 10000},
            {"name": "vmnic1", "mac": "48:df:37:70:f2:e0", "speed_mb": 10000},  # alias
        ],
        "fc_hbas": [],
    }]
    mac_map = {"48:df:37:70:f2:e0": ("192.168.17.1", "Po1", None)}
    switch_by_ip = {"192.168.17.1": {"dev_id": sw.id, "name": "R17-ToR-SW"}}

    summary = hc.sync_host_ethernet(adapters, mac_map, switch_by_ip)
    assert summary["data_cables"] == 1
    assert len(api.dcim.cables.items) == 1


def test_sync_host_ethernet_no_mac_no_cable(monkeypatch):
    """vmnic not in mac_map -> interface created, no cable."""
    api = _mk_api()
    _patch_host_cabling_api(monkeypatch, api)
    host = api.dcim.devices.create({"name": "afra-host-04.snapp.net"})

    adapters = [{
        "host_name": "afra-host-04.snapp.net", "vcenter": "afra",
        "nics": [{"name": "vmnic0", "mac": "aa:bb:cc:dd:ee:ff", "speed_mb": 10000}],
        "fc_hbas": [],
    }]
    mac_map = {}
    switch_by_ip = {}

    summary = hc.sync_host_ethernet(adapters, mac_map, switch_by_ip)
    assert summary["data_cables"] == 0
    assert len(api.dcim.cables.items) == 0
    # interface still created
    assert api.dcim.interfaces.get(device_id=host.id, name="vmnic0") is not None
