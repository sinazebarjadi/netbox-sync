"""Tests for host ethernet cabling: switch classification and interface naming.

Task 2: _get_switch_type and the Po/OOB-hit guards.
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


def test_is_port_channel():
    """Port-channels are uplinks, never host access ports."""
    assert hc._is_port_channel("Po1") is True
    assert hc._is_port_channel("po10") is True
    assert hc._is_port_channel("Port-channel3") is True
    assert hc._is_port_channel("Gi1/0/14") is False
    assert hc._is_port_channel("Te1/1/3") is False
    assert hc._is_port_channel(None) is False


# ── Task 3: sync_host_ethernet ────────────────────────────────────────────────


def _patch_host_cabling_api(monkeypatch, api):
    monkeypatch.setattr(hc.netbox, "get_netbox", lambda: api)
    monkeypatch.setattr(hc, "get_netbox", lambda: api)


def test_sync_host_ethernet_creates_data_cable_to_physical_port(monkeypatch):
    """Data vmnic -> ToR physical access port cable."""
    api = _mk_api()
    _patch_host_cabling_api(monkeypatch, api)
    host = api.dcim.devices.create({"name": "afra-host-04.snapp.net"})
    sw = api.dcim.devices.create({"name": "R17-ToR-SW"})
    api.dcim.interfaces.create({"device": sw.id, "name": "Te1/0/1", "type": "10gbase-x-sfpp"})

    adapters = [{
        "host_name": "afra-host-04.snapp.net", "vcenter": "afra",
        "nics": [{"name": "vmnic0", "mac": "48:df:37:70:f2:e0", "speed_mb": 10000}],
        "fc_hbas": [],
    }]
    mac_map = {"48:df:37:70:f2:e0": ("192.168.17.1", "Te1/0/1", None)}
    switch_by_ip = {"192.168.17.1": {"dev_id": sw.id, "name": "R17-ToR-SW"}}

    summary = hc.sync_host_ethernet(adapters, mac_map, switch_by_ip)
    assert summary["data_cables"] == 1
    assert len(api.dcim.cables.items) == 1
    cable = list(api.dcim.cables.items.values())[0]
    assert "netbox-sync: host data" in (cable.description or "")
    assert "vmnic0" in (cable.description or "")


def test_sync_host_ethernet_oob_port_channel_hit_does_not_rename(monkeypatch):
    """Regression: a vmnic MAC learned on an OOB port-channel (flooding on the
    OOB uplink) must NOT turn the data NIC into an iLO interface/cable.

    Real production bug: Afra-Host-05 vmnic4 was renamed iLO-2 and the cable
    label said mgmt, while the interface was cabled to R16-ToR-SW.
    """
    api = _mk_api()
    _patch_host_cabling_api(monkeypatch, api)
    host = api.dcim.devices.create({"name": "afra-host-05.snapp.net"})
    oob = api.dcim.devices.create({"name": "R17-OOB-SW"})
    api.dcim.interfaces.create({"device": oob.id, "name": "Po1", "type": "10gbase-x-sfpp"})

    adapters = [{
        "host_name": "afra-host-05.snapp.net", "vcenter": "afra",
        "nics": [{"name": "vmnic4", "mac": "48:df:37:26:41:c0", "speed_mb": 10000}],
        "fc_hbas": [],
    }]
    mac_map = {"48:df:37:26:41:c0": ("192.168.17.248", "Po1", None)}
    switch_by_ip = {"192.168.17.248": {"dev_id": oob.id, "name": "R17-OOB-SW"}}

    summary = hc.sync_host_ethernet(adapters, mac_map, switch_by_ip)
    assert summary["mgmt_cables"] == 0
    assert summary["data_cables"] == 0
    assert len(api.dcim.cables.items) == 0
    # interface keeps its vmnic name, no iLO was invented
    assert api.dcim.interfaces.get(device_id=host.id, name="vmnic4") is not None
    assert api.dcim.interfaces.get(device_id=host.id, name="iLO") is None
    assert api.dcim.interfaces.get(device_id=host.id, name="iLO-2") is None


def test_sync_host_ethernet_cdp_wins_over_oob_port_channel_hit(monkeypatch):
    """CDP points at the real ToR access port -> data cable there, no rename."""
    api = _mk_api()
    _patch_host_cabling_api(monkeypatch, api)
    host = api.dcim.devices.create({"name": "afra-host-05.snapp.net"})
    tor = api.dcim.devices.create({"name": "R16-ToR-SW"})
    oob = api.dcim.devices.create({"name": "R17-OOB-SW"})
    api.dcim.interfaces.create({"device": tor.id, "name": "Te2/0/9", "type": "10gbase-x-sfpp"})
    api.dcim.interfaces.create({"device": oob.id, "name": "Po1", "type": "10gbase-x-sfpp"})

    adapters = [{
        "host_name": "afra-host-05.snapp.net", "vcenter": "afra",
        "nics": [{"name": "vmnic4", "mac": "48:df:37:26:41:c0", "speed_mb": 10000}],
        "fc_hbas": [],
    }]
    mac_map = {"48:df:37:26:41:c0": ("192.168.17.248", "Po1", None)}
    switch_by_ip = {
        "192.168.17.248": {"dev_id": oob.id, "name": "R17-OOB-SW"},
        "192.168.17.250": {"dev_id": tor.id, "name": "R16-ToR-SW"},
    }
    host_port_map = {
        ("afra-host-05.snapp.net", "vmnic4"):
            ("R16-ToR-SW.snapp.net", "192.168.17.250", "TenGigabitEthernet2/0/9"),
    }

    summary = hc.sync_host_ethernet(adapters, mac_map, switch_by_ip,
                                   host_port_map=host_port_map)
    assert summary["data_cables"] == 1
    assert summary["mgmt_cables"] == 0
    cable = list(api.dcim.cables.items.values())[0]
    assert "netbox-sync: host data" in cable.description
    assert "vmnic4" in cable.description
    assert "Te2/0/9" in cable.description
    assert api.dcim.interfaces.get(device_id=host.id, name="vmnic4") is not None
    assert api.dcim.interfaces.get(device_id=host.id, name="iLO") is None


def test_sync_host_ethernet_data_mac_map_physical_port_still_cabled(monkeypatch):
    """No CDP: a physical (non-Po) port on a data switch is still used."""
    api = _mk_api()
    _patch_host_cabling_api(monkeypatch, api)
    host = api.dcim.devices.create({"name": "hq-host-01.snapp.net"})
    sw = api.dcim.devices.create({"name": "R2-ServerFarm-SW"})
    api.dcim.interfaces.create({"device": sw.id, "name": "Gi1/0/1", "type": "1000base-t"})

    adapters = [{
        "host_name": "hq-host-01.snapp.net", "vcenter": "hq",
        "nics": [{"name": "vmnic0", "mac": "aa:bb:cc:dd:ee:01", "speed_mb": 1000}],
        "fc_hbas": [],
    }]
    mac_map = {"aa:bb:cc:dd:ee:01": ("172.31.250.196", "Gi1/0/1", None)}
    switch_by_ip = {"172.31.250.196": {"dev_id": sw.id, "name": "R2-ServerFarm-SW"}}

    summary = hc.sync_host_ethernet(adapters, mac_map, switch_by_ip)
    assert summary["data_cables"] == 1
    cable = list(api.dcim.cables.items.values())[0]
    assert "netbox-sync: host data" in cable.description


def test_sync_host_ethernet_dedupes_alias_macs(monkeypatch):
    """Two vmnics sharing a MAC -> only one cable."""
    api = _mk_api()
    _patch_host_cabling_api(monkeypatch, api)
    host = api.dcim.devices.create({"name": "afra-host-04.snapp.net"})
    sw = api.dcim.devices.create({"name": "R17-ToR-SW"})
    api.dcim.interfaces.create({"device": sw.id, "name": "Te1/0/1", "type": "10gbase-x-sfpp"})

    adapters = [{
        "host_name": "afra-host-04.snapp.net", "vcenter": "afra",
        "nics": [
            {"name": "vmnic0", "mac": "48:df:37:70:f2:e0", "speed_mb": 10000},
            {"name": "vmnic1", "mac": "48:df:37:70:f2:e0", "speed_mb": 10000},  # alias
        ],
        "fc_hbas": [],
    }]
    mac_map = {"48:df:37:70:f2:e0": ("192.168.17.1", "Te1/0/1", None)}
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


# ── iLO cabling: only real BMC MAC evidence ───────────────────────────────────


def test_ilo_skipped_without_bmc_mac(monkeypatch):
    """No BMC MAC -> no iLO interface invented (regression: vmnic MACs were used)."""
    api = _mk_api()
    _patch_host_cabling_api(monkeypatch, api)
    host = api.dcim.devices.create({"name": "afra-host-05.snapp.net"})

    adapters = [{
        "host_name": "afra-host-05.snapp.net", "vcenter": "afra",
        "nics": [{"name": "vmnic4", "mac": "48:df:37:26:41:c0", "speed_mb": 10000}],
        "fc_hbas": [],
    }]
    mac_map = {"48:df:37:26:41:c0": ("192.168.17.248", "Gi1/0/14", None)}
    switch_by_ip = {"192.168.17.248": {"dev_id": 99, "name": "R17-OOB-SW"}}

    summary = hc.sync_ilo_cabling(adapters, mac_map, switch_by_ip)
    assert summary["ilo_cables"] == 0
    assert len(api.dcim.cables.items) == 0
    assert api.dcim.interfaces.get(device_id=host.id, name="iLO") is None


def test_ilo_cabled_from_bmc_mac(monkeypatch):
    """BMC MAC found on an OOB physical port -> iLO interface + mgmt cable."""
    api = _mk_api()
    _patch_host_cabling_api(monkeypatch, api)
    host = api.dcim.devices.create({"name": "afra-host-09.snapp.net"})
    oob = api.dcim.devices.create({"name": "R17-OOB-SW"})
    api.dcim.interfaces.create({"device": oob.id, "name": "Gi1/0/14", "type": "1000base-t"})

    adapters = [{
        "host_name": "afra-host-09.snapp.net", "vcenter": "afra",
        "ilo_mac": "98:f2:b3:32:c2:30",
        "nics": [], "fc_hbas": [],
    }]
    mac_map = {"98:f2:b3:32:c2:30": ("192.168.17.248", "Gi1/0/14", 57)}
    switch_by_ip = {"192.168.17.248": {"dev_id": oob.id, "name": "R17-OOB-SW"}}

    summary = hc.sync_ilo_cabling(adapters, mac_map, switch_by_ip)
    assert summary["ilo_cables"] == 1
    iface = api.dcim.interfaces.get(device_id=host.id, name="iLO")
    assert iface is not None
    assert "98:f2:b3:32:c2:30" in (iface.description or "")
    cable = list(api.dcim.cables.items.values())[0]
    assert "netbox-sync: host mgmt" in cable.description
    assert "Gi1/0/14" in cable.description


def test_ilo_second_port_gets_unique_name(monkeypatch):
    """A second iLO cable on one device must use iLO-2, not overwrite iLO."""
    api = _mk_api()
    _patch_host_cabling_api(monkeypatch, api)
    host = api.dcim.devices.create({"name": "afra-host-09.snapp.net"})
    oob = api.dcim.devices.create({"name": "R17-OOB-SW"})
    api.dcim.interfaces.create({"device": oob.id, "name": "Gi1/0/14", "type": "1000base-t"})
    api.dcim.interfaces.create({"device": oob.id, "name": "Gi1/0/15", "type": "1000base-t"})

    mac_map = {
        "98:f2:b3:32:c2:30": ("192.168.17.248", "Gi1/0/14", 57),
        "98:f2:b3:32:c2:31": ("192.168.17.248", "Gi1/0/15", 57),
    }
    switch_by_ip = {"192.168.17.248": {"dev_id": oob.id, "name": "R17-OOB-SW"}}

    adapters = [{"host_name": "afra-host-09.snapp.net", "ilo_mac": "98:f2:b3:32:c2:30",
                 "nics": [], "fc_hbas": []}]
    hc.sync_ilo_cabling(adapters, mac_map, switch_by_ip)

    # simulate a second BMC port on the same host
    adapters2 = [{"host_name": "afra-host-09.snapp.net", "ilo_mac": "98:f2:b3:32:c2:31",
                  "nics": [], "fc_hbas": []}]
    hc.sync_ilo_cabling(adapters2, mac_map, switch_by_ip)

    assert api.dcim.interfaces.get(device_id=host.id, name="iLO") is not None
    assert api.dcim.interfaces.get(device_id=host.id, name="iLO-2") is not None


def test_ilo_ignores_port_channel_hit(monkeypatch):
    """BMC MAC seen on an uplink port-channel is not a host link."""
    api = _mk_api()
    _patch_host_cabling_api(monkeypatch, api)
    host = api.dcim.devices.create({"name": "afra-host-09.snapp.net"})
    oob = api.dcim.devices.create({"name": "R17-OOB-SW"})
    api.dcim.interfaces.create({"device": oob.id, "name": "Po1", "type": "10gbase-x-sfpp"})

    adapters = [{"host_name": "afra-host-09.snapp.net", "ilo_mac": "98:f2:b3:32:c2:30",
                 "nics": [], "fc_hbas": []}]
    mac_map = {"98:f2:b3:32:c2:30": ("192.168.17.248", "Po1", 57)}
    switch_by_ip = {"192.168.17.248": {"dev_id": oob.id, "name": "R17-OOB-SW"}}

    summary = hc.sync_ilo_cabling(adapters, mac_map, switch_by_ip)
    assert summary["ilo_cables"] == 0
    assert len(api.dcim.cables.items) == 0
    assert api.dcim.interfaces.get(device_id=host.id, name="iLO") is None
