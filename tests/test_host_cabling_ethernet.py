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
            out = []
            for it in self.items.values():
                ok = True
                for k, v in lookup.items():
                    if k == "device_id":
                        if getattr(it, "device", None) != v:
                            ok = False
                    elif getattr(it, k, None) != v:
                        ok = False
                if ok:
                    out.append(it)
            return out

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

    class CableEndpoint(Endpoint):
        """Cables endpoint with the termination filters _reconcile_cable uses."""

        def __init__(self, interfaces):
            super().__init__()
            self.interfaces = interfaces

        @staticmethod
        def _iface_ids(cable):
            ids = []
            for t in (getattr(cable, "a_terminations", None) or []) + \
                     (getattr(cable, "b_terminations", None) or []):
                oid = t.get("object_id") if isinstance(t, dict) \
                      else getattr(t, "object_id", None)
                if oid is not None:
                    ids.append(oid)
            return ids

        def filter(self, **lookup):
            out = []
            for c in self.items.values():
                ids = self._iface_ids(c)
                if "device_id" in lookup:
                    devs = [getattr(self.interfaces.items.get(i), "device", None)
                            for i in ids]
                    if lookup["device_id"] not in devs:
                        continue
                if "interface_id" in lookup and lookup["interface_id"] not in ids:
                    continue
                out.append(c)
            return out

    interfaces = Endpoint()
    api = type("API", (), {
        "dcim": type("DCIM", (), {
            "devices": Endpoint(),
            "interfaces": interfaces,
            "cables": CableEndpoint(interfaces),
        })
    })()
    return api


def test_get_switch_type_data():
    """ToR/Core switches -> 'data'."""
    assert hc._get_switch_type({"name": "tor-a"}) == "data"
    assert hc._get_switch_type({"name": "Core-SW-01"}) == "data"
    assert hc._get_switch_type({"name": "core-b"}) == "data"
    assert hc._get_switch_type({"name": "ToR-SW"}) == "data"


def test_get_switch_type_mgmt():
    """OOB switches -> 'mgmt'."""
    assert hc._get_switch_type({"name": "oob-a"}) == "mgmt"
    assert hc._get_switch_type({"name": "OOB-SW"}) == "mgmt"
    assert hc._get_switch_type({"name": "oob-sw-01"}) == "mgmt"
    assert hc._get_switch_type({"name": "oob-b"}) == "mgmt"


def test_is_port_channel():
    """Port-channels are uplinks, never host access ports."""
    assert hc._is_port_channel("Po1") is True
    assert hc._is_port_channel("po10") is True
    assert hc._is_port_channel("Port-channel3") is True
    assert hc._is_port_channel("Gi1/0/14") is False
    assert hc._is_port_channel("Te1/1/3") is False
    assert hc._is_port_channel(None) is False


# Ã¢â€â‚¬Ã¢â€â‚¬ Task 3: sync_host_ethernet Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬


def _patch_host_cabling_api(monkeypatch, api):
    monkeypatch.setattr(hc.netbox, "get_netbox", lambda: api)
    monkeypatch.setattr(hc, "get_netbox", lambda: api)


def test_sync_host_ethernet_creates_data_cable_to_physical_port(monkeypatch):
    """Data vmnic -> ToR physical access port cable."""
    api = _mk_api()
    _patch_host_cabling_api(monkeypatch, api)
    host = api.dcim.devices.create({"name": "esxi-04.example.com"})
    sw = api.dcim.devices.create({"name": "tor-a"})
    api.dcim.interfaces.create({"device": sw.id, "name": "Te1/0/1", "type": "10gbase-x-sfpp"})

    adapters = [{
        "host_name": "esxi-04.example.com", "vcenter": "afra",
        "nics": [{"name": "vmnic0", "mac": "02:00:00:00:70:e0", "speed_mb": 10000}],
        "fc_hbas": [],
    }]
    mac_map = {"02:00:00:00:70:e0": ("198.51.100.1", "Te1/0/1", None)}
    switch_by_ip = {"198.51.100.1": {"dev_id": sw.id, "name": "tor-a"}}

    summary = hc.sync_host_ethernet(adapters, mac_map, switch_by_ip)
    assert summary["data_cables"] == 1
    assert len(api.dcim.cables.items) == 1
    cable = list(api.dcim.cables.items.values())[0]
    assert "netbox-sync: host data" in (cable.description or "")
    assert "vmnic0" in (cable.description or "")


def test_sync_host_ethernet_oob_port_channel_hit_does_not_rename(monkeypatch):
    """Regression: a vmnic MAC learned on an OOB port-channel (flooding on the
    OOB uplink) must NOT turn the data NIC into an iLO interface/cable.

    Real production bug: esxi-05 vmnic4 was renamed iLO-2 and the cable
    label said mgmt, while the interface was cabled to tor-b.
    """
    api = _mk_api()
    _patch_host_cabling_api(monkeypatch, api)
    host = api.dcim.devices.create({"name": "esxi-05.example.com"})
    oob = api.dcim.devices.create({"name": "oob-a"})
    api.dcim.interfaces.create({"device": oob.id, "name": "Po1", "type": "10gbase-x-sfpp"})

    adapters = [{
        "host_name": "esxi-05.example.com", "vcenter": "afra",
        "nics": [{"name": "vmnic4", "mac": "02:00:00:00:41:c0", "speed_mb": 10000}],
        "fc_hbas": [],
    }]
    mac_map = {"02:00:00:00:41:c0": ("198.51.100.248", "Po1", None)}
    switch_by_ip = {"198.51.100.248": {"dev_id": oob.id, "name": "oob-a"}}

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
    host = api.dcim.devices.create({"name": "esxi-05.example.com"})
    tor = api.dcim.devices.create({"name": "tor-b"})
    oob = api.dcim.devices.create({"name": "oob-a"})
    api.dcim.interfaces.create({"device": tor.id, "name": "Te2/0/9", "type": "10gbase-x-sfpp"})
    api.dcim.interfaces.create({"device": oob.id, "name": "Po1", "type": "10gbase-x-sfpp"})

    adapters = [{
        "host_name": "esxi-05.example.com", "vcenter": "afra",
        "nics": [{"name": "vmnic4", "mac": "02:00:00:00:41:c0", "speed_mb": 10000}],
        "fc_hbas": [],
    }]
    mac_map = {"02:00:00:00:41:c0": ("198.51.100.248", "Po1", None)}
    switch_by_ip = {
        "198.51.100.248": {"dev_id": oob.id, "name": "oob-a"},
        "198.51.100.250": {"dev_id": tor.id, "name": "tor-b"},
    }
    host_port_map = {
        ("esxi-05.example.com", "vmnic4"):
            ("tor-b.example.com", "198.51.100.250", "TenGigabitEthernet2/0/9"),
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
    host = api.dcim.devices.create({"name": "esxi-01.example.com"})
    sw = api.dcim.devices.create({"name": "core-a"})
    api.dcim.interfaces.create({"device": sw.id, "name": "Gi1/0/1", "type": "1000base-t"})

    adapters = [{
        "host_name": "esxi-01.example.com", "vcenter": "hq",
        "nics": [{"name": "vmnic0", "mac": "aa:bb:cc:dd:ee:01", "speed_mb": 1000}],
        "fc_hbas": [],
    }]
    mac_map = {"aa:bb:cc:dd:ee:01": ("198.51.100.196", "Gi1/0/1", None)}
    switch_by_ip = {"198.51.100.196": {"dev_id": sw.id, "name": "core-a"}}

    summary = hc.sync_host_ethernet(adapters, mac_map, switch_by_ip)
    assert summary["data_cables"] == 1
    cable = list(api.dcim.cables.items.values())[0]
    assert "netbox-sync: host data" in cable.description


def test_sync_host_ethernet_resolves_ip_named_host_by_serial(monkeypatch):
    """vCenters that name a host by IP: match the hardware serial instead.

    Regression: five hosts are registered in vCenter by IP, so name
    resolution failed and their vmnics were never cabled even though the
    NetBox server device exists.
    """
    api = _mk_api()
    _patch_host_cabling_api(monkeypatch, api)
    host = api.dcim.devices.create({
        "name": "site-host-01", "serial": "SN-0001",
        "role": type("R", (), {"slug": "server"})(),
    })
    sw = api.dcim.devices.create({"name": "core-b"})
    api.dcim.interfaces.create({"device": sw.id, "name": "Gi2/0/46", "type": "1000base-t"})

    adapters = [{
        "host_name": "198.51.100.60", "host_serial": "SN-0001", "vcenter": "hq",
        "nics": [{"name": "vmnic0", "mac": "02:00:00:00:af:5c", "speed_mb": 1000}],
        "fc_hbas": [],
    }]
    switch_by_ip = {"198.51.100.2": {"dev_id": sw.id, "name": "core-b"}}
    host_port_map = {
        ("198.51.100.60", "vmnic0"):
            ("core-b", "198.51.100.2", "GigabitEthernet2/0/46"),
    }

    summary = hc.sync_host_ethernet(adapters, mac_map={}, switch_by_ip=switch_by_ip,
                                    host_port_map=host_port_map)
    assert summary["hosts"] == 1
    assert summary["data_cables"] == 1
    assert summary["skipped"] == 0
    iface = api.dcim.interfaces.get(device_id=host.id, name="vmnic0")
    assert iface is not None
    assert "MAC=02:00:00:00:af:5c" in (iface.description or "")


def test_sync_host_ethernet_ambiguous_serial_is_skipped(monkeypatch):
    """A serial shared by two devices is not a safe identity Ã¢â‚¬â€ skip."""
    api = _mk_api()
    _patch_host_cabling_api(monkeypatch, api)
    api.dcim.devices.create({"name": "Host-A", "serial": "DUPSERIAL",
                             "role": type("R", (), {"slug": "server"})()})
    api.dcim.devices.create({"name": "Host-B", "serial": "DUPSERIAL",
                             "role": type("R", (), {"slug": "server"})()})

    adapters = [{
        "host_name": "198.51.100.9", "host_serial": "DUPSERIAL", "vcenter": "hq",
        "nics": [{"name": "vmnic0", "mac": "aa:bb:cc:dd:ee:09", "speed_mb": 1000}],
        "fc_hbas": [],
    }]
    summary = hc.sync_host_ethernet(adapters, mac_map={}, switch_by_ip={})
    assert summary["hosts"] == 0
    assert summary["skipped"] == 1
    assert len(api.dcim.cables.items) == 0


def test_sync_host_ethernet_serial_fallback_ignores_non_server(monkeypatch):
    """A non-server device with the same serial must never receive host NICs."""
    api = _mk_api()
    _patch_host_cabling_api(monkeypatch, api)
    api.dcim.devices.create({"name": "BR-SW-01", "serial": "SN-0001",
                             "role": type("R", (), {"slug": "switch"})()})

    adapters = [{
        "host_name": "198.51.100.60", "host_serial": "SN-0001", "vcenter": "hq",
        "nics": [{"name": "vmnic0", "mac": "02:00:00:00:af:5c", "speed_mb": 1000}],
        "fc_hbas": [],
    }]
    summary = hc.sync_host_ethernet(adapters, mac_map={}, switch_by_ip={})
    assert summary["skipped"] == 1
    assert len(api.dcim.cables.items) == 0


def test_sync_host_ethernet_dedupes_alias_macs(monkeypatch):
    """Two vmnics sharing a MAC -> only one cable."""
    api = _mk_api()
    _patch_host_cabling_api(monkeypatch, api)
    host = api.dcim.devices.create({"name": "esxi-04.example.com"})
    sw = api.dcim.devices.create({"name": "tor-a"})
    api.dcim.interfaces.create({"device": sw.id, "name": "Te1/0/1", "type": "10gbase-x-sfpp"})

    adapters = [{
        "host_name": "esxi-04.example.com", "vcenter": "afra",
        "nics": [
            {"name": "vmnic0", "mac": "02:00:00:00:70:e0", "speed_mb": 10000},
            {"name": "vmnic1", "mac": "02:00:00:00:70:e0", "speed_mb": 10000},  # alias
        ],
        "fc_hbas": [],
    }]
    mac_map = {"02:00:00:00:70:e0": ("198.51.100.1", "Te1/0/1", None)}
    switch_by_ip = {"198.51.100.1": {"dev_id": sw.id, "name": "tor-a"}}

    summary = hc.sync_host_ethernet(adapters, mac_map, switch_by_ip)
    assert summary["data_cables"] == 1
    assert len(api.dcim.cables.items) == 1


def test_sync_host_ethernet_no_mac_no_cable(monkeypatch):
    """vmnic not in mac_map -> interface created, no cable."""
    api = _mk_api()
    _patch_host_cabling_api(monkeypatch, api)
    host = api.dcim.devices.create({"name": "esxi-04.example.com"})

    adapters = [{
        "host_name": "esxi-04.example.com", "vcenter": "afra",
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


# Ã¢â€â‚¬Ã¢â€â‚¬ iLO cabling: only real BMC MAC evidence Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬


def test_ilo_skipped_without_bmc_mac(monkeypatch):
    """No BMC MAC -> no iLO interface invented (regression: vmnic MACs were used)."""
    api = _mk_api()
    _patch_host_cabling_api(monkeypatch, api)
    host = api.dcim.devices.create({"name": "esxi-05.example.com"})

    records = [{"hostname": "esxi-05.example.com", "ilo_mac": None, "ip": "198.51.100.50"}]
    summary = hc.sync_ilo_cabling(records, mac_map={}, switch_by_ip={})
    assert summary["ilo_cables"] == 0
    assert summary["ilo_ifaces"] == 0
    assert len(api.dcim.cables.items) == 0
    assert api.dcim.interfaces.get(device_id=host.id, name="iLO") is None


def test_ilo_cabled_from_bmc_mac(monkeypatch):
    """BMC MAC found on an OOB physical port -> iLO interface + mgmt cable."""
    api = _mk_api()
    _patch_host_cabling_api(monkeypatch, api)
    host = api.dcim.devices.create({"name": "esxi-09.example.com"})
    oob = api.dcim.devices.create({"name": "oob-a"})
    api.dcim.interfaces.create({"device": oob.id, "name": "Gi1/0/14", "type": "1000base-t"})

    records = [{"hostname": "esxi-09.example.com",
                "ilo_mac": "02:00:00:00:c2:30", "ip": "198.51.100.46"}]
    mac_map = {"02:00:00:00:c2:30": ("198.51.100.248", "Gi1/0/14", 57)}
    switch_by_ip = {"198.51.100.248": {"dev_id": oob.id, "name": "oob-a"}}

    summary = hc.sync_ilo_cabling(records, mac_map, switch_by_ip)
    assert summary["ilo_ifaces"] == 1
    assert summary["ilo_cables"] == 1
    iface = api.dcim.interfaces.get(device_id=host.id, name="iLO")
    assert iface is not None
    assert "02:00:00:00:c2:30" in (iface.description or "")
    cable = list(api.dcim.cables.items.values())[0]
    assert "netbox-sync: host mgmt" in cable.description
    assert "Gi1/0/14" in cable.description


def test_ilo_interface_reused_on_rerun(monkeypatch):
    """Running twice with the same BMC MAC keeps one iLO interface (idempotent)."""
    api = _mk_api()
    _patch_host_cabling_api(monkeypatch, api)
    host = api.dcim.devices.create({"name": "esxi-09.example.com"})
    oob = api.dcim.devices.create({"name": "oob-a"})
    api.dcim.interfaces.create({"device": oob.id, "name": "Gi1/0/14", "type": "1000base-t"})

    records = [{"hostname": "esxi-09.example.com", "ilo_mac": "02:00:00:00:c2:30"}]
    mac_map = {"02:00:00:00:c2:30": ("198.51.100.248", "Gi1/0/14", 57)}
    switch_by_ip = {"198.51.100.248": {"dev_id": oob.id, "name": "oob-a"}}

    hc.sync_ilo_cabling(records, mac_map, switch_by_ip)
    hc.sync_ilo_cabling(records, mac_map, switch_by_ip)
    names = [i.name for i in api.dcim.interfaces.items.values() if i.device == host.id]
    assert names == ["iLO"]
    assert len(api.dcim.cables.items) == 1


def test_ilo_second_port_gets_unique_name(monkeypatch):
    """A second BMC port on one device must use iLO-2, not overwrite iLO."""
    api = _mk_api()
    _patch_host_cabling_api(monkeypatch, api)
    host = api.dcim.devices.create({"name": "esxi-09.example.com"})
    oob = api.dcim.devices.create({"name": "oob-a"})
    api.dcim.interfaces.create({"device": oob.id, "name": "Gi1/0/14", "type": "1000base-t"})
    api.dcim.interfaces.create({"device": oob.id, "name": "Gi1/0/15", "type": "1000base-t"})

    mac_map = {
        "02:00:00:00:c2:30": ("198.51.100.248", "Gi1/0/14", 57),
        "02:00:00:00:c2:31": ("198.51.100.248", "Gi1/0/15", 57),
    }
    switch_by_ip = {"198.51.100.248": {"dev_id": oob.id, "name": "oob-a"}}

    hc.sync_ilo_cabling([{"hostname": "esxi-09.example.com",
                          "ilo_mac": "02:00:00:00:c2:30"}], mac_map, switch_by_ip)
    hc.sync_ilo_cabling([{"hostname": "esxi-09.example.com",
                          "ilo_mac": "02:00:00:00:c2:31"}], mac_map, switch_by_ip)

    assert api.dcim.interfaces.get(device_id=host.id, name="iLO") is not None
    assert api.dcim.interfaces.get(device_id=host.id, name="iLO-2") is not None


def test_ilo_ignores_port_channel_hit(monkeypatch):
    """BMC MAC seen on an uplink port-channel is not a host link."""
    api = _mk_api()
    _patch_host_cabling_api(monkeypatch, api)
    host = api.dcim.devices.create({"name": "esxi-09.example.com"})
    oob = api.dcim.devices.create({"name": "oob-a"})
    api.dcim.interfaces.create({"device": oob.id, "name": "Po1", "type": "10gbase-x-sfpp"})

    records = [{"hostname": "esxi-09.example.com", "ilo_mac": "02:00:00:00:c2:30"}]
    mac_map = {"02:00:00:00:c2:30": ("198.51.100.248", "Po1", 57)}
    switch_by_ip = {"198.51.100.248": {"dev_id": oob.id, "name": "oob-a"}}

    summary = hc.sync_ilo_cabling(records, mac_map, switch_by_ip)
    assert summary["ilo_cables"] == 0
    assert summary["no_port"] == 1
    assert len(api.dcim.cables.items) == 0


def test_ilo_interface_created_without_port(monkeypatch):
    """A known BMC MAC still creates the interface when the port is unknown."""
    api = _mk_api()
    _patch_host_cabling_api(monkeypatch, api)
    host = api.dcim.devices.create({"name": "esxi-09.example.com"})

    records = [{"hostname": "esxi-09.example.com", "ilo_mac": "02:00:00:00:c2:30"}]
    summary = hc.sync_ilo_cabling(records, mac_map={}, switch_by_ip={})
    assert summary["ilo_ifaces"] == 1
    assert summary["ilo_cables"] == 0
    assert api.dcim.interfaces.get(device_id=host.id, name="iLO") is not None


def test_ilo_resolves_bmc_short_name_to_fqdn_device(monkeypatch):
    """BMC HostName is short; NetBox device may be named with the fqdn."""
    api = _mk_api()
    _patch_host_cabling_api(monkeypatch, api)
    host = api.dcim.devices.create({"name": "esxi-07.example.com"})
    oob = api.dcim.devices.create({"name": "oob-a"})
    api.dcim.interfaces.create({"device": oob.id, "name": "Gi1/0/20", "type": "1000base-t"})

    records = [{"hostname": "esxi-07", "ilo_mac": "02:00:00:00:c2:40"}]
    mac_map = {"02:00:00:00:c2:40": ("198.51.100.248", "Gi1/0/20", 57)}
    switch_by_ip = {"198.51.100.248": {"dev_id": oob.id, "name": "oob-a"}}

    summary = hc.sync_ilo_cabling(records, mac_map, switch_by_ip)
    assert summary["ilo_cables"] == 1
    assert api.dcim.interfaces.get(device_id=host.id, name="iLO") is not None


def test_ilo_cabled_to_mgmt_port_of_site_switch(monkeypatch):
    """Sites without an OOB box: a mgmt-VLAN access port is still a valid iLO link."""
    api = _mk_api()
    _patch_host_cabling_api(monkeypatch, api)
    host = api.dcim.devices.create({"name": "site-host-01"})
    core = api.dcim.devices.create({"name": "core-b"})
    api.dcim.interfaces.create({"device": core.id, "name": "Gi2/0/47", "type": "1000base-t"})

    records = [{"hostname": "site-host-01", "ilo_mac": "02:00:00:00:0c:a0"}]
    mac_map = {"02:00:00:00:0c:a0": ("198.51.100.2", "Gi2/0/47", 5)}
    switch_by_ip = {"198.51.100.2": {"dev_id": core.id, "name": "core-b"}}

    summary = hc.sync_ilo_cabling(records, mac_map, switch_by_ip,
                                  vmnic_macs={"02:00:00:00:af:5c"})
    assert summary["ilo_cables"] == 1
    cable = list(api.dcim.cables.items.values())[0]
    assert "netbox-sync: host mgmt" in cable.description
    assert "Gi2/0/47" in cable.description


def test_ilo_shared_nic_mac_is_ignored(monkeypatch):
    """A BMC MAC equal to a host vmnic MAC (shared LOM) must not be cabled."""
    api = _mk_api()
    _patch_host_cabling_api(monkeypatch, api)
    host = api.dcim.devices.create({"name": "esxi-05"})
    oob = api.dcim.devices.create({"name": "oob-a"})
    api.dcim.interfaces.create({"device": oob.id, "name": "Gi1/0/10", "type": "1000base-t"})

    shared = "02:00:00:00:83:4e"
    records = [{"hostname": "esxi-05", "ilo_mac": shared}]
    mac_map = {shared: ("198.51.100.248", "Gi1/0/10", 57)}
    switch_by_ip = {"198.51.100.248": {"dev_id": oob.id, "name": "oob-a"}}

    summary = hc.sync_ilo_cabling(records, mac_map, switch_by_ip,
                                  vmnic_macs={shared})
    assert summary["shared"] == 1
    assert summary["ilo_cables"] == 0
    assert api.dcim.interfaces.get(device_id=host.id, name="iLO") is None
    assert len(api.dcim.cables.items) == 0


def test_manager_ilo_mac_prefers_dedicated_port():
    """Redfish manager interfaces: dedicated port wins over the shared one."""
    from netbox_sync.collectors import redfish

    class RF:
        def get(self, path):
            return {
                "/redfish/v1/Managers/": {"Members": [{"@odata.id": "/redfish/v1/Managers/1"}]},
                "/redfish/v1/Managers/1": {
                    "EthernetInterfaces": {"@odata.id": "/redfish/v1/Managers/1/EthernetInterfaces"}},
                "/redfish/v1/Managers/1/EthernetInterfaces": {"Members": [
                    {"@odata.id": "/redfish/v1/Managers/1/EthernetInterfaces/1"},
                    {"@odata.id": "/redfish/v1/Managers/1/EthernetInterfaces/2"}]},
                "/redfish/v1/Managers/1/EthernetInterfaces/1": {
                    "Name": "Manager Shared Network Interface", "MACAddress": "AA:BB:CC:00:00:02",
                    "Status": {"State": "Enabled"}},
                "/redfish/v1/Managers/1/EthernetInterfaces/2": {
                    "Name": "Manager Dedicated Network Interface", "MACAddress": "AA:BB:CC:00:00:01",
                    "Status": {"State": "Enabled"}},
            }[path]

    assert redfish._manager_ilo_mac(RF()) == "aa:bb:cc:00:00:01"
