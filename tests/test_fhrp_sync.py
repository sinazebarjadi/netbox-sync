"""Tests for Feature 6: FHRPGroup / FHRPGroupAssignment across FortiGate HA/VRRP, Cisco HSRP/VRRP, and FortiWeb HA."""
from netbox_sync import fhrp_sync
from netbox_sync.collectors.cisco import _cisco_fhrp_groups, _parse_standby_brief, _parse_vrrp_brief
from netbox_sync.collectors.fortigate import _fg_fhrp_groups
from tests.test_vcenter_sync import FakeEndpoint


class _AsgEndpoint(FakeEndpoint):
    def filter(self, **kw):
        gid = kw.pop("group_id", None)
        rows = super().filter(**kw) if kw else self.all()
        if gid is not None:
            rows = [r for r in rows if getattr(r, "group", None) == gid or getattr(r, "group_id", None) == gid]
        return rows


class _FhrpIpamNS:
    def __init__(self):
        self.fhrp_groups = FakeEndpoint()
        self.fhrp_group_assignments = _AsgEndpoint()
        self.ip_addresses = FakeEndpoint()
        self.prefixes = FakeEndpoint()


class _FhrpDcimNS:
    def __init__(self):
        self.devices = FakeEndpoint()
        self.interfaces = FakeEndpoint()


class _FakeNB:
    def __init__(self):
        self.ipam = _FhrpIpamNS()
        self.dcim = _FhrpDcimNS()


def test_parse_cisco_standby_and_vrrp_brief():
    hsrp_txt = """
    P indicates configured to preempt.
    |
    Interface   Grp  Pri P State   Active          Standby         Virtual IP
    Vl10        10   110 P Active  local           10.0.10.3       10.0.10.1
    Gi1/0/1     1    90    Standby 10.0.1.2        local           10.0.1.1
    % Invalid input detected at '^' marker.
    """
    hsrp = _parse_standby_brief(hsrp_txt)
    assert len(hsrp) == 2
    assert hsrp[0] == {"interface": "Vl10", "group_id": 10, "priority": 110, "state": "Active", "vip": "10.0.10.1"}

    vrrp_txt = """
    Interface          Grp Pri Time  Own Pre State   Master addr     Group addr
    Vl20               20  120 3570   N   Y  Master  local           10.0.20.1
    """
    vrrp = _parse_vrrp_brief(vrrp_txt)
    assert len(vrrp) == 1
    assert vrrp[0] == {"interface": "Vl20", "group_id": 20, "priority": 120, "state": "Master", "vip": "10.0.20.1"}

    groups = _cisco_fhrp_groups(hsrp, vrrp, hostname="core-sw1")
    assert len(groups) == 3
    assert groups[0]["name"] == "HSRP grp-10 (10.0.10.1)"
    assert groups[0]["protocol"] == "hsrp"
    assert groups[2]["name"] == "VRRP grp-20 (10.0.20.1)"
    assert groups[2]["protocol"] == "vrrp2"


def test_parse_fortigate_ha_and_vrrp():
    ha = {
        "clustered": True,
        "group_name": "HQ-HA",
        "group_id": 7,
        "mode": "a-p",
        "units": [
            {"hostname": "HQ-FW-1", "serial": "FG1", "is_primary": True},
            {"hostname": "HQ-FW-2", "serial": "FG2", "is_primary": False},
        ],
    }
    cmdb = {
        "results": [
            {
                "name": "wan1",
                "vrrp": [
                    {"vrid": 50, "vrip": "198.51.100.1", "priority": 150, "status": "enable", "version": "3"},
                    {"vrid": 51, "vrip": "198.51.100.9", "priority": 100, "status": "disable", "version": "2"},
                ],
            }
        ]
    }
    ports = [{"name": "internal", "ip": "172.31.5.1 255.255.255.0"}]
    groups = _fg_fhrp_groups(ha, cmdb, ports, "172.31.5.1", hostname="HQ-FW-1")
    assert len(groups) == 2
    assert groups[0]["name"] == "HA: HQ-HA"
    assert groups[0]["protocol"] == "other"
    assert groups[0]["group_id"] == 7
    assert groups[0]["assignments"][0]["priority"] == 200
    assert groups[0]["assignments"][1]["priority"] == 90
    assert groups[1]["name"] == "VRRP grp-50 (198.51.100.1)"
    assert groups[1]["protocol"] == "vrrp3"


def test_sync_fhrp_groups_converges_hsrp_switches_and_preserves_primary_ip():
    fhrp_sync.reset_fhrp_caches()
    nb = _FakeNB()
    nb.ipam.prefixes.create({"prefix": "10.0.10.0/24"})
    sw1 = nb.dcim.devices.create({"name": "sw1"})
    sw1_vl10 = nb.dcim.interfaces.create({"device": sw1.id, "device_id": sw1.id, "name": "Vlan10"})
    sw2 = nb.dcim.devices.create({"name": "sw2"})
    sw2_vl10 = nb.dcim.interfaces.create({"device": sw2.id, "device_id": sw2.id, "name": "Vlan10"})

    # Switch 1 syncs first with shorthand Vl10
    res1 = fhrp_sync.sync_fhrp_groups([{
        "name": "HSRP grp-10 (10.0.10.1)",
        "protocol": "hsrp",
        "group_id": 10,
        "vips": ["10.0.10.1"],
        "assignments": [{"device_id": sw1.id, "interface": "Vl10", "priority": 110}],
    }], api=nb)
    assert res1 == {"groups": 1, "assignments": 1}

    # Switch 2 syncs next into the SAME FHRPGroup
    res2 = fhrp_sync.sync_fhrp_groups([{
        "name": "HSRP grp-10 (10.0.10.1)",
        "protocol": "hsrp",
        "group_id": 10,
        "vips": ["10.0.10.1"],
        "assignments": [{"device_id": sw2.id, "interface": "Vl10", "priority": 100}],
    }], api=nb)
    assert res2 == {"groups": 1, "assignments": 1}

    # Re-syncing Switch 1 with updated priority updates in place cleanly
    fhrp_sync.sync_fhrp_groups([{
        "name": "HSRP grp-10 (10.0.10.1)",
        "protocol": "hsrp",
        "group_id": 10,
        "vips": ["10.0.10.1"],
        "assignments": [{"device_id": sw1.id, "interface": "Vl10", "priority": 115}],
    }], api=nb)

    assert len(nb.ipam.fhrp_groups.all()) == 1
    asgs = nb.ipam.fhrp_group_assignments.all()
    assert len(asgs) == 2
    assert {(a.interface_id, a.priority) for a in asgs} == {(sw1_vl10.id, 115), (sw2_vl10.id, 100)}
    vips = nb.ipam.ip_addresses.all()
    assert len(vips) == 1
    assert vips[0].address == "10.0.10.1/24"
    assert vips[0].assigned_object_type == "ipam.fhrpgroup"
    assert vips[0].role == "hsrp"
