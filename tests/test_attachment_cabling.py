"""Tests for MAC-table attachment cabling (APs/NVRs/firewalls) + device cabling.

Covers build_attachment_mac_map (trunk-mode AP ports accepted, uplinks and
port-channels refused) and the generic device<->switch cable reconciler.
"""
import netbox_sync.collectors.cisco as cisco
from netbox_sync import utils as u


def _ports(*rows):
    return [{"port": p, "status": st, "vlan": vl} for p, st, vl in rows]


def _switch(ip, ports, mac_rows, neighbors=()):
    return ({"ip": ip, "hostname": f"sw-{ip}"}, 1,
            {"ports": ports, "mac_table": mac_rows,
             "neighbors": [{"local_intf": n} for n in neighbors]})


def test_attachment_map_accepts_trunk_mode_access_ports():
    collected = [_switch("10.0.0.1",
                         _ports(("Gi1/0/5", "connected", "trunk"),
                                ("Gi1/0/6", "connected", "4")),
                         [{"mac": "aa:bb:cc:00:00:01", "port": "Gi1/0/5", "vid": 5},
                          {"mac": "aa:bb:cc:00:00:02", "port": "Gi1/0/6", "vid": 4}])]
    mac_map = cisco.build_attachment_mac_map(collected)
    assert mac_map["aa:bb:cc:00:00:01"] == ("10.0.0.1", "Gi1/0/5", 5)
    assert mac_map["aa:bb:cc:00:00:02"] == ("10.0.0.1", "Gi1/0/6", 4)


def test_attachment_map_refuses_uplinks_and_port_channels():
    collected = [_switch("10.0.0.1",
                         _ports(("Gi1/0/48", "connected", "4")),
                         [{"mac": "aa:bb:cc:00:00:03", "port": "Gi1/0/48", "vid": 4},
                          {"mac": "aa:bb:cc:00:00:04", "port": "Po1", "vid": 4}],
                         neighbors=["Gi1/0/48"])]
    mac_map = cisco.build_attachment_mac_map(collected)
    assert "aa:bb:cc:00:00:03" not in mac_map   # downstream switch beacon
    assert "aa:bb:cc:00:00:04" not in mac_map   # port-channel (LAG) hit


def test_attachment_map_accepts_single_cdp_speaking_neighbour():
    """A Cisco access port facing an AP that speaks CDP (e.g. certain Ruckus
    models): the one learned MAC equals the neighbour's OUI -> attached directly."""
    collected = [({"ip": "10.0.0.1", "hostname": "sw"}, 1,
                  {"ports": _ports(("Gi1/0/5", "connected", "5")),
                   "mac_table": [{"mac": "24:79:2a:11:22:33", "port": "Gi1/0/5", "vid": 5}],
                   "neighbors": [{"local_intf": "Gi1/0/5",
                                  "device_id": "24:79:2a:00:aa:bb"}]})]
    mac_map = cisco.build_attachment_mac_map(collected)
    assert mac_map["24:79:2a:11:22:33"] == ("10.0.0.1", "Gi1/0/5", 5)


def test_attachment_map_refuses_uplink_with_many_macs_even_if_oui_matches():
    """Two MACs behind the same neighbour port = real downstream switch."""
    collected = [({"ip": "10.0.0.1", "hostname": "sw"}, 1,
                  {"ports": _ports(("Gi1/0/6", "connected", "5")),
                   "mac_table": [{"mac": "24:79:2a:11:22:33", "port": "Gi1/0/6", "vid": 5},
                                 {"mac": "24:79:2a:11:22:44", "port": "Gi1/0/6", "vid": 5}],
                   "neighbors": [{"local_intf": "Gi1/0/6",
                                  "device_id": "24:79:2a:00:aa:bb"}]})]
    assert cisco.build_attachment_mac_map(collected) == {}


def test_attachment_map_ignores_disabled_ports():
    collected = [_switch("10.0.0.1",
                         _ports(("Gi1/0/7", "disabled", "4")),
                         [{"mac": "aa:bb:cc:00:00:05", "port": "Gi1/0/7", "vid": 4}])]
    assert cisco.build_attachment_mac_map(collected) == {}


def test_attachment_map_normalizes_mac_forms():
    collected = [_switch("10.0.0.1",
                         _ports(("Gi1/0/8", "connected", "4")),
                         [{"mac": "aabb.cc00.0006", "port": "Gi1/0/8", "vid": 4}])]
    mac_map = cisco.build_attachment_mac_map(collected)
    assert set(mac_map) == {"aa:bb:cc:00:00:06"}


# ── identity MAC extraction from custom fields ───────────────────────────────

def test_identity_mac_accepts_wap_and_cam_fields():
    assert u.identity_mac({"wap_mac": "AA:BB:CC:00:00:07"}) == "aa:bb:cc:00:00:07"
    assert u.identity_mac({"cam_mac": "aa-bb-cc-00-00-08"}) == "aa:bb:cc:00:00:08"
    assert u.identity_mac({"wap_mac": "not-a-mac"}) is None
    assert u.identity_mac({}) is None
