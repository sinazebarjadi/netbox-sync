"""Tests for Feature 5: site-to-site VPN collectors and vpn_sync writer."""
from netbox_sync import vpn_sync
from netbox_sync.collectors.fortigate import _fg_ipsec_tunnels
from netbox_sync.collectors.ftd import _parse_ftd_s2s_tunnel
from netbox_sync.collectors.mikrotik import _parse_mikrotik_tunnels
from tests.test_vcenter_sync import FakeEndpoint


class _TermEndpoint(FakeEndpoint):
    def filter(self, **kw):
        tid = kw.pop("tunnel_id", None)
        rows = super().filter(**kw) if kw else self.all()
        if tid is not None:
            rows = [r for r in rows if getattr(r, "tunnel", None) == tid or getattr(r, "tunnel_id", None) == tid]
        return rows


class _VpnNS:
    def __init__(self):
        self.tunnel_groups = FakeEndpoint()
        self.tunnels = FakeEndpoint()
        self.tunnel_terminations = _TermEndpoint()
        self.ike_proposals = FakeEndpoint()
        self.ike_policies = FakeEndpoint()
        self.ipsec_proposals = FakeEndpoint()
        self.ipsec_policies = FakeEndpoint()
        self.ipsec_profiles = FakeEndpoint()


class _IpamNS:
    def __init__(self):
        self.ip_addresses = FakeEndpoint()


class _DcimNS:
    def __init__(self):
        self.devices = FakeEndpoint()
        self.interfaces = FakeEndpoint()


class _FakeNB:
    def __init__(self):
        self.vpn = _VpnNS()
        self.ipam = _IpamNS()
        self.dcim = _DcimNS()


def test_parse_fortigate_ipsec_tunnels():
    p1 = {
        "results": [
            {
                "name": "To-Branch",
                "type": "static",
                "interface": "wan1",
                "local-gw": "0.0.0.0",
                "remote-gw": "198.51.100.2",
                "ike-version": "2",
                "proposal": "aes256-sha256 aes128-sha1",
                "dhgrp": "14 5",
                "keylife": 86400,
                "authmethod": "psk",
                "comments": "Branch S2S",
            },
            {
                "name": "Dialup-Template",
                "type": "dynamic",
                "interface": "wan1",
                "remote-gw": "0.0.0.0",
            },
        ]
    }
    p2 = {
        "results": [
            {
                "name": "To-Branch-p2",
                "phase1name": "To-Branch",
                "proposal": "aes256-sha256",
                "pfs": "enable",
                "dhgrp": "14",
                "keylifeseconds": 43200,
                "src-subnet": "10.0.0.0/8",
                "dst-subnet": "10.1.0.0/16",
            }
        ]
    }
    mon = {
        "results": [
            {"name": "To-Branch", "proxyid": [{"status": "up"}]}
        ]
    }
    ports = [{"name": "wan1", "ip": "198.51.100.1 255.255.255.0"}]
    tunnels = _fg_ipsec_tunnels(p1, p2, mon, ports=ports)
    assert len(tunnels) == 1
    t = tunnels[0]
    assert t["name"] == "To-Branch"
    assert t["status"] == "active"
    assert t["ike"]["version"] == 2
    assert t["ike"]["encryption"] == "aes-256-cbc"
    assert t["ike"]["authentication"] == "hmac-sha256"
    assert t["ike"]["dh_group"] == 14
    assert t["ipsec"]["pfs_group"] == 14
    assert t["terminations"][0]["outside_ip"] == "198.51.100.1"
    assert t["terminations"][0]["virtual_interface"] == "To-Branch"
    assert t["terminations"][1]["outside_ip"] == "198.51.100.2"


def test_parse_ftd_and_mikrotik_tunnels():
    ftd_t = _parse_ftd_s2s_tunnel(
        {"name": "HQ-Branch-FTD", "topologyType": "POINT_TO_POINT"},
        [
            {"connectionType": "HUB", "extranet": False, "device": {"name": "HQ-FTD-01"}, "interface": {"name": "outside"}, "ipAddress": "203.0.113.1"},
            {"connectionType": "SPOKE", "extranet": True, "extranetIpAddress": "203.0.113.2"},
        ],
        ike_det={"ikeV2Settings": {"encryption": "AES256", "hash": "SHA256", "diffieHellmanGroup": "14", "lifetimeInSeconds": 86400}},
        ipsec_det={"ikeV2IpsecProposal": [{"encryption": "AES256", "hash": "SHA256"}], "perfectForwardSecrecy": {"modulusGroup": 14}, "lifetimeSeconds": 28800},
    )
    assert ftd_t["name"] == "FTD: HQ-Branch-FTD"
    assert ftd_t["ike"]["dh_group"] == 14
    assert len(ftd_t["terminations"]) == 2
    assert ftd_t["terminations"][0]["role"] == "hub"

    mt_tunnels = _parse_mikrotik_tunnels(
        peers_txt='0 R name="to-dc" address=198.51.100.5/32 local-address=198.51.100.6 profile=corp exchange-mode=ike2',
        profiles_txt='0 name="corp" hash-algorithm=sha256 enc-algorithm=aes-256 dh-group=modp2048 lifetime=1d',
        proposals_txt='0 * name="default" auth-algorithms=sha256 enc-algorithms=aes-256-cbc lifetime=30m pfs-group=modp2048',
        active_txt='0 remote-address=198.51.100.5',
        gre_txt='0 R name="gre-branch" local-address=198.51.100.6 remote-address=198.51.100.5',
    )
    assert len(mt_tunnels) == 2
    assert mt_tunnels[0]["encapsulation"] == "ipsec-tunnel"
    assert mt_tunnels[0]["ike"]["dh_group"] == 14
    assert mt_tunnels[0]["ike"]["lifetime"] == "1d"
    assert mt_tunnels[1]["encapsulation"] == "gre"


def test_sync_vpn_tunnels_creates_and_updates_idempotently():
    vpn_sync.reset_vpn_caches()
    nb = _FakeNB()
    d1 = nb.dcim.devices.create({"name": "HQ-FW"})
    i1 = nb.dcim.interfaces.create({"device": d1.id, "device_id": d1.id, "name": "wan1"})
    ip1 = nb.ipam.ip_addresses.create({"address": "198.51.100.1/24", "assigned_object_type": "dcim.interface", "assigned_object_id": i1.id})

    d2 = nb.dcim.devices.create({"name": "Branch-FW"})
    i2 = nb.dcim.interfaces.create({"device": d2.id, "device_id": d2.id, "name": "wan1"})
    ip2 = nb.ipam.ip_addresses.create({"address": "198.51.100.2/24", "assigned_object_type": "dcim.interface", "assigned_object_id": i2.id})

    tunnels = [{
        "name": "To-Branch",
        "group": "FortiGate IPsec",
        "encapsulation": "ipsec-tunnel",
        "status": "active",
        "description": "peer=198.51.100.2",
        "ike": {"version": 2, "auth_method": "preshared-keys", "encryption": "aes-256-cbc", "authentication": "hmac-sha256", "dh_group": 14, "lifetime": 86400},
        "ipsec": {"mode": "esp", "encryption": "aes-256-cbc", "authentication": "hmac-sha256", "pfs_group": 14, "lifetime_seconds": 43200},
        "terminations": [
            {"is_local": True, "interface": "wan1", "outside_ip": "198.51.100.1", "role": "peer"},
            {"outside_ip": "198.51.100.2", "role": "peer"},
        ],
    }]

    res1 = vpn_sync.sync_vpn_tunnels(tunnels, default_device_id=d1.id, api=nb)
    assert res1 == {"tunnels": 1, "terminations": 2}
    res2 = vpn_sync.sync_vpn_tunnels(tunnels, default_device_id=d1.id, api=nb)
    assert res2 == {"tunnels": 1, "terminations": 2}

    assert len(nb.vpn.tunnels.all()) == 1
    tun = nb.vpn.tunnels.all()[0]
    assert tun.name == "HQ-FW: To-Branch"
    assert tun.ipsec_profile == 1
    terms = nb.vpn.tunnel_terminations.all()
    assert len(terms) == 2
    t_ids = {(t.termination_type, t.termination_id, t.outside_ip) for t in terms}
    assert ("dcim.interface", i1.id, ip1.id) in t_ids
    assert ("dcim.interface", i2.id, ip2.id) in t_ids


def test_sync_vpn_tunnels_creates_per_tunnel_vti_over_shared_underlay():
    vpn_sync.reset_vpn_caches()
    nb = _FakeNB()
    d1 = nb.dcim.devices.create({"name": "HQ-FW"})
    wan = nb.dcim.interfaces.create({"device": d1.id, "device_id": d1.id, "name": "wan1"})
    ip1 = nb.ipam.ip_addresses.create({"address": "198.51.100.1/24", "assigned_object_type": "dcim.interface", "assigned_object_id": wan.id})

    tunnels = [
        {"name": "Tunnel-A", "status": "active", "terminations": [{"is_local": True, "interface": "wan1", "virtual_interface": "Tunnel-A", "outside_ip": "198.51.100.1"}]},
        {"name": "Tunnel-B", "status": "active", "terminations": [{"is_local": True, "interface": "wan1", "virtual_interface": "Tunnel-B", "outside_ip": "198.51.100.1"}]},
    ]
    res = vpn_sync.sync_vpn_tunnels(tunnels, default_device_id=d1.id, api=nb)
    assert res == {"tunnels": 2, "terminations": 2}
    ifaces = {i.name: i for i in nb.dcim.interfaces.all()}
    assert "Tunnel-A" in ifaces and ifaces["Tunnel-A"].parent == wan.id
    assert "Tunnel-B" in ifaces and ifaces["Tunnel-B"].parent == wan.id
    terms = nb.vpn.tunnel_terminations.all()
    assert {t.termination_id for t in terms} == {ifaces["Tunnel-A"].id, ifaces["Tunnel-B"].id}
    assert all(t.outside_ip == ip1.id for t in terms)
