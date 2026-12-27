"""Tests for Feature 8: expanded Service discovery (FortiWeb virtual servers + core appliance ports)."""
from netbox_sync import ipam
from netbox_sync.collectors.fortiweb import _parse_fortiweb_services
from tests.test_vcenter_sync import FakeEndpoint


class _SvcIpamNS:
    def __init__(self):
        self.services = FakeEndpoint()
        self.ip_addresses = FakeEndpoint()


class _FakeNB:
    def __init__(self):
        self.ipam = _SvcIpamNS()


def test_parse_fortiweb_services():
    vservers = [
        {"name": "vs-app", "vip": "198.51.100.10/24"},
        {"name": "vs-api", "list": [{"ip": "198.51.100.11"}]},
    ]
    policies = [
        {"name": "app-web", "vserver": "vs-app", "service": "HTTP_HTTPS", "server-pool": "pool-app", "status": "enable"},
        {"name": "api-gw", "vserver": "vs-api", "service": "TCP_8443", "server-pool": "pool-api", "status": "enable"},
        {"name": "no-port", "vserver": "vs-app", "service": "CUSTOM_ANY"},
    ]
    svcs = _parse_fortiweb_services(policies, vservers)
    assert len(svcs) == 2
    assert svcs[0]["name"] == "WAF: app-web"
    assert svcs[0]["ports"] == [80, 443]
    assert svcs[0]["ip"] == "198.51.100.10"
    assert svcs[1]["name"] == "WAF: api-gw"
    assert svcs[1]["ports"] == [8443]
    assert svcs[1]["ip"] == "198.51.100.11"


def test_sync_device_services_preserves_nat_and_manual_while_sweeping_stale():
    nb = _FakeNB()
    dev_id = 42
    ip_mgmt = nb.ipam.ip_addresses.create({"address": "192.0.2.10/24", "device_id": dev_id})
    nb.ipam.services.create({
        "parent_object_type": "dcim.device", "parent_object_id": dev_id, "device_id": dev_id,
        "name": "nat-rule", "protocol": "tcp", "ports": [80], "description": "netbox-sync: nat vip1",
    })
    nb.ipam.services.create({
        "parent_object_type": "dcim.device", "parent_object_id": dev_id, "device_id": dev_id,
        "name": "manual-svc", "protocol": "tcp", "ports": [9090], "description": "ops monitor",
    })
    nb.ipam.services.create({
        "parent_object_type": "dcim.device", "parent_object_id": dev_id, "device_id": dev_id,
        "name": "old-waf", "protocol": "tcp", "ports": [8080], "description": "netbox-sync: svc old",
    })

    seen = ipam.sync_appliance_management_services(
        dev_id, "fortiweb", "192.0.2.10",
        extra_services=[{"name": "WAF: app", "protocol": "tcp", "ports": [443], "ip": "192.0.2.10", "description": "waf"}],
        api=nb,
    )
    assert "WAF: app" in seen
    assert "HTTPS (FortiWeb Admin)" in seen

    all_svcs = {s.name: s for s in nb.ipam.services.all()}
    assert "nat-rule" in all_svcs
    assert "manual-svc" in all_svcs
    assert "old-waf" not in all_svcs
    assert all_svcs["HTTPS (FortiWeb Admin)"].ipaddresses == [ip_mgmt.id]
