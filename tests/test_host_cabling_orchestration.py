"""Wire host cabling into the nightly run behind HOST_CABLING_ENABLED.

Contract: when vCenter + host-cabling flags are on, run_sync collects host
adapters once and calls sync_host_cabling with the Cisco mac_map/switch_by_ip;
when the flag is off it must not call it.
"""
import importlib

import netbox_sync.config as cfg


def test_host_cabling_flag_defaults_true_when_vcenter_on(monkeypatch):
    monkeypatch.setenv("VCENTERS", "hq=vc-hq.example.com")
    monkeypatch.setenv("VCENTER_USER", "u")
    monkeypatch.setenv("VCENTER_PASS", "p")
    monkeypatch.delenv("HOST_CABLING_ENABLED", raising=False)
    importlib.reload(cfg)
    assert cfg.HOST_CABLING_ENABLED is True


def test_host_cabling_flag_off(monkeypatch):
    monkeypatch.setenv("VCENTERS", "hq=vc-hq.example.com")
    monkeypatch.setenv("VCENTER_USER", "u")
    monkeypatch.setenv("VCENTER_PASS", "p")
    monkeypatch.setenv("HOST_CABLING_ENABLED", "false")
    importlib.reload(cfg)
    assert cfg.HOST_CABLING_ENABLED is False


def test_host_cabling_flag_needs_vcenter(monkeypatch):
    monkeypatch.delenv("VCENTERS", raising=False)
    monkeypatch.delenv("VCENTER_USER", raising=False)
    monkeypatch.delenv("VCENTER_PASS", raising=False)
    monkeypatch.delenv("HOST_CABLING_ENABLED", raising=False)
    importlib.reload(cfg)
    assert cfg.HOST_CABLING_ENABLED is False


def test_run_sync_calls_host_cabling(monkeypatch):
    """_run_host_cabling_pass must call sync_host_cabling(adapters, mac_map, switch_by_ip)."""
    import netbox_sync.sync as sync

    calls = {}
    monkeypatch.setattr(sync, "HOST_CABLING_ENABLED", True)
    monkeypatch.setattr(sync, "sync_host_cabling",
                        lambda a, mac_map=None, switch_by_ip=None:
                        calls.__setitem__("args", (a, mac_map, switch_by_ip)))
    sync._run_host_cabling_pass(
        lambda: [{"host_name": "h1.example.com", "nics": [], "fc_hbas": []}],
        {"m": ("ip", "p", 1)},
        {"ip": {"dev_id": 1, "name": "s"}})
    assert "args" in calls
    adapters, mac_map, switch_by_ip = calls["args"]
    assert adapters[0]["host_name"] == "h1.example.com"
    assert mac_map == {"m": ("ip", "p", 1)}
    assert switch_by_ip == {"ip": {"dev_id": 1, "name": "s"}}


def test_run_host_cabling_pass_respects_flag(monkeypatch):
    import netbox_sync.sync as sync
    called = {}
    monkeypatch.setattr(sync, "HOST_CABLING_ENABLED", False)
    monkeypatch.setattr(sync, "sync_host_cabling",
                        lambda *a, **k: called.__setitem__("x", True))
    sync._run_host_cabling_pass(lambda: [{"host_name": "h1"}], {}, {})
    assert "x" not in called


def test_run_host_ethernet_pass_calls_sync_host_ethernet(monkeypatch):
    """_run_host_ethernet_pass must call sync_host_ethernet(adapters, mac_map, switch_by_ip, host_port_map)."""
    import netbox_sync.sync as sync

    calls = {}
    monkeypatch.setattr(sync, "HOST_ETHERNET_ENABLED", True)
    monkeypatch.setattr(sync, "sync_host_ethernet",
                        lambda a, mac_map=None, switch_by_ip=None, host_port_map=None:
                        calls.__setitem__("args", (a, mac_map, switch_by_ip, host_port_map)))
    sync._run_host_ethernet_pass(
        lambda: [{"host_name": "h1.example.com", "nics": [{"name": "vmnic0", "mac": "aa:bb:cc:dd:ee:ff", "speed_mb": 1000}]}],
        {"aa:bb:cc:dd:ee:ff": ("10.0.0.1", "Po1", None)},
        {"10.0.0.1": {"dev_id": 1, "name": "ToR-SW"}})
    assert "args" in calls
    adapters, mac_map, switch_by_ip, host_port_map = calls["args"]
    assert adapters[0]["host_name"] == "h1.example.com"
    assert mac_map == {"aa:bb:cc:dd:ee:ff": ("10.0.0.1", "Po1", None)}
    assert host_port_map is None  # port_map_fn not passed in this test


def test_run_host_ethernet_pass_respects_flag(monkeypatch):
    import netbox_sync.sync as sync
    called = {}
    monkeypatch.setattr(sync, "HOST_ETHERNET_ENABLED", False)
    monkeypatch.setattr(sync, "sync_host_ethernet",
                        lambda *a, **k: called.__setitem__("x", True))
    sync._run_host_ethernet_pass(lambda: [{"host_name": "h1"}], {}, {})
    assert "x" not in called
