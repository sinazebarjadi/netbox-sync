"""sync_single_device must pass collected stack data to ensure_cisco_device.

Regression: the single-device path called ensure_fn(probe) without the
collector's `stack`, so a 2-member stack synced as ONE device instead of one
device per chassis member. The nightly path passes stack=data.get("stack").
"""
import sync_single_device as ssd


def _run_main(monkeypatch, argv, collect_data, ensure_calls):
    """Drive ssd.main() with faked probe/collect/ensure for the cisco family."""
    monkeypatch.setattr(ssd, "_validate_config", lambda: None)
    monkeypatch.setattr(ssd, "get_netbox", lambda: object())
    monkeypatch.setattr(ssd, "ensure_custom_fields", lambda: None)
    monkeypatch.setattr(ssd, "ensure_primary_ip", lambda *a, **k: None)
    monkeypatch.setattr(ssd, "apply_summary_cf", lambda *a, **k: None)
    monkeypatch.setattr(ssd, "sync_inventory", lambda *a, **k: None)

    probe = {"ip": "1.2.3.4", "serial": "ACTIVE-SERIAL", "hostname": "sw-1",
             "model": "WS-C3850-24XS"}

    def fake_probe(ip):
        return probe

    def fake_collect(host):
        return collect_data

    def fake_ensure(probe_arg, stack=None):
        ensure_calls.append({"probe": probe_arg, "stack": stack})
        return 999

    # cisco family entry: (probe, collect, ensure)
    monkeypatch.setitem(ssd.FAMILIES, "cisco", (fake_probe, fake_collect, fake_ensure))

    monkeypatch.setattr("sys.argv", ["sync_single_device.py", "1.2.3.4", "--type", "cisco"])
    rc = ssd.main()
    return rc


def test_cisco_single_device_passes_stack(monkeypatch):
    stack = [
        {"member": 1, "serial": "ACTIVE-SERIAL", "role": "Active", "hostname": "sw-1"},
        {"member": 2, "serial": "STANDBY-SERIAL", "role": "Standby", "hostname": "sw-1"},
    ]
    data = {"inventory": {}, "stack": stack}
    calls = []
    rc = _run_main(monkeypatch, None, data, calls)
    assert rc == 0
    assert len(calls) == 1
    # stack MUST be forwarded so ensure_cisco_device creates one device/member
    assert calls[0]["stack"] == stack


def test_cisco_single_device_no_stack(monkeypatch):
    """A non-stack switch: stack=None (or absent) is forwarded as-is."""
    data = {"inventory": {}}  # no "stack" key
    calls = []
    rc = _run_main(monkeypatch, None, data, calls)
    assert rc == 0
    assert len(calls) == 1
    assert calls[0]["stack"] is None


def test_cisco_single_device_syncs_interfaces(monkeypatch):
    """The single-device path must sync switchports (like the nightly Pass 2),
    not just create the device. A switch synced alone must get its interfaces."""
    ports = [
        {"port": "GigabitEthernet1/0/1", "status": "connected", "vlan": "10",
         "duplex": "full", "speed": "1000", "type": "10/100/1000BaseTX", "name": "uplink"},
        {"port": "GigabitEthernet1/0/2", "status": "notconnect", "vlan": "20",
         "duplex": "auto", "speed": "auto", "type": "10/100/1000BaseTX", "name": ""},
    ]
    data = {"inventory": {}, "ports": ports, "vlans": {}, "trunks": [],
            "ip_brief": {}, "neighbors": []}
    calls = []
    synced = {}

    # ssd imported the name directly; patch it there. Also stub the pieces
    # that touch the network (VLAN group, SVI/primary, IPAM) — only the
    # interface sync matters for this regression.
    monkeypatch.setattr(ssd, "sync_cisco_interfaces",
                        lambda dev_id, p: synced.__setitem__("ifaces", (dev_id, list(p))))
    monkeypatch.setattr(ssd, "sync_interface_vlans", lambda *a, **k: None)
    monkeypatch.setattr(ssd, "ensure_svi_interface", lambda *a, **k: None)
    monkeypatch.setattr(ssd, "ensure_host_ip", lambda *a, **k: None)
    monkeypatch.setattr(ssd, "sweep_stale_host_ips", lambda *a, **k: None)
    monkeypatch.setattr(ssd, "_containing_prefix", lambda addr: None)
    monkeypatch.setattr(ssd, "ensure_vlan_group", lambda *a, **k: 1)
    monkeypatch.setattr(ssd, "sync_cisco_vlans", lambda *a, **k: {})

    rc = _run_main(monkeypatch, None, data, calls)
    assert rc == 0
    assert synced.get("ifaces") is not None, "sync_cisco_interfaces was never called"
    dev_id, got_ports = synced["ifaces"]
    assert dev_id == 999
    assert [p["port"] for p in got_ports] == ["GigabitEthernet1/0/1", "GigabitEthernet1/0/2"]
