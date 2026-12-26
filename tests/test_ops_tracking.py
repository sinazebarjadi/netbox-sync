"""Tests for Feature 10: operational Tags, JournalEntries, and config drift detection."""
from netbox_sync import ops_tracking
from tests.test_vcenter_sync import FakeEndpoint


class _ExtrasNS:
    def __init__(self):
        self.tags = FakeEndpoint()
        self.journal_entries = FakeEndpoint()


class _DcimNS:
    def __init__(self):
        self.devices = FakeEndpoint()


class _FakeNB:
    def __init__(self):
        self.extras = _ExtrasNS()
        self.dcim = _DcimNS()


def test_sanitize_and_hash_config_ignores_volatile_lines_and_secrets():
    cfg_a = """
! Last configuration change at 12:00:01 UTC Mon
Building configuration...
Current configuration : 1234 bytes
hostname SW1
username admin secret 9 $9$saltA$hashA
ntp clock-period 36000280
interface Vlan10
 ip address 10.0.10.1 255.255.255.0
"""
    cfg_b = """
! Last configuration change at 15:45:00 UTC Tue
Building configuration...
Current configuration : 1235 bytes
hostname SW1
username admin secret 9 $9$saltB$hashB
ntp clock-period 36000299
interface Vlan10
 ip address 10.0.10.1 255.255.255.0
"""
    cfg_changed = cfg_b + "\ninterface Vlan20\n description New VLAN\n"
    ha = ops_tracking.sanitize_and_hash_config(cfg_a)
    hb = ops_tracking.sanitize_and_hash_config(cfg_b)
    hc = ops_tracking.sanitize_and_hash_config(cfg_changed)
    assert ha is not None and ha == hb
    assert hc != ha


def test_record_device_ops_tags_baseline_and_drift_journals():
    ops_tracking.reset_ops_caches()
    nb = _FakeNB()
    dev = nb.dcim.devices.create({
        "name": "HQ-FW",
        "status": "active",
        "tags": [{"name": "critical-infra", "slug": "critical-infra"}],
        "custom_fields": {},
    })

    # 1) Baseline capture -> info Journal + netbox-sync & ha-cluster tags (preserves manual tag)
    r1 = ops_tracking.record_device_ops(
        dev.id, family="fortigate", ha_clustered=True, config_payload="hostname HQ-FW\nport1 10.0.0.1",
        api=nb,
    )
    assert r1["baseline"] is True and r1["drifted"] is False
    assert r1["tags_updated"] is True and r1["journals"] == 1
    tag_slugs = {t["slug"] for t in nb.dcim.devices.items[dev.id].tags}
    assert tag_slugs == {"critical-infra", "netbox-sync", "ha-cluster"}
    assert nb.extras.journal_entries.all()[0].kind == "info"

    # 2) Identical config -> zero new journals, tags_updated False (no churn!)
    r2 = ops_tracking.record_device_ops(
        dev.id, family="fortigate", ha_clustered=True, config_payload="hostname HQ-FW\nport1 10.0.0.1",
        api=nb,
    )
    assert r2["baseline"] is False and r2["drifted"] is False
    assert r2["tags_updated"] is False and r2["journals"] == 0
    assert len(nb.extras.journal_entries.all()) == 1

    # 3) Config changed -> warning Journal + config-drifted tag added
    r3 = ops_tracking.record_device_ops(
        dev.id, family="fortigate", ha_clustered=True, config_payload="hostname HQ-FW\nport1 10.0.0.2",
        api=nb,
    )
    assert r3["drifted"] is True and r3["journals"] == 1
    assert "config-drifted" in {t["slug"] for t in nb.dcim.devices.items[dev.id].tags}
    assert nb.extras.journal_entries.all()[1].kind == "warning"

    # 4) Next stable run with no further drift -> clears config-drifted tag automatically
    r4 = ops_tracking.record_device_ops(
        dev.id, family="fortigate", ha_clustered=True, config_payload="hostname HQ-FW\nport1 10.0.0.2",
        api=nb,
    )
    assert r4["drifted"] is False and r4["tags_updated"] is True
    assert "config-drifted" not in {t["slug"] for t in nb.dcim.devices.items[dev.id].tags}

    # 5) Device marked offline -> offline-by-sync tag + warning journal
    ops_tracking.record_device_offlined(dev.id, label="FortiGate", api=nb)
    assert "offline-by-sync" in {t["slug"] for t in nb.dcim.devices.items[dev.id].tags}
    assert nb.extras.journal_entries.all()[-1].kind == "warning"
