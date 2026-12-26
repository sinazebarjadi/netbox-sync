"""sync_vcenter_all orchestration: collect -> sync_vm per VM -> summary."""
import netbox_sync.vcenter_sync as vs


class _Out:
    def __init__(self, created):
        self.created = created


def test_sync_vcenter_all(monkeypatch):
    # fake collector output: 2 vCenters, 3 VMs total
    monkeypatch.setattr(
        "netbox_sync.collectors.vcenter.collect_all",
        lambda: {"hq": [{"name": "a"}, {"name": "b"}], "afra": [{"name": "c"}]})
    # fake custom-field bootstrap + sync_vm
    monkeypatch.setattr(vs, "ensure_custom_fields", lambda: None)
    calls = []
    def fake_sync(v):
        calls.append(v["name"])
        return {"id": 1, "created": v["name"] != "b"}  # b is an update
    monkeypatch.setattr(vs, "sync_vm", fake_sync)
    monkeypatch.setattr(vs, "VCENTER_SYNC_ENABLED", True)
    monkeypatch.setattr(vs, "_sweep_deleted_vms", lambda data, failed_vcenters=(): {})

    summary = vs.sync_vcenter_all()
    assert calls == ["a", "b", "c"]
    assert summary["hq"]["vms"] == 2
    assert summary["hq"]["created"] == 1
    assert summary["hq"]["updated"] == 1
    assert summary["afra"]["vms"] == 1
    assert summary["afra"]["created"] == 1


def test_sync_vcenter_all_disabled(monkeypatch):
    monkeypatch.setattr(vs, "VCENTER_SYNC_ENABLED", False)
    assert vs.sync_vcenter_all() == {}
