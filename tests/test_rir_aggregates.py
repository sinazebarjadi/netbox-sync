"""Tests for Feature 7: IPAM RIR and Aggregate supernet automation."""
from netbox_sync import ipam
from tests.test_vcenter_sync import FakeEndpoint


class _AggIpamNS:
    def __init__(self):
        self.prefixes = FakeEndpoint()
        self.rirs = FakeEndpoint()
        self.aggregates = FakeEndpoint()


class _FakeNB:
    def __init__(self):
        self.ipam = _AggIpamNS()


def test_sync_rir_aggregates_rfc1918_and_collapsed_public():
    nb = _FakeNB()
    nb.ipam.prefixes.create({"prefix": "172.31.0.0/16"})
    nb.ipam.prefixes.create({"prefix": "172.31.5.0/24"})
    nb.ipam.prefixes.create({"prefix": "192.168.16.0/24"})
    nb.ipam.prefixes.create({"prefix": "10.30.30.0/30"})
    nb.ipam.prefixes.create({"prefix": "100.64.1.0/24"})
    # Two adjacent public /25 blocks should collapse into one /24 Aggregate
    nb.ipam.prefixes.create({"prefix": "46.102.141.0/25"})
    nb.ipam.prefixes.create({"prefix": "46.102.141.128/25"})
    nb.ipam.prefixes.create({"prefix": "77.104.83.128/26"})

    res = ipam.sync_rir_aggregates(api=nb)
    assert res == {"rirs": 3, "aggregates": 6, "deleted": 0}

    rirs = {r.name: r for r in nb.ipam.rirs.all()}
    assert rirs["RFC 1918"].is_private is True
    assert rirs["RFC 6598"].is_private is True
    assert rirs["Public IPv4"].is_private is False

    aggs = {a.prefix: a for a in nb.ipam.aggregates.all()}
    assert set(aggs.keys()) == {
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "46.102.141.0/24",
        "77.104.83.128/26",
    }

    # Idempotent second run
    res2 = ipam.sync_rir_aggregates(api=nb)
    assert res2["aggregates"] == 6
    assert len(nb.ipam.aggregates.all()) == 6


def test_sync_rir_aggregates_respects_manual_and_sweeps_stale():
    nb = _FakeNB()
    manual_rir = nb.ipam.rirs.create({"name": "RIPE NCC", "slug": "ripe-ncc", "is_private": False})
    nb.ipam.aggregates.create({"prefix": "46.102.0.0/16", "rir": manual_rir.id, "description": "Manual ISP allocation"})
    stale_agg = nb.ipam.aggregates.create({"prefix": "10.0.0.0/8", "rir": manual_rir.id, "description": "netbox-sync: aggregate (RFC 1918 private space)"})
    nb.ipam.prefixes.create({"prefix": "46.102.141.0/26"})
    nb.ipam.prefixes.create({"prefix": "192.168.1.0/24"})

    res = ipam.sync_rir_aggregates(api=nb)
    aggs = {a.prefix: a for a in nb.ipam.aggregates.all()}
    # 46.102.141.0/26 overlaps manual 46.102.0.0/16 -> must NOT duplicate/fail!
    assert "46.102.0.0/16" in aggs
    assert "46.102.141.0/26" not in aggs
    assert "192.168.0.0/16" in aggs
    # Stale 10.0.0.0/8 with zero prefixes deleted cleanly
    assert stale_agg.prefix not in aggs
    assert res["deleted"] == 1
