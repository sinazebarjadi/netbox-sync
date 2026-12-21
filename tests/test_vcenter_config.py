"""vCenter config parsing: VCENTERS list, credentials, enable flag.

NOTE: uses RFC5737 placeholder hosts (vcenter-*.example.com) — never real
vCenter names/IPs here; real values live only in .env on the server.
"""
import importlib


def _reload(monkeypatch, **env):
    for k in ("VCENTERS", "VCENTER_USER", "VCENTER_PASS"):
        monkeypatch.delenv(k, raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    import netbox_sync.config as c
    importlib.reload(c)
    return c


def test_vcenters_parsed(monkeypatch):
    c = _reload(monkeypatch,
                VCENTERS="hq=vcenter-hq.example.com,afra=vcenter-afra.example.com",
                VCENTER_USER="u", VCENTER_PASS="p")
    assert c.VCENTERS == [("hq", "vcenter-hq.example.com"),
                          ("afra", "vcenter-afra.example.com")]
    assert c.VCENTER_SYNC_ENABLED is True


def test_disabled_without_vcenters(monkeypatch):
    c = _reload(monkeypatch, VCENTER_USER="u", VCENTER_PASS="p")
    assert c.VCENTERS == []
    assert c.VCENTER_SYNC_ENABLED is False


def test_disabled_without_user(monkeypatch):
    c = _reload(monkeypatch, VCENTERS="hq=vcenter-hq.example.com")
    assert c.VCENTER_SYNC_ENABLED is False
