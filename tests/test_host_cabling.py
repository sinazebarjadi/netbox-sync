"""host_cabling: resolve host->device, ensure vmnic/vmhba interfaces, cables.

All NetBox access is faked. Placeholder names/MACs/WWNs only.
"""
import netbox_sync.host_cabling as hc


class FakeRec:
    def __init__(self, id, **kw):
        self.id = id
        self.__dict__.update(kw)


class FakeEndpoint:
    def __init__(self):
        self.items = {}
        self._next = 1
        self.created = []

    def get(self, **lookup):
        for it in self.items.values():
            if self._matches(it, lookup):
                return it
        return None

    def _matches(self, it, lookup):
        for k, v in lookup.items():
            if k == "device_id":
                if getattr(it, "device", None) != v:
                    return False
            elif getattr(it, k, None) != v:
                return False
        return True

    def filter(self, **lookup):
        return [it for it in self.items.values() if self._matches(it, lookup)]

    def create(self, payload):
        if isinstance(payload, list):
            return [self.create(p) for p in payload]
        rec = FakeRec(self._next, **payload)
        self.items[self._next] = rec
        self._next += 1
        self.created.append(payload)
        return rec

    def update(self, payload):
        for p in (payload if isinstance(payload, list) else [payload]):
            rid = p.get("id")
            if rid in self.items:
                for k, v in p.items():
                    if k != "id":
                        setattr(self.items[rid], k, v)
        return True

    def all(self):
        return list(self.items.values())


class FakeNB:
    def __init__(self):
        self.dcim = type("D", (), {
            "devices": FakeEndpoint(),
            "interfaces": FakeEndpoint(),
            "cables": FakeEndpoint(),
        })()


def _patch_api(monkeypatch, nb):
    # host_cabling imports get_netbox directly; patch both the module attr and
    # the name it bound at import time.
    monkeypatch.setattr(hc.netbox, "get_netbox", lambda: nb)
    monkeypatch.setattr(hc, "get_netbox", lambda: nb)
    return nb


# ── host -> device resolution ────────────────────────────────────────────────
def test_resolve_host_device_by_short_name(monkeypatch):
    nb = _patch_api(monkeypatch, FakeNB())
    nb.dcim.devices.create({"name": "Afra-Host-103", "serial": "CZ1"})
    dev = hc._resolve_host_device(nb, "afra-host-103.snapp.net")
    assert dev is not None and dev.name == "Afra-Host-103"


def test_resolve_host_device_exact(monkeypatch):
    nb = _patch_api(monkeypatch, FakeNB())
    nb.dcim.devices.create({"name": "hq-host-01", "serial": "S1"})
    dev = hc._resolve_host_device(nb, "hq-host-01")
    assert dev is not None


def test_resolve_host_device_unknown_returns_none(monkeypatch):
    nb = _patch_api(monkeypatch, FakeNB())
    assert hc._resolve_host_device(nb, "ghost-99.example.com") is None


def test_resolve_host_device_does_not_substring_match(monkeypatch):
    """A host named by IP must never resolve to an unrelated device.

    Regression: vCenter host 192.168.230.60 (not in NetBox) matched the camera
    210235C5A3E222001923 through the old 'short name is a substring' fallback,
    so the camera got the server's vmnic interfaces and cables.
    """
    nb = _patch_api(monkeypatch, FakeNB())
    nb.dcim.devices.create({"name": "210235C5A3E222001923", "serial": "CAM1"})
    nb.dcim.devices.create({"name": "JAE19280MNA", "serial": "SW1"})
    assert hc._resolve_host_device(nb, "192.168.230.60") is None


# ── interface ensure ─────────────────────────────────────────────────────────
def test_ensure_eth_interface_creates_with_mac(monkeypatch):
    nb = _patch_api(monkeypatch, FakeNB())
    dev = nb.dcim.devices.create({"name": "H1", "serial": "S"})
    iid = hc._ensure_host_interface(nb, dev.id, "vmnic0",
                                    mac="1c:98:ec:30:9e:98", kind="eth",
                                    speed_mb=10000)
    iface = nb.dcim.interfaces.items[iid]
    assert iface.name == "vmnic0"
    # NetBox does not persist mac_address on dcim.interface; we store it in
    # the description instead.
    assert "1c:98:ec:30:9e:98" in (iface.description or "")
    assert iface.device == dev.id


def test_ensure_fc_interface_stores_wwn(monkeypatch):
    nb = _patch_api(monkeypatch, FakeNB())
    dev = nb.dcim.devices.create({"name": "H1", "serial": "S"})
    iid = hc._ensure_host_interface(nb, dev.id, "vmhba1",
                                    wwn="50:01:43:80:23:1e:12:7c", kind="fc",
                                    speed_mb=16)
    iface = nb.dcim.interfaces.items[iid]
    assert iface.name == "vmhba1"
    assert "50:01:43:80:23:1e:12:7c" in (iface.description or "")


def test_ensure_interface_idempotent(monkeypatch):
    nb = _patch_api(monkeypatch, FakeNB())
    dev = nb.dcim.devices.create({"name": "H1", "serial": "S"})
    a = hc._ensure_host_interface(nb, dev.id, "vmnic0",
                                  mac="1c:98:ec:30:9e:98", kind="eth")
    b = hc._ensure_host_interface(nb, dev.id, "vmnic0",
                                  mac="1c:98:ec:30:9e:98", kind="eth")
    assert a == b
    assert len(nb.dcim.interfaces.items) == 1


# ── FC cable via WWN-in-description ─────────────────────────────────────────
def test_fc_cable_created_on_wwn_match(monkeypatch):
    nb = _patch_api(monkeypatch, FakeNB())
    host = nb.dcim.devices.create({"name": "Afra-Host-103", "serial": "CZ1"})
    san = nb.dcim.devices.create({"name": "Afra-SAN-02", "serial": "SS"})
    # host FC iface
    hiface = nb.dcim.interfaces.create({
        "device": host.id, "name": "vmhba1", "type": "16gfc-sfp"})
    # SAN iface carrying the host WWN in its description
    siface = nb.dcim.interfaces.create({
        "device": san.id, "name": "FC 10", "type": "16gfc-sfp",
        "description": "speed=N16 | state=Online | F-Port 50:01:43:80:23:1e:12:7c"})

    ok = hc._sync_fc_cable(nb, host, hiface.id, "50:01:43:80:23:1e:12:7c")
    assert ok is True
    assert len(nb.dcim.cables.items) == 1
    cable = list(nb.dcim.cables.items.values())[0]
    ids = set(hc._cable_iface_ids(cable))
    assert ids == {hiface.id, siface.id}


def test_fc_cable_absent_wwn_no_cable(monkeypatch):
    nb = _patch_api(monkeypatch, FakeNB())
    host = nb.dcim.devices.create({"name": "H1", "serial": "S"})
    hiface = nb.dcim.interfaces.create({
        "device": host.id, "name": "vmhba1", "type": "16gfc-sfp"})
    ok = hc._sync_fc_cable(nb, host, hiface.id, "50:01:43:80:99:99:99:99")
    assert ok is False
    assert len(nb.dcim.cables.items) == 0


# ── Ethernet cable via mac_map ───────────────────────────────────────────────
def test_eth_cable_created_on_mac_hit(monkeypatch):
    nb = _patch_api(monkeypatch, FakeNB())
    host = nb.dcim.devices.create({"name": "H1", "serial": "S"})
    sw = nb.dcim.devices.create({"name": "R-ToR", "serial": "SW"})
    hiface = nb.dcim.interfaces.create({
        "device": host.id, "name": "vmnic0", "type": "10gbase-x-sfpp"})
    siface = nb.dcim.interfaces.create({
        "device": sw.id, "name": "Te1/0/10", "type": "10gbase-x-sfpp"})

    mac_map = {"1c:98:ec:30:9e:98": ("10.0.0.5", "Te1/0/10", 100)}
    switch_by_ip = {"10.0.0.5": {"dev_id": sw.id, "name": "R-ToR"}}

    ok = hc._sync_eth_cable(nb, host, hiface.id, "1c:98:ec:30:9e:98",
                            mac_map, switch_by_ip)
    assert ok is True
    assert len(nb.dcim.cables.items) == 1


def test_eth_cable_absent_mac_no_cable(monkeypatch):
    nb = _patch_api(monkeypatch, FakeNB())
    host = nb.dcim.devices.create({"name": "H1", "serial": "S"})
    hiface = nb.dcim.interfaces.create({
        "device": host.id, "name": "vmnic0", "type": "10gbase-x-sfpp"})
    ok = hc._sync_eth_cable(nb, host, hiface.id, "aa:bb:cc:dd:ee:ff",
                            {}, {})
    assert ok is False
    assert len(nb.dcim.cables.items) == 0


# ── orchestration ────────────────────────────────────────────────────────────
def test_sync_host_cabling_summary(monkeypatch):
    nb = _patch_api(monkeypatch, FakeNB())
    host = nb.dcim.devices.create({"name": "Afra-Host-103", "serial": "CZ1"})
    sw = nb.dcim.devices.create({"name": "R-ToR", "serial": "SW"})
    san = nb.dcim.devices.create({"name": "Afra-SAN-02", "serial": "SS"})
    nb.dcim.interfaces.create({
        "device": sw.id, "name": "Te1/0/10", "type": "10gbase-x-sfpp"})
    nb.dcim.interfaces.create({
        "device": san.id, "name": "FC 10", "type": "16gfc-sfp",
        "description": "F-Port 50:01:43:80:23:1e:12:7c"})

    adapters = [{
        "host_name": "afra-host-103.snapp.net", "host_serial": "CZ1",
        "vcenter": "afra",
        "nics": [{"name": "vmnic0", "mac": "1c:98:ec:30:9e:98",
                  "driver": "ntg3", "speed_mb": 10000}],
        "fc_hbas": [{"name": "vmhba1", "port_wwn": "50:01:43:80:23:1e:12:7c",
                     "node_wwn": "50:01:43:80:23:1e:12:7d", "speed": 16}],
    }]
    mac_map = {"1c:98:ec:30:9e:98": ("10.0.0.5", "Te1/0/10", 100)}
    switch_by_ip = {"10.0.0.5": {"dev_id": sw.id, "name": "R-ToR"}}

    summary = hc.sync_host_cabling(adapters, mac_map, switch_by_ip)
    assert summary["hosts"] == 1
    assert summary["eth_cables"] == 1
    assert summary["fc_cables"] == 1


def test_sync_host_cabling_skips_unknown_host(monkeypatch):
    nb = _patch_api(monkeypatch, FakeNB())
    adapters = [{"host_name": "ghost-99.example.com", "host_serial": None,
                 "vcenter": "hq", "nics": [], "fc_hbas": []}]
    summary = hc.sync_host_cabling(adapters, {}, {})
    assert summary["skipped"] == 1
    assert len(nb.dcim.cables.items) == 0


def test_sync_host_cabling_dedupes_alias_hbas(monkeypatch):
    """vmhba1 and vmhba64 share one port-WWN (driver alias) -> only one cable."""
    nb = _patch_api(monkeypatch, FakeNB())
    host = nb.dcim.devices.create({"name": "H1", "serial": "S"})
    san = nb.dcim.devices.create({"name": "SAN-01", "serial": "SS"})
    nb.dcim.interfaces.create({
        "device": san.id, "name": "FC 11", "type": "16gfc-sfpp",
        "description": "F-Port 50:01:43:80:23:1e:12:7c"})
    wwn = "50:01:43:80:23:1e:12:7c"
    adapters = [{
        "host_name": "h1.example.com", "host_serial": "S", "vcenter": "hq",
        "nics": [],
        "fc_hbas": [
            {"name": "vmhba1", "port_wwn": wwn, "node_wwn": None, "speed": 16},
            {"name": "vmhba64", "port_wwn": wwn, "node_wwn": None, "speed": 16},
        ],
    }]
    summary = hc.sync_host_cabling(adapters, {}, {})
    # both interfaces exist (inventory), but only ONE cable to the FC port
    assert len(nb.dcim.cables.items) == 1
    assert summary["fc_cables"] == 1
    names = {getattr(i, "name", "") for i in nb.dcim.interfaces.items.values()
             if getattr(i, "device", None) == host.id}
    assert {"vmhba1", "vmhba64"} <= names
