"""vcenter_sync writer: datacenter->site mapping, clusters, VMs, NICs, disks.

All NetBox access is faked — no live NetBox. Placeholder names/IPs only.
"""
import netbox_sync.vcenter_sync as vs


class FakeRec:
    def __init__(self, id, endpoint=None, **kw):
        self.id = id
        self._endpoint = endpoint
        self.__dict__.update(kw)

    def delete(self):
        if self._endpoint is not None:
            self._endpoint.items.pop(self.id, None)
            self._endpoint.deleted.append(self.id)
        return True


class FakeEndpoint:
    def __init__(self):
        self.items = {}
        self._next = 1
        self.created = []
        self.deleted = []

    def get(self, **lookup):
        for it in self.items.values():
            if self._matches(it, lookup):
                return it
        return None

    def _matches(self, it, lookup):
        for k, v in lookup.items():
            if k == "cluster_id":
                if getattr(it, "cluster", None) != v:
                    return False
            elif k == "virtual_machine_id":
                if getattr(it, "virtual_machine", None) != v:
                    return False
            elif k == "address":
                # stored as "ip/prefix"; match bare ip too
                stored = str(getattr(it, "address", ""))
                if stored.split("/")[0] != str(v).split("/")[0]:
                    return False
            elif k.startswith("cf_"):
                # custom-field filter e.g. cf_vc_uuid -> custom_fields["vc_uuid"]
                cf = getattr(it, "custom_fields", {}) or {}
                if cf.get(k[3:]) != v:
                    return False
            elif getattr(it, k, None) != v:
                return False
        return True

    def filter(self, **lookup):
        return [it for it in self.items.values() if self._matches(it, lookup)]

    def create(self, payload):
        rec = FakeRec(self._next, endpoint=self, **payload)
        self.items[self._next] = rec
        self._next += 1
        self.created.append(payload)
        return rec

    def update(self, payload):
        # pynetbox .update([{id:.., ...}]) mutates in place and returns truthy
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
        self.virtualization = type("V", (), {
            "cluster_types": FakeEndpoint(),
            "clusters": FakeEndpoint(),
            "virtual_machines": FakeEndpoint(),
            "interfaces": FakeEndpoint(),
            "virtual_disks": FakeEndpoint(),
        })()
        self.dcim = type("D", (), {
            "sites": FakeEndpoint(),
            "platforms": FakeEndpoint(),
            "mac_addresses": FakeEndpoint(),
        })()
        self.ipam = type("I", (), {"ip_addresses": FakeEndpoint()})()
        self.extras = type("E", (), {"custom_fields": FakeEndpoint()})()


def _vm(**over):
    d = {
        "name": "vm1", "uuid": "u-1", "instance_uuid": "iu-1",
        "annotation": "note", "folder": "F1", "vcpus": 2, "memory_mb": 4096,
        "power": "poweredOn", "guest_os": "Linux (64-bit)", "guest_id": "linuxGuest",
        "hw_version": "vmx-11", "hostname": "vm1.example.com", "primary_ip": "192.0.2.10",
        "tools_version": "123 (guestToolsRunning)", "host": "esxi1", "cluster": "C1",
        "datacenter": "HQ-DC", "vcenter": "hq", "datastores": ["ds1"],
        "nics": [{"label": "Network adapter 1", "mac": "00:50:56:aa:bb:cc",
                  "network": "VM Network", "connected": True, "ips": ["192.0.2.10"]}],
        "disks": [{"label": "Hard disk 1", "size_gb": 20, "thin": True,
                   "datastore": "ds1", "file": "[ds1] vm/vm.vmdk"}],
        "attrs": {"Environment": "Production", "Service-Owner": "Team A"},
    }
    d.update(over)
    return d


# ── datacenter -> site mapping ────────────────────────────────────────────────
def test_dc_to_site_known(monkeypatch):
    """Site-name overrides come from VCENTER_DC_SITE_MAP (config), so real
    site names never live in the repository."""
    monkeypatch.setattr(vs, "_DC_SITE_MAP", {
        "hq": "HQ", "siteg": "SiteG", "sited": "SiteD",
        "sitec": "SiteC", "sitef": "SiteF", "sitee": "SiteE",
        "sitea": "SiteA", "siteb": "SiteB",
    })
    assert vs.dc_to_site("HQ-DC") == "HQ"
    assert vs.dc_to_site("SiteG-DC") == "SiteG"
    assert vs.dc_to_site("SiteD-DC") == "SiteD"
    assert vs.dc_to_site("SiteC-DC") == "SiteC"
    assert vs.dc_to_site("SiteF-DC") == "SiteF"
    assert vs.dc_to_site("SiteE-DC") == "SiteE"
    assert vs.dc_to_site("SiteA-DC") == "SiteA"
    assert vs.dc_to_site("SiteB-DC") == "SiteB"


def test_dc_to_site_defaults_to_hq_only(monkeypatch):
    """Without the env override the built-in map knows only the generic case."""
    monkeypatch.setattr(vs, "_DC_SITE_MAP", dict(vs._DEFAULT_DC_SITE_MAP))
    assert vs.dc_to_site("HQ-DC") == "HQ"
    # an unknown datacenter falls through to its own label
    assert vs.dc_to_site("SomeDC-DC") == "SomeDC"


def test_dc_to_site_falls_back_to_resolve_site_keyword(monkeypatch):
    monkeypatch.setattr(vs, "_DC_SITE_MAP", dict(vs._DEFAULT_DC_SITE_MAP))
    monkeypatch.setattr(vs, "resolve_site", lambda host, ip: "CanonicalSite" if host == "TypoSite" else vs.SITE_UNKNOWN)
    assert vs.dc_to_site("TypoSite-DC") == "CanonicalSite"
    assert vs.dc_to_site("UnmatchedDC") == "UnmatchedDC"


def test_dc_site_map_env_override(monkeypatch):
    import netbox_sync.config as cfg
    monkeypatch.setattr(cfg, "VCENTER_DC_SITE_MAP", "dc1:Alpha,dc2:Beta")
    got = vs._load_dc_site_map()
    assert got["dc1"] == "Alpha" and got["dc2"] == "Beta"
    assert got["hq"] == "HQ"          # default retained


# ── full VM sync into fake NetBox ─────────────────────────────────────────────
def _fresh(monkeypatch):
    nb = FakeNB()
    monkeypatch.setattr(vs, "get_netbox", lambda: nb)
    # reset caches between tests
    vs._CLUSTER_TYPE_CACHE.clear()
    vs._CLUSTER_CACHE.clear()
    vs._SITE_CACHE.clear()
    vs._PLATFORM_CACHE.clear()
    vs._SITE_VLAN_CACHE.clear()
    vs._PREFIX_VLAN_CACHE.clear()
    return nb


def test_sync_vm_creates_full(monkeypatch):
    nb = _fresh(monkeypatch)
    out = vs.sync_vm(_vm())
    assert out["created"] is True
    vm = nb.virtualization.virtual_machines.items[1]
    assert vm.name == "vm1"
    assert vm.status == "active"
    assert vm.vcpus == 2
    assert vm.memory == 4096
    assert vm.disk == 20
    # custom fields carry the vCenter detail
    cf = vm.custom_fields
    assert cf["vc_uuid"] == "u-1"
    assert cf["vc_environment"] == "Production"
    assert cf["vc_owner"] == "Team A"
    assert cf["vc_host"] == "esxi1"
    assert cf["vc_vcenter"] == "hq"
    # site resolved from datacenter
    site = nb.dcim.sites.items[vm.site]
    assert site.name == "HQ"


def test_sync_vm_powered_off_status(monkeypatch):
    nb = _fresh(monkeypatch)
    out = vs.sync_vm(_vm(power="poweredOff"))
    vm = nb.virtualization.virtual_machines.items[1]
    assert vm.status == "offline"


def test_sync_vm_interfaces_ip_disk(monkeypatch):
    nb = _fresh(monkeypatch)
    vs.sync_vm(_vm())
    # interface created with mac + network CF + native MACAddress
    ifaces = nb.virtualization.interfaces.all()
    assert len(ifaces) == 1
    iface = ifaces[0]
    assert str(iface.mac_address).lower() == "00:50:56:aa:bb:cc"
    assert iface.custom_fields["vc_network"] == "VM Network"
    assert len(nb.dcim.mac_addresses.all()) == 1
    assert nb.dcim.mac_addresses.all()[0].mac_address == "00:50:56:AA:BB:CC"
    assert iface.primary_mac_address == nb.dcim.mac_addresses.all()[0].id
    # IP created + assigned + primary
    ips = nb.ipam.ip_addresses.all()
    assert len(ips) == 1
    assert ips[0].address.startswith("192.0.2.10")
    # disk created in GB with CF
    disks = nb.virtualization.virtual_disks.all()
    assert len(disks) == 1
    assert disks[0].size == 20
    assert disks[0].custom_fields["vc_thin"] is True
    assert disks[0].custom_fields["vc_ds_name"] == "ds1"


def test_sync_vm_idempotent(monkeypatch):
    nb = _fresh(monkeypatch)
    vs.sync_vm(_vm())
    before_vms = len(nb.virtualization.virtual_machines.all())
    before_ips = len(nb.ipam.ip_addresses.all())
    out = vs.sync_vm(_vm())  # run again
    assert out["created"] is False
    assert len(nb.virtualization.virtual_machines.all()) == before_vms
    assert len(nb.ipam.ip_addresses.all()) == before_ips


def test_sync_vm_cluster_move_no_duplicate(monkeypatch):
    """vc_uuid identity: a VM whose cluster changes is updated, not duplicated."""
    nb = _fresh(monkeypatch)
    vs.sync_vm(_vm(cluster="HQ-DC"))       # first seen under datacenter-name cluster
    assert len(nb.virtualization.virtual_machines.all()) == 1
    out = vs.sync_vm(_vm(cluster="HQ-Cluster"))  # same uuid, cluster now real
    assert out["created"] is False
    assert len(nb.virtualization.virtual_machines.all()) == 1  # no duplicate
    vm = nb.virtualization.virtual_machines.all()[0]
    # cluster moved to the real vCenter cluster
    assert nb.virtualization.clusters.items[vm.cluster].name == "HQ-Cluster"


def test_sync_vm_no_tools_no_ip(monkeypatch):
    nb = _fresh(monkeypatch)
    v = _vm(primary_ip=None, hostname=None,
            nics=[{"label": "Network adapter 1", "mac": "00:50:56:aa:bb:cc",
                   "network": "VM Network", "connected": True, "ips": []}])
    vs.sync_vm(v)
    assert len(nb.ipam.ip_addresses.all()) == 0
    vm = nb.virtualization.virtual_machines.items[1]
    assert getattr(vm, "primary_ip4", None) in (None, "")


def test_site_id_reuses_existing_site_by_slug_on_casing_difference(monkeypatch):
    nb = _fresh(monkeypatch)
    existing = nb.dcim.sites.create({"name": "Afranet", "slug": "afranet", "status": "active"})
    resolved = vs._site_id(nb, "AfraNet")
    assert resolved == existing.id
    assert len(nb.dcim.sites.all()) == 1


def test_sweep_deleted_vms_removes_absent_and_legacy_alias_but_keeps_powered_off_and_manual(monkeypatch):
    nb = _fresh(monkeypatch)
    # Sync creates a powered-off VM that still exists in vCenter-afra
    vs.sync_vm(_vm(name="live-off", uuid="u-live", vcenter="vCenter-afra", power="poweredOff"))
    # Manually seed: 1) deleted VM with legacy vc_vcenter='afra' (like ESX9.1),
    # 2) deleted VM with vc_vcenter='vCenter-hq' while vCenter-hq failed collection,
    # 3) manual NetBox VM without vc_vcenter.
    deleted_legacy = nb.virtualization.virtual_machines.create({
        "name": "ESX9.1", "status": "offline",
        "custom_fields": {"vc_vcenter": "afra", "vc_uuid": "u-gone"},
    })
    failed_vc_vm = nb.virtualization.virtual_machines.create({
        "name": "hq-safe", "status": "active",
        "custom_fields": {"vc_vcenter": "vCenter-hq", "vc_uuid": "u-hq"},
    })
    manual_vm = nb.virtualization.virtual_machines.create({
        "name": "manual-vm", "status": "active", "custom_fields": {},
    })

    data = {
        "vCenter-afra": [_vm(name="live-off", uuid="u-live", vcenter="vCenter-afra", power="poweredOff")],
        "vCenter-hq": [],
    }
    deleted = vs._sweep_deleted_vms(data, failed_vcenters={"vCenter-hq"})
    assert deleted == {"vCenter-afra": 1}
    remaining = {vm.name: vm for vm in nb.virtualization.virtual_machines.all()}
    assert "ESX9.1" not in remaining
    assert remaining["live-off"].status == "offline"
    assert failed_vc_vm.name in remaining
    assert manual_vm.name in remaining


def test_sync_vm_links_interfaces_to_vlans(monkeypatch):
    nb = _fresh(monkeypatch)
    nb.ipam.vlan_groups = FakeEndpoint()
    nb.ipam.vlans = FakeEndpoint()
    nb.ipam.prefixes = FakeEndpoint()

    site = nb.dcim.sites.create({"name": "HQ", "slug": "hq", "status": "active"})
    g_manual = nb.ipam.vlan_groups.create({"name": "Manual", "slug": "manual", "description": "", "scope_type": "dcim.site", "scope_id": site.id})
    g_sw1 = nb.ipam.vlan_groups.create({"name": "BD1", "slug": "bd1", "description": "netbox-sync: sw1", "scope_type": "dcim.site", "scope_id": site.id})
    g_sw2 = nb.ipam.vlan_groups.create({"name": "BD2", "slug": "bd2", "description": "netbox-sync: sw2", "scope_type": "dcim.site", "scope_id": site.id})

    v54_sw1 = nb.ipam.vlans.create({"vid": 54, "name": "Servers-54-sw1", "group": g_sw1.id, "group_id": g_sw1.id})
    v54_sw2 = nb.ipam.vlans.create({"vid": 54, "name": "Servers-54-sw2", "group": g_sw2.id, "group_id": g_sw2.id})
    v60_manual = nb.ipam.vlans.create({"vid": 60, "name": "Kube-60-manual", "group": g_manual.id, "group_id": g_manual.id})
    v60_sw1 = nb.ipam.vlans.create({"vid": 60, "name": "Kube-60-sw1", "group": g_sw1.id, "group_id": g_sw1.id})
    v107_sw1 = nb.ipam.vlans.create({"vid": 107, "name": "DMZ-107", "group": g_sw1.id, "group_id": g_sw1.id})

    # Prefix explicitly links 192.0.2.0/24 to v54_sw2 (not v54_sw1)
    nb.ipam.prefixes.create({
        "prefix": "192.0.2.0/24",
        "site": site.id, "site_id": site.id,
        "vlan": v54_sw2.id, "vlan_id": v54_sw2.id,
    })

    v = _vm(
        name="vm-vlan-test",
        uuid="u-vlan",
        nics=[
            # 1) IP matches Prefix -> selects v54_sw2 over v54_sw1
            {"label": "Network adapter 1", "mac": "00:50:56:00:00:01", "network": "CabVMS", "vlan_id": 54, "connected": True, "ips": ["192.0.2.50"]},
            # 2) No IP, explicit DVS vlan_id -> prefers switch group v60_sw1 over manual v60_manual
            {"label": "Network adapter 2", "mac": "00:50:56:00:00:02", "network": "DV-Kube", "vlan_id": 60, "connected": True, "ips": []},
            # 3) No IP, no vlan_id -> parses VID from portgroup name 'VLAN-107(2.0)' -> v107_sw1
            {"label": "Network adapter 3", "mac": "00:50:56:00:00:03", "network": "VLAN-107(2.0-23)", "connected": True, "ips": []},
            # 4) DVS Trunk portgroup -> tagged_vlans
            {"label": "Network adapter 4", "mac": "00:50:56:00:00:04", "network": "DV-Trunk", "trunk_vids": [60, 107], "connected": True, "ips": []},
        ],
    )
    vs.sync_vm(v)
    ifaces = {i.name: i for i in nb.virtualization.interfaces.all()}
    assert ifaces["Network adapter 1"].mode == "access"
    assert ifaces["Network adapter 1"].untagged_vlan == v54_sw2.id
    assert ifaces["Network adapter 2"].mode == "access"
    assert ifaces["Network adapter 2"].untagged_vlan == v60_sw1.id
    assert ifaces["Network adapter 3"].mode == "access"
    assert ifaces["Network adapter 3"].untagged_vlan == v107_sw1.id
    assert ifaces["Network adapter 4"].mode == "tagged"
    assert ifaces["Network adapter 4"].tagged_vlans == [v60_sw1.id, v107_sw1.id]



def test_ip_ownership_requires_type_and_attachment():
    api = FakeNB()
    addr = api.ipam.ip_addresses.create(dict(address="192.0.2.1/24",
        assigned_object_id=7, assigned_object_type="dcim.interface"))
    assert vs._ensure_vm_ip(api, 7, "192.0.2.1") is None
    addr.assigned_object_id = addr.assigned_object_type = None
    assert vs._ensure_vm_ip(api, 7, "192.0.2.1") == addr.id
    assert (addr.assigned_object_type, addr.assigned_object_id) == ("virtualization.vminterface", 7)


def test_vm_rejects_reused_name_and_duplicate_uuid(monkeypatch):
    import pytest
    api = FakeNB()
    monkeypatch.setattr(vs, "get_netbox", lambda: api)
    vs.sync_vm(_vm())
    with pytest.raises(ValueError, match="UUID"):
        vs.sync_vm(_vm(uuid="replacement"))
    vms = api.virtualization.virtual_machines
    assert vms.all()[0].custom_fields["vc_uuid"] == "u-1"
    vms.create(dict(name="copy", custom_fields={"vc_uuid": "u-1"}))
    with pytest.raises(ValueError, match="UUID"):
        vs.sync_vm(_vm())


def test_failed_vm_ip_create_propagates(monkeypatch):
    import pytest
    api = FakeNB()
    def reject(payload):
        raise RuntimeError("rejected IP")
    monkeypatch.setattr(api.ipam.ip_addresses, "create", reject)
    with pytest.raises(RuntimeError, match="rejected IP"):
        vs._ensure_vm_ip(api, 7, "192.0.2.1")
