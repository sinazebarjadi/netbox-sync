"""Tests for Feature 9: AssetExplorer Tenant, Location, and Contact synchronization."""
from netbox_sync import assetexplorer_sync as ae_sync
from netbox_sync import netbox
from netbox_sync.collectors.assetexplorer import _normalize
from tests.test_vcenter_sync import FakeEndpoint


class _TenancyNS:
    def __init__(self):
        self.tenant_groups = FakeEndpoint()
        self.tenants = FakeEndpoint()
        self.contacts = FakeEndpoint()
        self.contact_roles = FakeEndpoint()
        self.contact_assignments = FakeEndpoint()


class _DcimNS:
    def __init__(self):
        self.devices = FakeEndpoint()
        self.device_roles = FakeEndpoint()
        self.device_types = FakeEndpoint()
        self.manufacturers = FakeEndpoint()
        self.sites = FakeEndpoint()
        self.locations = FakeEndpoint()
        self.inventory_item_roles = FakeEndpoint()
        self.inventory_items = FakeEndpoint()


class _ExtrasNS:
    def __init__(self):
        self.custom_fields = FakeEndpoint()


class _FakeNB:
    def __init__(self):
        self.tenancy = _TenancyNS()
        self.dcim = _DcimNS()
        self.extras = _ExtrasNS()


def test_normalize_extracts_user_contact_fields():
    raw = {
        "id": 101,
        "name": "SRV-01",
        "org_serial_number": "SER12345",
        "product_type": {"name": "Server"},
        "product": {"name": "DL380 Gen10", "manufacturer": "HPE"},
        "site": {"name": "HQ"},
        "department": {"name": "ICT"},
        "location": "R16 U1-U2",
        "state": {"name": "In Use"},
        "user": {"name": "Ali Reza", "email_id": "ali@example.com", "phone": "555-0100"},
    }
    rec = _normalize(raw)
    assert rec["department"] == "ICT"
    assert rec["location"] == "R16 U1-U2"
    assert rec["user"] == "Ali Reza"
    assert rec["user_email"] == "ali@example.com"
    assert rec["user_phone"] == "555-0100"


def test_sync_assetexplorer_assigns_tenant_location_and_contact(monkeypatch):
    nb = _FakeNB()
    netbox.reset_tenancy_caches()
    netbox._SITE_CACHE.clear()
    netbox._ROLE_CACHE.clear()
    netbox._MANUFACTURER_CACHE.clear()
    netbox._DEVICE_TYPE_CACHE.clear()
    monkeypatch.setattr(ae_sync, "get_netbox", lambda: nb)
    monkeypatch.setattr(netbox, "get_netbox", lambda: nb)
    monkeypatch.setattr(ae_sync, "ensure_custom_fields", lambda: None)

    site_hq = nb.dcim.sites.create({"name": "HQ", "slug": "hq"})
    existing_dev = nb.dcim.devices.create({
        "name": "SW-CORE",
        "serial": "SER-EXISTING",
        "asset_tag": "",
        "site": site_hq.id,
        "custom_fields": {},
    })
    # Also seed an already-enriched device that wasn't returned in current AE batch (backfill test)
    legacy_dev = nb.dcim.devices.create({
        "name": "LEGACY-CAM",
        "serial": "SER-LEGACY",
        "asset_tag": "9001",
        "site": site_hq.id,
        "custom_fields": {"ae_department": "BOX", "ae_location": "F1 Corridor 1"},
    })

    assets = [
        {
            "ae_id": 1, "name": "SW-CORE", "serial": "SER-EXISTING", "role": "Switch",
            "is_component": False, "manufacturer": "Cisco", "model": "C9200",
            "part_number": None, "capacity": None, "asset_tag": "1001", "site": "HQ",
            "status": "active", "department": "ICT", "location": "Server Room A",
            "description": "", "used_by_name": None, "used_by_serial": None,
            "venture": "Central", "user": "Net Admin", "user_email": "net@example.com", "user_phone": None,
        },
        {
            "ae_id": 2, "name": "OFFLINE-BOX", "serial": "SER-NEW-2", "role": "Server",
            "is_component": False, "manufacturer": "HPE", "model": "DL360",
            "part_number": None, "capacity": None, "asset_tag": "1002", "site": "HQ",
            "status": "inventory", "department": "ICT", "location": "Server Room A",
            "description": "", "used_by_name": None, "used_by_serial": None,
            "venture": "Central", "user": "Net Admin", "user_email": "net@example.com", "user_phone": None,
        },
    ]
    monkeypatch.setattr(ae_sync, "ae_fetch_assets", lambda: (assets, {"fetched": 2, "skipped_no_type": 0, "skipped_no_serial": 0}))

    ae_sync.sync_assetexplorer()

    tenants = {t.name: t for t in nb.tenancy.tenants.all()}
    assert set(tenants.keys()) == {"ICT", "BOX"}
    assert len(nb.tenancy.tenant_groups.all()) == 1
    assert nb.tenancy.tenant_groups.all()[0].name == "Central"

    locs = {l.name: l for l in nb.dcim.locations.all()}
    assert set(locs.keys()) == {"Server Room A", "F1 Corridor 1"}

    devs = {d.name: d for d in nb.dcim.devices.all()}
    assert devs["SW-CORE"].tenant == tenants["ICT"].id
    assert devs["SW-CORE"].location == locs["Server Room A"].id
    assert devs["OFFLINE-BOX"].tenant == tenants["ICT"].id
    assert devs["OFFLINE-BOX"].location == locs["Server Room A"].id
    assert devs["LEGACY-CAM"].tenant == tenants["BOX"].id
    assert devs["LEGACY-CAM"].location == locs["F1 Corridor 1"].id

    contacts = {c.name: c for c in nb.tenancy.contacts.all()}
    assert "Net Admin" in contacts
    asgs = nb.tenancy.contact_assignments.all()
    assert {(a.object_id, a.contact) for a in asgs} == {
        (devs["SW-CORE"].id, contacts["Net Admin"].id),
        (devs["OFFLINE-BOX"].id, contacts["Net Admin"].id),
    }

    # Re-run is idempotent: no duplicate contacts/assignments/locations/tenants
    ae_sync.sync_assetexplorer()
    assert len(nb.tenancy.tenants.all()) == 2
    assert len(nb.dcim.locations.all()) == 2
    assert len(nb.tenancy.contacts.all()) == 1
    assert len(nb.tenancy.contact_assignments.all()) == 2
