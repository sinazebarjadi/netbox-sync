"""NetBox API layer: connection, get-or-create helpers, device ensure /
mark-offline, and serial-keyed inventory reconciliation.

Inventory item roles are resolved by NAME via get_or_create_inventory_role().
Role IDs are DB-sequence-dependent and NOT portable between NetBox
instances, so nothing here may hardcode them.
"""
import re

import pynetbox

from netbox_sync.config import (NETBOX_URL, NETBOX_TOKEN, _env_bool,
                                SERVER_ROLE, STORAGE_ROLE, SWITCH_ROLE,
                                CISCO_ROLE, FORTIGATE_ROLE,
                                DEFAULT_MFR, OFFLINE_THRESHOLD, log)
from netbox_sync.models import (SERVER_MODEL_MAP, STORAGE_MODEL_MAP,
                                SWITCH_MODEL_MAP, CISCO_MODEL_MAP,
                                FORTIGATE_MODEL_MAP)
from netbox_sync import change_log
from netbox_sync.utils import (slugify, normalize_model, resolve_site,
                               _invalid_serial, _mgmt_prefixlen,
                               plan_inventory_dedupe)

nb = None


def _value(record, key):
    if isinstance(record, dict):
        return record.get(key)
    return getattr(record, key, None)


def _comparable(value):
    """Normalize NetBox choice/relation response shapes for comparison only."""
    if isinstance(value, pynetbox.core.response.Record):
        if hasattr(value, "id"):
            return value.id
        if hasattr(value, "value"):
            return value.value
        value = dict(value)
    if isinstance(value, dict):
        if "id" in value:
            return value["id"]
        if "value" in value:
            return value["value"]
        return {key: _comparable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_comparable(item) for item in value]
    return value


class ReportingDevices:
    """Transparent device endpoint which records actual reconciliation writes."""

    def __init__(self, endpoint, reporter):
        self._endpoint = endpoint
        self._reporter = reporter
        self._current = {}

    def __getattr__(self, name):
        return getattr(self._endpoint, name)

    def _remember(self, records):
        for record in records:
            self._current[record.id] = record
        return records

    def get(self, *args, **kwargs):
        record = self._endpoint.get(*args, **kwargs)
        return self._remember([record])[0] if record is not None else None

    def filter(self, *args, **kwargs):
        # pynetbox RecordSet is a one-shot iterator: materialize exactly once
        # so caching cannot exhaust the records returned to reconciliation.
        records = list(self._endpoint.filter(*args, **kwargs))
        return self._remember(records)

    def create(self, payload):
        result = self._endpoint.create(payload)
        self._remember(result if isinstance(result, list) else [result])
        count = len(payload) if isinstance(payload, list) else 1
        self._reporter.record_device_outcome("created", count=count)
        return result

    def update(self, payload, *, current=None, report=True):
        values = payload if isinstance(payload, list) else [payload]
        current_values = current if isinstance(current, (list, tuple)) else [current]
        outcomes = []
        for index, update in enumerate(values):
            previous = current_values[index] if index < len(current_values) else None
            if previous is None:
                previous = self._current.get(update.get("id"))
            if previous is None:
                continue
            changed = False
            for key, value in update.items():
                if key == "id":
                    continue
                if key == "custom_fields":
                    before = _value(previous, key) or {}
                    changed |= any(_comparable(before.get(name)) != _comparable(item)
                                   for name, item in value.items())
                else:
                    changed |= _comparable(_value(previous, key)) != _comparable(value)
            outcomes.append("updated" if changed else "unchanged")
        result = self._endpoint.update(payload)
        if report:
            for outcome in outcomes:
                self._reporter.record_device_outcome(outcome)
        for update in values:
            previous = self._current.get(update.get("id"))
            if previous is not None:
                for key, value in update.items():
                    if key == "id":
                        continue
                    if key == "custom_fields":
                        merged = dict(_value(previous, key) or {})
                        merged.update(value)
                        value = merged
                    if isinstance(previous, dict):
                        previous[key] = value
                    else:
                        setattr(previous, key, value)
        return result


def _reporting_api(api):
    from netbox_sync.report import get_reporter
    if hasattr(api, "dcim") and hasattr(api.dcim, "devices") \
            and not isinstance(api.dcim.devices, ReportingDevices):
        api.dcim.devices = ReportingDevices(api.dcim.devices, get_reporter())
    return api


def _device_endpoint(api):
    """Use the instrumented endpoint with both real and lightweight fake APIs."""
    from netbox_sync.report import get_reporter
    global nb
    if nb is None and hasattr(api, "http_session"):
        nb = _reporting_api(api)
    devices = api.dcim.devices
    return devices if isinstance(devices, ReportingDevices) else ReportingDevices(devices, get_reporter())


def get_netbox():
    global nb
    if nb is not None:
        return nb
    nb = _reporting_api(pynetbox.api(NETBOX_URL, token=NETBOX_TOKEN))
    # TLS verification for NetBox is opt-in (NETBOX_VERIFY_TLS=true) since
    # many internal NetBox installs use self-signed certs.
    nb.http_session.verify = _env_bool("NETBOX_VERIFY_TLS", False)
    return nb

# ── CRUD helpers ─────────────────────────────────────────────────────────────
# Resolution caches: a sync run is short-lived and NetBox names/slugs are
# unique, so caching id lookups for the process lifetime is safe and avoids
# re-querying the same manufacturer/role/site/type once per device or item.
_MANUFACTURER_CACHE = {}
_ROLE_CACHE = {}
_SITE_CACHE = {}
_DEVICE_TYPE_CACHE = {}
_PLATFORM_CACHE = {}

def _get_or_create(endpoint, lookup, create):
    obj = endpoint.get(**lookup)
    if obj: return obj.id
    try:
        return endpoint.create(create).id
    except Exception:
        # Another worker may have created the same unique object between the
        # lookup and the write. Reuse it; re-raise when it still is absent.
        obj = endpoint.get(**lookup)
        if obj: return obj.id
        raise

def _safe_slug(name):
    """slugify() drops all non-ASCII chars — a Persian/Arabic name yields an
    empty string, which NetBox rejects ('slug may not be blank'). Fall back to
    a deterministic hash-based slug so such names still create/reuse cleanly."""
    s = slugify(name)
    if s:
        return s
    import hashlib
    return "x" + hashlib.md5(str(name).encode("utf-8")).hexdigest()[:10]

_MANUFACTURER_ALIASES = {
    "ruckas": "Ruckus",
}


def get_or_create_manufacturer(name):
    if not name: return None
    name = _MANUFACTURER_ALIASES.get(name.strip().lower(), name.strip())
    key = name.lower()
    if key in _MANUFACTURER_CACHE:
        return _MANUFACTURER_CACHE[key]
    mfr_id = _resolve_manufacturer(name)
    if mfr_id is not None:
        _MANUFACTURER_CACHE[key] = mfr_id
    return mfr_id

def _resolve_manufacturer(name):
    api = get_netbox()
    # Primary lookup by name (case-insensitive in NetBox)
    m = api.dcim.manufacturers.get(name=name)
    if m: return m.id
    # Secondary lookup by slug (handles pre-existing manufacturers with
    # different casing or a manually-set slug)
    slug = _safe_slug(name)
    try:
        m = api.dcim.manufacturers.get(slug=slug)
        if m: return m.id
    except Exception: pass
    # Try to create; if slug collides, fall back to a suffixed slug
    for attempt in range(3):
        try:
            return api.dcim.manufacturers.create(
                {"name": name, "slug": slug if attempt == 0 else f"{slug}-{attempt+1}"}).id
        except Exception as e:
            if "already exists" in str(e) and attempt < 2:
                continue
            # Last resort: re-query by name (race conditions, etc.)
            m = api.dcim.manufacturers.get(name=name)
            if m: return m.id
            raise

def get_or_create_device_type(model, mfr_id, model_map=None):
    m = normalize_model(model, model_map) or model or "Unknown"
    key = (m.lower(), mfr_id)
    if key in _DEVICE_TYPE_CACHE:
        return _DEVICE_TYPE_CACHE[key]
    dt_id = _get_or_create(get_netbox().dcim.device_types, {"model": m},
                           {"model": m, "slug": _safe_slug(m),
                            "manufacturer": mfr_id})
    _DEVICE_TYPE_CACHE[key] = dt_id
    return dt_id


def get_or_create_platform(name, manufacturer_id=None):
    """Resolve or create a NetBox Platform, returning None when mocked APIs
    do not provide a `platforms` endpoint."""
    if not name:
        return None
    clean = str(name).strip()[:100]
    if not clean:
        return None
    key = clean.lower()
    if key in _PLATFORM_CACHE:
        return _PLATFORM_CACHE[key]
    api = get_netbox()
    platforms_ep = getattr(getattr(api, "dcim", None), "platforms", None)
    if platforms_ep is None:
        return None
    existing = platforms_ep.get(name=clean)
    if existing is None:
        slug = _safe_slug(clean)
        try:
            existing = platforms_ep.get(slug=slug)
        except Exception:
            existing = None
    if existing is not None:
        _PLATFORM_CACHE[key] = existing.id
        return existing.id
    payload = {"name": clean, "slug": _safe_slug(clean)}
    if manufacturer_id is not None:
        payload["manufacturer"] = manufacturer_id
    pid = _get_or_create(platforms_ep, {"name": clean}, payload)
    _PLATFORM_CACHE[key] = pid
    return pid


def resolve_device_platform(family, firmware=None, manufacturer=None, model=None):
    """Map a collector family and optional firmware/model to a canonical
    NetBox Platform name."""
    fam = (family or "").strip().lower()
    fw = str(firmware or "").strip()
    fw_l = fw.lower()
    mfr = _MANUFACTURER_ALIASES.get((manufacturer or "").strip().lower(),
                                    (manufacturer or "").strip())
    mod = str(model or "").strip()
    mod_l = mod.lower()
    if fam == "cisco":
        if "nx-os" in fw_l or any(tok in mod_l for tok in ("nexus", "n9k", "n7k", "n5k", "n3k")):
            return "Cisco NX-OS"
        if "management center" in mod_l or re.search(r"\bfmc\b", mod_l):
            return "Cisco FMC"
        if "firepower" in mod_l or "secure firewall" in mod_l or re.search(r"\bftd\b", mod_l):
            return "Cisco FTD"
        if re.search(r"\basa\b", mod_l):
            return "Cisco ASA"
        if (re.search(r"(?:^|[^0-9])1[67]\.", fw)
                or "ios-xe" in fw_l or "iosxe" in fw_l
                or any(tok in mod_l for tok in ("c9", "cat9", "9200", "9300", "9400", "9500", "3850", "3650", "isr4", "asr1"))):
            return "Cisco IOS-XE"
        return "Cisco IOS"
    if fam == "ftd":
        return "Cisco FTD"
    if fam == "fmc":
        return "Cisco FMC"
    if fam == "fortigate":
        return "FortiOS"
    if fam == "fortiweb":
        return "FortiWeb"
    if fam == "mikrotik":
        return "MikroTik RouterOS"
    if fam == "san":
        return "Brocade Fabric OS"
    if fam == "storage":
        if any(tok in mod_l for tok in ("d3610", "d2700", "encl", "chassis", "876133")):
            return "HPE Storage Enclosure"
        if "msa" in mod_l or any(tok in mod_l for tok in ("2040", "2050", "2060", "1060")) or not mod_l:
            if not mfr or mfr.lower() in ("hpe", "hp", "hewlett packard enterprise"):
                return "HPE MSA"
        if mfr.lower() in ("hpe", "hp", "hewlett packard enterprise"):
            return "HPE Storage"
        return f"{mfr or 'Storage'} Storage"
    if fam == "server":
        m = re.search(r"\bilo\s*([456])\b", fw, re.IGNORECASE)
        if m:
            return f"HPE iLO {m.group(1)}"
        if not mfr or mfr.lower() in ("hpe", "hp", "hewlett packard enterprise"):
            return "HPE iLO"
        return f"{mfr} BMC"
    if fam == "ruckus":
        return "Ruckus ZoneDirector"
    if fam == "unifi":
        return "UniFi OS"
    if fam == "ap":
        if "ubiquiti" in mfr.lower() or "unifi" in mfr.lower():
            return "UniFi AP"
        return f"{mfr or 'Wireless'} AP"
    if fam == "nvr":
        return f"{mfr or 'Generic'} NVR"
    if fam == "camera":
        return f"{mfr or 'Generic'} Camera"
    return None


def infer_device_platform(role=None, manufacturer=None, model=None, custom_fields=None):
    """Infer a canonical NetBox Platform name for network/infra devices from
    stored role, manufacturer, model, and firmware custom fields."""
    role_l = str(role or "").strip().lower()
    if not role_l:
        return None
    cf = custom_fields or {}
    raw_mfr = str(manufacturer or "").strip()
    mfr = "" if raw_mfr in ("", "-", "Unknown") else _MANUFACTURER_ALIASES.get(raw_mfr.lower(), raw_mfr)
    mfr_l = mfr.lower()
    mod = str(model or "").strip()
    mod_l = mod.lower()

    if role_l == "switch":
        if cf.get("san_switch_firmware") or "brocade" in mfr_l:
            return resolve_device_platform("san", firmware=cf.get("san_switch_firmware"), manufacturer=mfr or "Brocade", model=mod)
        if "cisco" in mfr_l or cf.get("cisco_firmware"):
            return resolve_device_platform("cisco", firmware=cf.get("cisco_firmware"), manufacturer="Cisco", model=mod)
        if "mikrotik" in mfr_l or "mikrotik" in mod_l:
            return resolve_device_platform("mikrotik", manufacturer="MikroTik", model=mod)
        if "hikvision" in mfr_l or "hikvision" in mod_l or mod_l.startswith("ds-3e"):
            return "Hikvision Switch"
        if "uniview" in mfr_l or "unv-" in mod_l:
            return "Uniview Switch"
        if "aruba" in mfr_l or "aruba" in mod_l:
            return "ArubaOS"
        if mfr_l in ("hpe", "hp", "hewlett packard enterprise"):
            return "HPE Switch"
        if "linksys" in mod_l or "linksys" in mfr_l:
            return "Linksys Switch"
        if "utepo" in mod_l or "utepo" in mfr_l:
            return "Utepo Switch"
        return f"{mfr} Switch" if mfr else None
    if role_l == "san switch":
        return resolve_device_platform("san", firmware=cf.get("san_switch_firmware"), manufacturer=mfr or "Brocade", model=mod)
    if role_l == "firewall":
        if "fortinet" in mfr_l or cf.get("fortigate_firmware") or "fortigate" in mod_l or mod_l.startswith("fg-"):
            return resolve_device_platform("fortigate", manufacturer="Fortinet", model=mod)
        if "cisco" in mfr_l or cf.get("ftd_firmware") or cf.get("fmc_firmware"):
            if cf.get("fmc_firmware") or "management center" in mod_l or re.search(r"\bfmc\b", mod_l):
                return resolve_device_platform("fmc", manufacturer="Cisco", model=mod)
            if cf.get("ftd_firmware"):
                return resolve_device_platform("ftd", manufacturer="Cisco", model=mod)
            return resolve_device_platform("cisco", manufacturer="Cisco", model=mod)
        if "palo alto" in mfr_l:
            return "PAN-OS"
        if "mikrotik" in mfr_l:
            return resolve_device_platform("mikrotik", manufacturer="MikroTik", model=mod)
        return None
    if role_l == "waf":
        if "fortinet" in mfr_l or "fortiweb" in mod_l or cf.get("fortiweb_firmware"):
            return resolve_device_platform("fortiweb", manufacturer="Fortinet", model=mod)
        return None
    if role_l == "router":
        if "mikrotik" in mfr_l or "mikrotik" in mod_l or "ccr" in mod_l:
            return resolve_device_platform("mikrotik", manufacturer="MikroTik", model=mod)
        if "cisco" in mfr_l or cf.get("cisco_firmware"):
            return resolve_device_platform("cisco", firmware=cf.get("cisco_firmware"), manufacturer="Cisco", model=mod)
        return None
    if role_l == "wireless controller":
        if "ruckus" in mfr_l or cf.get("wlc_firmware") or "zd" in mod_l:
            return resolve_device_platform("ruckus", firmware=cf.get("wlc_firmware"), manufacturer="Ruckus", model=mod)
        if "ubiquiti" in mfr_l or "unifi" in mfr_l or cf.get("unifi_version"):
            return resolve_device_platform("unifi", manufacturer="Ubiquiti", model=mod)
        return None
    if role_l == "access point":
        return resolve_device_platform("ap", firmware=cf.get("wap_firmware"), manufacturer=mfr or "Wireless", model=mod)
    if role_l == "nvr":
        return resolve_device_platform("nvr", firmware=cf.get("nvr_firmware"), manufacturer=mfr or "Generic", model=mod)
    if role_l == "storage":
        return resolve_device_platform("storage", firmware=cf.get("storage_firmware"), manufacturer=mfr or "HPE", model=mod)
    if role_l == "server":
        return resolve_device_platform(
            "server",
            firmware=cf.get("redfish_ilo_firmware") or cf.get("redfish_bios_version"),
            manufacturer=mfr or "HPE",
            model=mod,
        )
    return None

def get_or_create_role(name, color="9e9e9e"):
    key = name.lower()
    if key in _ROLE_CACHE:
        return _ROLE_CACHE[key]
    api = get_netbox()
    r = api.dcim.device_roles.get(name=name)
    if not r:
        r = api.dcim.device_roles.get(slug=slugify(name))
    if not r:
        r = api.dcim.device_roles.create(
            {"name": name, "slug": slugify(name), "color": color})
    _ROLE_CACHE[key] = r.id
    return r.id

_INVENTORY_ROLE_CACHE = {}
def get_or_create_inventory_role(name, color="9e9e9e"):
    """Inventory-item-role IDs are NOT portable between NetBox instances —
    unlike device roles, they can't safely be hardcoded, so resolve by name
    (creating the role if it doesn't exist yet) and cache the result."""
    if name in _INVENTORY_ROLE_CACHE:
        return _INVENTORY_ROLE_CACHE[name]
    api = get_netbox()
    r = api.dcim.inventory_item_roles.get(name=name)
    if not r:
        r = api.dcim.inventory_item_roles.get(slug=slugify(name))
    if not r:
        r = api.dcim.inventory_item_roles.create(
            {"name": name, "slug": slugify(name), "color": color})
    _INVENTORY_ROLE_CACHE[name] = r.id
    return r.id


_TENANCY_CACHE = {}


def reset_tenancy_caches():
    """Clear per-run Tenant, Location, and Contact caches."""
    _TENANCY_CACHE.clear()


def _tenancy_bucket(api, name):
    return _TENANCY_CACHE.setdefault((id(api), name), {})


def get_or_create_tenant(name, *, group_name=None, api=None):
    """Get-or-create a NetBox tenancy.Tenant (and optional TenantGroup)."""
    clean = (name or "").strip()[:100]
    if not clean:
        return None
    api = api or get_netbox()
    tenancy = getattr(api, "tenancy", None)
    tenants_ep = getattr(tenancy, "tenants", None) if tenancy else None
    if tenants_ep is None:
        return None

    cache = _tenancy_bucket(api, "tenants")
    key = (clean.lower(), (group_name or "").strip().lower())
    if key in cache:
        return cache[key]

    group_id = None
    groups_ep = getattr(tenancy, "tenant_groups", None)
    if group_name and groups_ep is not None:
        gclean = group_name.strip()[:100]
        gslug = _safe_slug(gclean)[:100]
        g = groups_ep.get(name=gclean) or groups_ep.get(slug=gslug)
        if not g:
            g = groups_ep.create({"name": gclean, "slug": gslug})
        group_id = g.id

    slug = _safe_slug(clean)[:100]
    existing = tenants_ep.get(name=clean) or tenants_ep.get(slug=slug)
    if existing:
        cache[key] = existing.id
        return existing.id
    payload = {"name": clean, "slug": slug, "description": "netbox-sync: AssetExplorer department"}
    if group_id:
        payload["group"] = group_id
    rec = tenants_ep.create(payload)
    cache[key] = rec.id
    return rec.id


def get_or_create_location(site_id, name, *, tenant_id=None, api=None):
    """Get-or-create a NetBox dcim.Location scoped to `site_id`, avoiding slug collisions."""
    clean = (name or "").strip()[:100]
    if not site_id or not clean:
        return None
    api = api or get_netbox()
    locs_ep = getattr(getattr(api, "dcim", None), "locations", None)
    if locs_ep is None:
        return None

    cache = _tenancy_bucket(api, "locations")
    key = (int(site_id), clean.lower())
    if key in cache:
        return cache[key]

    for loc in list(locs_ep.filter(site_id=site_id)):
        lname = str(getattr(loc, "name", "") or "").strip()
        cache[(int(site_id), lname.lower())] = loc.id
    if key in cache:
        return cache[key]

    base_slug = _safe_slug(clean)[:90] or "loc"
    for cand_slug in (base_slug, f"s{int(site_id)}-{base_slug}"[:100]):
        if locs_ep.get(slug=cand_slug):
            continue
        payload = {
            "site": int(site_id),
            "name": clean,
            "slug": cand_slug,
            "status": "active",
            "description": "netbox-sync: AssetExplorer location",
        }
        if tenant_id:
            payload["tenant"] = int(tenant_id)
        try:
            rec = locs_ep.create(payload)
            cache[key] = rec.id
            return rec.id
        except Exception:
            continue
    cache[key] = None
    return None


def ensure_device_contact(dev_id, name, *, role_name="Owner", email=None, phone=None, api=None):
    """Idempotently attach a tenancy.Contact to a Device via ContactAssignment."""
    clean = (name or "").strip()[:100]
    if not dev_id or not clean:
        return None
    api = api or get_netbox()
    tenancy = getattr(api, "tenancy", None)
    contacts_ep = getattr(tenancy, "contacts", None) if tenancy else None
    roles_ep = getattr(tenancy, "contact_roles", None) if tenancy else None
    assign_ep = getattr(tenancy, "contact_assignments", None) if tenancy else None
    if contacts_ep is None or roles_ep is None or assign_ep is None:
        return None

    rcache = _tenancy_bucket(api, "contact_roles")
    rclean = (role_name or "Owner").strip()[:100]
    rkey = rclean.lower()
    if rkey not in rcache:
        rslug = _safe_slug(rclean)[:100]
        r = roles_ep.get(name=rclean) or roles_ep.get(slug=rslug)
        if not r:
            r = roles_ep.create({"name": rclean, "slug": rslug})
        rcache[rkey] = r.id
    role_id = rcache[rkey]

    ccache = _tenancy_bucket(api, "contacts")
    ckey = clean.lower()
    if ckey not in ccache:
        c = (contacts_ep.get(email=email.strip()) if email else None) or contacts_ep.get(name=clean)
        if not c:
            payload = {"name": clean, "description": "netbox-sync: AssetExplorer user"}
            if email:
                payload["email"] = email.strip()[:254]
            if phone:
                payload["phone"] = phone.strip()[:50]
            c = contacts_ep.create(payload)
        else:
            upd = {}
            if email and not getattr(c, "email", None):
                upd["email"] = email.strip()[:254]
            if phone and not getattr(c, "phone", None):
                upd["phone"] = phone.strip()[:50]
            if upd:
                contacts_ep.update([{"id": c.id, **upd}])
        ccache[ckey] = c.id
    contact_id = ccache[ckey]

    for a in list(assign_ep.filter(object_type="dcim.device", object_id=dev_id)):
        cid = getattr(getattr(a, "contact", None), "id", None) or getattr(a, "contact", None)
        rid = getattr(getattr(a, "role", None), "id", None) or getattr(a, "role", None)
        if cid == contact_id and rid == role_id:
            return a.id
    return assign_ep.create({
        "object_type": "dcim.device",
        "object_id": dev_id,
        "contact": contact_id,
        "role": role_id,
        "priority": "primary",
    }).id

def get_or_create_site(name):
    key = name.lower()
    if key in _SITE_CACHE:
        return _SITE_CACHE[key]
    api = get_netbox()
    site_id = None
    existing = api.dcim.sites.get(name=name)
    if existing:
        site_id = existing.id
    else:
        # a site with a different name-casing but the same slug may already
        # exist (e.g. "Siteb" vs "SiteB") — reuse it instead of
        # failing the create on the unique slug
        by_slug = api.dcim.sites.get(slug=_safe_slug(name))
        if by_slug:
            site_id = by_slug.id
        else:
            site_id = api.dcim.sites.create(
                {"name": name, "slug": _safe_slug(name), "status": "active"}).id
    _SITE_CACHE[key] = site_id
    return site_id

def find_device(serial, role_name=None):
    """Search by serial only — custom field filters are unreliable in this NetBox."""
    if _invalid_serial(serial):
        return None
    api = get_netbox()
    results = list(api.dcim.devices.filter(serial=serial.strip()))
    if not results:
        return None
    if role_name:
        match = [d for d in results if d.role and d.role.name == role_name]
        return match[0] if match else None
    return results[0]

def _sanitize_dns_name(hostname):
    h = re.sub(r'[^a-z0-9.-]', '', (hostname or "").lower())[:63]
    return h or None


def normalize_mac(mac):
    """Normalize any valid unicast MAC into NetBox's canonical AA:BB:CC:DD:EE:FF
    format; returns None for empty, invalid, all-zero, or broadcast addresses."""
    s = re.sub(r'[^0-9a-fA-F]', '', str(mac or ''))
    if len(s) != 12:
        return None
    s = s.upper()
    if s in ("000000000000", "FFFFFFFFFFFF"):
        return None
    return ":".join(s[i:i + 2] for i in range(0, 12, 2))


def ensure_interface_mac(object_type, object_id, mac, description="",
                         iface_obj=None, api=None):
    """Create/reuse a native NetBox MACAddress for `object_type` (`dcim.interface`
    or `virtualization.vminterface`) and link it as `primary_mac_address`.
    No-op when the mocked API lacks `dcim.mac_addresses`."""
    norm = normalize_mac(mac)
    if not norm or not object_id:
        return None
    api = api or get_netbox()
    mac_ep = getattr(getattr(api, "dcim", None), "mac_addresses", None)
    if mac_ep is None:
        return None

    cur_pm = getattr(iface_obj, "primary_mac_address", None) if iface_obj else None
    if cur_pm is not None:
        cur_mac = normalize_mac(
            getattr(cur_pm, "mac_address", None) or getattr(cur_pm, "display", None))
        if cur_mac == norm:
            return getattr(cur_pm, "id", cur_pm)

    existing = [
        m for m in mac_ep.filter(assigned_object_id=object_id)
        if getattr(m, "assigned_object_type", None) in (None, object_type)
    ]
    mac_rec = next(
        (m for m in existing if normalize_mac(getattr(m, "mac_address", None)) == norm),
        None,
    )
    if mac_rec is None:
        for old in existing:
            if (getattr(old, "description", None) or "").startswith("netbox-sync:"):
                try:
                    old.delete()
                except Exception:
                    pass
        mac_rec = mac_ep.create({
            "mac_address": norm,
            "assigned_object_type": object_type,
            "assigned_object_id": object_id,
            "description": (description or "netbox-sync: MAC")[:200],
        })

    target_ep = (
        api.dcim.interfaces if object_type == "dcim.interface"
        else getattr(getattr(api, "virtualization", None), "interfaces", None)
    )
    if target_ep is not None:
        cur_pm_id = getattr(cur_pm, "id", cur_pm) if cur_pm is not None else None
        if cur_pm_id != mac_rec.id:
            try:
                target_ep.update([{"id": object_id, "primary_mac_address": mac_rec.id}])
            except Exception as exc:
                log("WARN", f"  primary_mac_address link failed for {object_type} id={object_id}: {exc}")
    return mac_rec.id

MGMT_IFACE_NAME = "mgmt"

def _get_or_create_mgmt_iface(api, dev_id):
    iface = api.dcim.interfaces.get(device_id=dev_id, name=MGMT_IFACE_NAME)
    if iface:
        return iface
    return api.dcim.interfaces.create({
        "device": dev_id, "name": MGMT_IFACE_NAME, "type": "virtual",
        "enabled": True, "mgmt_only": True,
        "description": "netbox-sync: management interface",
    })

def _is_usable_mgmt_ip(value):
    """False for placeholder/broadcast addresses some cameras/NVRs report."""
    import ipaddress
    try:
        addr = ipaddress.ip_address(str(value).split("/")[0])
    except ValueError:
        return False
    if addr.is_unspecified or addr.is_multicast or addr.is_loopback:
        return False
    if addr.version == 4 and int(str(addr).split(".")[-1]) in (0, 255):
        return False
    return True


def ensure_primary_ip(dev_id, ip, hostname=None, iface_name=None, mac=None):
    """Create/update the management IP in IPAM, assign it to the device's
    carrier interface, and set it as primary IPv4. NetBox REJECTS primary_ip4
    unless the IP is assigned to an interface on the same device. The carrier
    is iface_name when given (real SVI/subinterface), else the synthetic
    mgmt interface. Existing IPAM records are reused unchanged (any mask);
    an IP already assigned to ANOTHER device is left alone."""
    if not _is_usable_mgmt_ip(ip):
        log("DEBUG", f"  management IP {ip!r} is a placeholder/network "
                     f"address — skipping for device id={dev_id}")
        return None
    api = get_netbox()
    existing = list(api.ipam.ip_addresses.filter(address=str(ip)))
    if existing:
        # Prefer the global-table (non-VRF) record: an HA peer's shared copy of
        # the same IP lives in the 'HA' VRF and must not be mistaken for the
        # device's own mgmt address.
        global_recs = [r for r in existing
                       if getattr(r, "vrf", None) in (None, "")]
        ip_rec = (global_recs or existing)[0]
    else:
        payload = {
            # Store as a host route /32 (single IP). The BMC scan range
            # (e.g. 192.0.2.32/27) is only for *discovery*, not the
            # recorded address mask.
            "address": f"{ip}/32",
            "status": "active",
            "description": "netbox-sync: mgmt",
        }
        dns = _sanitize_dns_name(hostname)
        if dns:
            payload["dns_name"] = dns
        ip_rec = api.ipam.ip_addresses.create(payload)
    ip_id = ip_rec.id

    assigned_iface = getattr(ip_rec, "assigned_object_id", None)
    if getattr(ip_rec, "assigned_object_type", None) == "dcim.interface" \
            and assigned_iface:
        iface = api.dcim.interfaces.get(id=assigned_iface)
        iface_dev = None
        if iface is not None:
            d = getattr(iface, "device", None)
            iface_dev = getattr(d, "id", None) if d is not None \
                        else getattr(iface, "device_id", None)
        if iface_dev != dev_id:
            # Cameras: identity is the serial, IP is a reassignable attribute.
            # When a camera is replaced (same IP, new serial), move the IP to
            # the new camera's interface. The old camera is no longer on the
            # NVR, so it should not retain the IP.
            target_dev = api.dcim.devices.get(id=dev_id)
            is_camera = (target_dev and getattr(target_dev, "role", None) and
                         getattr(target_dev.role, "name", "") == "Camera")
            if is_camera:
                log("INFO", f"  primary IPv4 {ip} moved from device "
                            f"id={iface_dev} to camera id={dev_id} "
                            f"(camera replaced, serial is identity)")
                # 1. Clear the old camera's primary_ip4 (NetBox rejects reassignment
                #    while the IP is the old device's primary)
                old_dev = api.dcim.devices.get(id=iface_dev)
                if old_dev and getattr(old_dev, "primary_ip4", None):
                    api.dcim.devices.update([{"id": iface_dev, "primary_ip4": None}])
                # 2. Clear the IP's assignment to the old interface
                api.ipam.ip_addresses.update([{
                    "id": ip_id,
                    "assigned_object_type": None,
                    "assigned_object_id": None,
                }])
                # 3. Assign to the new camera's interface
                iface = None
                if iface_name:
                    iface = api.dcim.interfaces.get(device_id=dev_id, name=iface_name)
                    if iface is None:
                        log("WARN", f"  carrier interface {iface_name} not found on "
                                    f"device id={dev_id} — using synthetic mgmt")
                if iface is None:
                    iface = _get_or_create_mgmt_iface(api, dev_id)
                api.ipam.ip_addresses.update([{
                    "id": ip_id,
                    "assigned_object_type": "dcim.interface",
                    "assigned_object_id": iface.id,
                }])
            else:
                log("WARN", f"  primary IPv4 {ip} is assigned to another device — "
                            f"leaving device id={dev_id} unchanged")
                return ip_id
    else:
        iface = None
        if iface_name:
            iface = api.dcim.interfaces.get(device_id=dev_id, name=iface_name)
            if iface is None:
                log("WARN", f"  carrier interface {iface_name} not found on "
                            f"device id={dev_id} — using synthetic mgmt")
        if iface is None:
            iface = _get_or_create_mgmt_iface(api, dev_id)
        api.ipam.ip_addresses.update([{
            "id": ip_id,
            "assigned_object_type": "dcim.interface",
            "assigned_object_id": iface.id,
        }])

    dev = api.dcim.devices.get(id=dev_id)
    old_primary = getattr(dev, "primary_ip4", None) if dev else None
    current = getattr(old_primary, "id", None)
    if current != ip_id:
        api.dcim.devices.update([{"id": dev_id, "primary_ip4": ip_id}])
        # Only log a real, applied change: some devices (cameras with a
        # placeholder IP) reject/ignore the assignment and would otherwise
        # produce the same "change" on every nightly run.
        try:
            fresh = api.dcim.devices.get(id=dev_id)
            applied = getattr(getattr(fresh, "primary_ip4", None), "address", None)
        except Exception:
            applied = None
        before_text = str(getattr(old_primary, "address", "") or "")
        if applied and str(applied).split("/")[0] == str(ip).split("/")[0] \
                and str(applied) != before_text:
            change_log.record(
                "ip", "changed",
                (getattr(dev, "name", None) or f"device-{dev_id}"),
                device_id=dev_id,
                object_desc=f"management IP {ip}",
                before=before_text,
                after=str(applied),
                details={"ip_id": ip_id})
    if mac and iface is not None:
        try:
            ensure_interface_mac(
                "dcim.interface", iface.id, mac,
                description=f"netbox-sync: {getattr(iface, 'name', MGMT_IFACE_NAME)}",
                iface_obj=iface, api=api)
        except Exception as exc:
            log("DEBUG", f"  MAC sync skipped for dev id={dev_id}: {exc}")
    return ip_id


def _get_or_create_ha_vrf(api):
    """The 'HA' VRF holds shared HA management addresses: NetBox enforces
    unique IPs per table, so a passive node's copy of the mgmt IP lives in
    this separate namespace (same IP string, role 'vrrp')."""
    vrf = api.ipam.vrfs.get(name="HA")
    if vrf is None:
        vrf = api.ipam.vrfs.create({
            "name": "HA", "rd": "65000:1",
            "description": "netbox-sync: shared HA mgmt addresses"})
    return vrf.id


def ensure_shared_primary_ip(dev_id, ip, hostname=None, mac=None):
    """HA variant of ensure_primary_ip: give a passive node the SAME mgmt IP
    the primary holds. NetBox won't let one address live on two devices and
    rejects a duplicate in the global table, so the passive node's copy goes
    in the 'HA' VRF (separate namespace) with role 'vrrp', assigned to its own
    mgmt interface and set as its primary. Both nodes show the same mgmt IP."""
    api = get_netbox()
    bare = str(ip).split("/")[0]
    vrf_id = _get_or_create_ha_vrf(api)
    # this node's own HA copy of the address (in the HA VRF, assigned to it)
    mine = None
    iface_obj = None
    for a in api.ipam.ip_addresses.filter(address=bare, vrf_id=vrf_id):
        ao = getattr(a, "assigned_object_id", None)
        if getattr(a, "assigned_object_type", None) == "dcim.interface" and ao:
            iface = api.dcim.interfaces.get(id=ao)
            d = getattr(iface, "device", None) if iface else None
            if (getattr(d, "id", None) if d else getattr(iface, "device_id", None)) == dev_id:
                mine = a
                iface_obj = iface
                break
    if mine is None:
        iface_obj = _get_or_create_mgmt_iface(api, dev_id)
        payload = {"address": f"{bare}/32",   # host route — scan range is discovery-only
                   "status": "active", "role": "vrrp", "vrf": vrf_id,
                   "description": "netbox-sync: ha shared mgmt IP",
                   "assigned_object_type": "dcim.interface",
                   "assigned_object_id": iface_obj.id}
        dns = _sanitize_dns_name(hostname)
        if dns:
            payload["dns_name"] = dns
        mine = api.ipam.ip_addresses.create(payload)
    dev = api.dcim.devices.get(id=dev_id)
    current = getattr(getattr(dev, "primary_ip4", None), "id", None) if dev else None
    if current != mine.id:
        api.dcim.devices.update([{"id": dev_id, "primary_ip4": mine.id}])
    if mac and iface_obj is not None:
        try:
            ensure_interface_mac(
                "dcim.interface", iface_obj.id, mac,
                description=f"netbox-sync: {getattr(iface_obj, 'name', MGMT_IFACE_NAME)}",
                iface_obj=iface_obj, api=api)
        except Exception as exc:
            log("DEBUG", f"  shared MAC sync skipped for dev id={dev_id}: {exc}")
    return mine.id

# ── device ensure / mark offline ─────────────────────────────────────────────
def _device_name(probe, prefix="server"):
    hn = probe.get("hostname") or f"{prefix}-{probe['ip'].replace('.', '-')}"
    return hn.strip()[:64]


def _successful_reconciliation_fields(device, discovered_fields):
    """Preserve collector fields and clear durable misses on every normal hit."""
    current = getattr(device, "custom_fields", None) or {} if device else {}
    return {**current, **discovered_fields, "scan_misses": 0}


def _ensure_device(*, probe, manufacturer, role_name, role_color="9e9e9e",
                   cf, model_map=None, prefix, name=None, serial=None,
                   site_ip=None, site_host=None, adopt_any_role=False,
                   name_exclude_cf=None, name_any_role=False,
                   extra_find=None, blank_serial_find=None,
                   create_serial_empty_string=False, log_label=None,
                   default_model=None, platform_name=None):
    """Generic device ensure shared by every single-device family.

    Flow: serial match (role-scoped, or any-role when adopt_any_role so an
    AE-created record is adopted instead of duplicated) -> optional extra_find
    hook (e.g. UniFi's cf_unifi_ip) -> name+site(+role) fallback (optionally
    excluding devices carrying name_exclude_cf) -> optional blank_serial_find
    hook (server's tertiary BMC-IP lookup, only when the serial is blank) ->
    create. Returns the device id.

    Families with genuinely different identity (AP MAC, camera name
    disambiguation) keep their own functions; HA/stack wrappers call this per
    node."""
    serial = (serial if serial is not None
              else (probe.get("serial") or "").strip())
    label = log_label or prefix.capitalize()
    mfr_id = get_or_create_manufacturer(manufacturer)
    role_id = get_or_create_role(role_name, role_color)
    site_name = resolve_site(
        site_host if site_host is not None else (probe.get("hostname") or ""),
        site_ip if site_ip is not None else probe["ip"])
    site_id = get_or_create_site(site_name)
    dtype_id = get_or_create_device_type(probe.get("model") or default_model,
                                         mfr_id, model_map)
    platform_id = get_or_create_platform(platform_name, manufacturer_id=mfr_id) if platform_name else None
    name = name or _device_name(probe, prefix=prefix)
    api = get_netbox()
    dev = None
    if not _invalid_serial(serial):
        dev = find_device(serial, role_name=None if adopt_any_role else role_name)
    if dev is None and extra_find is not None:
        dev = extra_find(api, role_id)
    adopted = False
    if dev is not None and adopt_any_role:
        adopted = not getattr(getattr(dev, "role", None), "name", None) == role_name
    if dev is None:
        kwargs = {"name": name, "site_id": site_id}
        if not name_any_role:
            kwargs["role_id"] = role_id
        cands = list(api.dcim.devices.filter(**kwargs))
        if name_exclude_cf:
            cands = [c for c in cands
                     if not (c.custom_fields or {}).get(name_exclude_cf)]
        dev = cands[0] if cands else None
        if dev:
            adopted = adopt_any_role and not getattr(getattr(dev, "role", None), "name", None) == role_name
            log("INFO", f"  Found {prefix} by name+site: {name} (id={dev.id})")
    if dev is None and _invalid_serial(serial) and blank_serial_find is not None:
        dev = blank_serial_find(api, role_id, name)
        adopted = dev is not None and getattr(
            getattr(dev, "role", None), "name", None) != role_name
    payload = {"name": name, "status": "active", "site": site_id,
               "device_type": dtype_id, "role": role_id,
               "custom_fields": _successful_reconciliation_fields(dev, cf)}
    if platform_id is not None:
        payload["platform"] = platform_id
    if not _invalid_serial(serial):
        payload["serial"] = serial
    elif create_serial_empty_string:
        payload["serial"] = ""
    if dev:
        if adopted:
            from netbox_sync.report import get_reporter
            get_reporter().record_adoption(dev.id)
        devices = _device_endpoint(api)
        try:
            devices.update([{"id": dev.id, **payload}], current=dev)
        except Exception as e:
            # A device being moved to another site may still carry its old
            # rack/U position, and NetBox validates the OLD rack against the
            # NEW site in the same PATCH ("Rack X does not belong to site Y").
            # Retry once with rack/position/face cleared; the operator then
            # re-racks the device in the new site.
            if "does not belong to site" not in str(e):
                raise
            devices.update([{"id": dev.id, **payload,
                             "rack": None, "position": None,
                             "face": None}], current=dev)
            log("INFO", f"  {label} {name} moved to site {site_name} — "
                        f"cleared stale rack/position")
        log("INFO", f"  {label} updated: {name} (id={dev.id})")
        return dev.id
    new = api.dcim.devices.create(payload)
    log("INFO", f"  {label} created: {name} (id={new.id})")
    return new.id

def ensure_server_device(probe):
    # Blank-serial tertiary: the iLO IP and hostname are the only stable
    # identities such a box has — match them across ALL sites so a site-map
    # or hostname drift can never spawn a duplicate.
    def _blank_serial_find(api, role_id, name):
        servers = [d for d in api.dcim.devices.filter(role_id=role_id)
                   if not (d.custom_fields or {}).get("storage_ip")]
        dev = next((d for d in servers
                    if str((d.custom_fields or {}).get("bmc_ip") or "")
                       .split("/")[0].strip() == probe["ip"]), None)
        if dev:
            log("INFO", f"  Found server by BMC IP {probe['ip']}: "
                        f"{dev.name} (id={dev.id})")
            return dev
        named = [d for d in servers if d.name == name]
        if len(named) == 1:
            log("INFO", f"  Found server by name+role: {name} (id={named[0].id})")
            return named[0]
        return None

    mfr_name = probe.get("manufacturer") or "HPE"
    return _ensure_device(
        probe=probe,
        manufacturer=mfr_name,
        role_name=SERVER_ROLE,                 # default role color
        model_map=SERVER_MODEL_MAP, prefix="server", log_label="Server",
        name_exclude_cf="storage_ip",          # a same-named storage isn't a server
        blank_serial_find=_blank_serial_find,
        create_serial_empty_string=True,       # server create sends serial:""
        platform_name=resolve_device_platform(
            "server", firmware=probe.get("firmware") or probe.get("ilo_firmware"),
            manufacturer=mfr_name, model=probe.get("model")),
        cf={"bmc_ip": probe["ip"], "redfish_enabled": True})

def ensure_storage_device(probe):
    mfr_name = probe.get("manufacturer") or DEFAULT_MFR
    return _ensure_device(
        probe=probe,
        manufacturer=mfr_name,
        role_name=STORAGE_ROLE, role_color="2196f3",
        model_map=STORAGE_MODEL_MAP, prefix="storage", log_label="Storage",
        name_exclude_cf="bmc_ip",   # a same-named server isn't storage
        platform_name=resolve_device_platform(
            "storage", firmware=probe.get("firmware"),
            manufacturer=mfr_name, model=probe.get("model")),
        cf={"storage_ip": probe["ip"], "storage_enabled": True,
            "storage_health": probe.get("health"),
            "storage_firmware": probe.get("firmware"),
            "storage_model": probe.get("model")})

def ensure_san_switch_device(probe):
    mfr_name = probe.get("manufacturer") or "Brocade"
    return _ensure_device(
        probe=probe,
        manufacturer=mfr_name,
        role_name=SWITCH_ROLE, role_color="f44336",
        model_map=SWITCH_MODEL_MAP, prefix="san", log_label="SAN switch",
        platform_name=resolve_device_platform(
            "san", firmware=probe.get("firmware"),
            manufacturer=mfr_name, model=probe.get("model")),
        cf={"san_switch_ip": probe["ip"], "san_switch_enabled": True,
            "san_switch_wwn": probe.get("wwn"),
            "san_switch_firmware": probe.get("firmware"),
            "san_switch_model": probe.get("model")})

def _ensure_cisco_node(probe, stack_role=None, stack_members=None,
                       stack_peer=None):
    """Ensure ONE Cisco switch/stack-member device. Identity = serial, matched
    regardless of role (adopts AE-created records). stack_* set only for
    stack members."""
    cf = {"cisco_ip": probe["ip"], "cisco_enabled": True,
          "cisco_firmware": probe.get("firmware"),
          "cisco_model": probe.get("model")}
    if stack_role:    cf["cisco_stack_role"] = stack_role
    if stack_members: cf["cisco_stack_members"] = stack_members
    if stack_peer:    cf["cisco_stack_peer"] = stack_peer
    mfr_name = probe.get("manufacturer") or "Cisco"
    return _ensure_device(
        probe=probe,
        manufacturer=mfr_name,
        role_name=CISCO_ROLE, role_color="009688",
        model_map=CISCO_MODEL_MAP, prefix="cisco", log_label="Cisco switch",
        adopt_any_role=True,
        platform_name=resolve_device_platform(
            "cisco", firmware=probe.get("firmware"),
            manufacturer=mfr_name, model=probe.get("model")),
        cf=cf)


def ensure_cisco_virtual_chassis(vc_name, member_rows, master_dev_id, site_name=None):
    """Group Cisco stack member devices into a native NetBox VirtualChassis,
    assigning `vc_position` per switch number and setting `master` to the
    active switch. No-op when `dcim.virtual_chassis` is absent (unit fakes)."""
    if not vc_name or not member_rows or not master_dev_id:
        return None
    api = get_netbox()
    vc_ep = getattr(getattr(api, "dcim", None), "virtual_chassis", None)
    if vc_ep is None:
        return None
    vc_name = str(vc_name).strip()[:64]
    domain = (site_name or "").strip()[:30]
    desc = f"netbox-sync: Cisco stack ({vc_name})"[:200]

    vc = vc_ep.get(name=vc_name)
    if vc is None:
        target_ids = [dev_id for dev_id, _ in member_rows]
        for dev_id in target_ids:
            dev_rec = api.dcim.devices.get(id=dev_id)
            cur_vc = getattr(dev_rec, "virtual_chassis", None) if dev_rec else None
            if cur_vc is not None:
                vc_id = getattr(cur_vc, "id", cur_vc)
                vc = vc_ep.get(id=vc_id)
                if vc is not None:
                    break
    if vc is None:
        payload = {"name": vc_name, "description": desc}
        if domain:
            payload["domain"] = domain
        vc = vc_ep.create(payload)
    vc_id = vc.id

    target_by_id = {dev_id: pos for dev_id, pos in member_rows}
    cur_members = list(api.dcim.devices.filter(virtual_chassis_id=vc_id))
    cur_master = getattr(vc, "master", None)
    cur_master_id = getattr(cur_master, "id", cur_master) if cur_master is not None else None
    if cur_master_id is not None and cur_master_id not in target_by_id:
        vc_ep.update([{"id": vc_id, "master": None}])
        cur_master_id = None

    devices_ep = _device_endpoint(api)
    clear_updates = []
    for cm in cur_members:
        want_pos = target_by_id.get(cm.id)
        cur_pos = getattr(cm, "vc_position", None)
        if want_pos is None:
            clear_updates.append({"id": cm.id, "virtual_chassis": None, "vc_position": None})
        elif cur_pos is not None and cur_pos != want_pos:
            # Clear conflicting vc_position first so member renumbering never
            # trips dcim_device_unique_virtual_chassis_vc_position.
            clear_updates.append({"id": cm.id, "vc_position": None})
    if clear_updates:
        devices_ep.update(clear_updates, report=False)

    assign_updates = []
    for dev_id, pos in member_rows:
        assign_updates.append({"id": dev_id, "virtual_chassis": vc_id, "vc_position": pos})
    if assign_updates:
        devices_ep.update(assign_updates, report=False)

    vc_patch = {}
    if getattr(vc, "name", None) != vc_name:
        vc_patch["name"] = vc_name
    if domain and (getattr(vc, "domain", None) or "") != domain:
        vc_patch["domain"] = domain
    if (getattr(vc, "description", None) or "") != desc:
        vc_patch["description"] = desc
    if cur_master_id != master_dev_id:
        vc_patch["master"] = master_dev_id
    if vc_patch:
        vc_ep.update([{"id": vc_id, **vc_patch}])
    return vc_id


def ensure_cisco_device(probe, stack=None):
    """Ensure NetBox devices for a Cisco switch. Single unit -> one device.
    A stack -> ONE device PER MEMBER, each with its own chassis serial, all
    sharing the same mgmt IP (standby via the 'HA' VRF, role vrrp), grouped into
    a native NetBox VirtualChassis. Returns the ACTIVE member's device id
    (interfaces/VLANs/cables attach there)."""
    members = [m for m in (stack or []) if m.get("serial")]
    if len(members) < 2:
        return _ensure_cisco_node(probe)

    active = next((m for m in members if m["role"] == "Active"), members[0])
    n = len(members)
    active_id = None
    member_rows = []
    for m in members:
        is_active = (m["serial"] == active["serial"])
        peer = active if not is_active else \
            next((x for x in members if x["serial"] != active["serial"]), None)
        node_probe = dict(probe)
        node_probe["serial"] = m["serial"]
        if not is_active:
            base = probe.get("hostname") or f"cisco-{probe['ip'].replace('.', '-')}"
            node_probe["hostname"] = f"{base}-M{m['member']}"
        dev_id = _ensure_cisco_node(
            node_probe,
            stack_role="active" if is_active else "standby",
            stack_members=n,
            stack_peer=(f"{peer.get('hostname') or 'M' + str(peer['member'])} "
                        f"({peer['serial']})" if peer else None))
        member_rows.append((dev_id, int(m["member"])))
        if is_active:
            ensure_primary_ip(dev_id, probe["ip"], node_probe.get("hostname"))
            active_id = dev_id
        else:
            ensure_shared_primary_ip(dev_id, probe["ip"], node_probe.get("hostname"))
    if active_id and member_rows:
        try:
            site_name = resolve_site(probe.get("hostname") or "", probe["ip"])
            vc_name = probe.get("hostname") or f"cisco-{probe['ip'].replace('.', '-')}"
            ensure_cisco_virtual_chassis(vc_name, member_rows, active_id, site_name=site_name)
        except Exception as e:
            log("WARN", f"  VirtualChassis sync failed for {probe.get('hostname') or probe['ip']}: {e}")
    return active_id

def _ensure_fortigate_node(probe, ha_role=None, ha_group=None, ha_mode=None,
                           ha_peer=None):
    """Ensure ONE FortiGate unit device. Identity = serial (FG...), matched
    regardless of role (adopts AE-created records, no dupes). ha_* set only
    for cluster members."""
    cf = {"fortigate_ip": probe["ip"], "fortigate_enabled": True,
          "fortigate_firmware": probe.get("firmware"),
          "fortigate_model": probe.get("model")}
    if ha_role:   cf["fortigate_ha_role"] = ha_role
    if ha_group:  cf["fortigate_ha_group"] = ha_group
    if ha_mode:   cf["fortigate_ha_mode"] = ha_mode
    if ha_peer:   cf["fortigate_ha_peer"] = ha_peer
    return _ensure_device(
        probe=probe,
        manufacturer=probe.get("manufacturer") or "Fortinet",
        role_name=FORTIGATE_ROLE, role_color="c62828",
        model_map=FORTIGATE_MODEL_MAP, prefix="fortigate", log_label="FortiGate",
        adopt_any_role=True,
        platform_name=resolve_device_platform("fortigate", manufacturer="Fortinet"),
        cf=cf)


def ensure_fortigate_device(probe, ha=None):
    """Ensure NetBox devices for a FortiGate. Standalone -> one device. An HA
    cluster -> TWO devices (one per unit), each with its own serial, BOTH
    sharing the same management IP (secondary via the 'HA' VRF, role vrrp).
    Returns the primary unit's device id (interfaces/VLANs/NAT attach there)."""
    ha = ha or {}
    units = [u for u in (ha.get("units") or []) if u.get("serial")]
    if not (ha.get("clustered") and len(units) >= 2):
        # standalone -> single device, normal primary IP (done by caller)
        return _ensure_fortigate_node(probe)

    primary_serial = (ha.get("primary_serial") or "").strip()
    primary = next((u for u in units if u["serial"] == primary_serial), None) \
        or next((u for u in units if u.get("is_primary")), units[0])
    group, mode = ha.get("group_name"), ha.get("mode")
    primary_id = None
    for u in units:
        is_primary = (u["serial"] == primary["serial"])
        peer = primary if not is_primary else \
            next((x for x in units if x["serial"] != primary["serial"]), None)
        node_probe = dict(probe)
        node_probe["serial"] = u["serial"]
        if u.get("hostname"):
            node_probe["hostname"] = u["hostname"]
        dev_id = _ensure_fortigate_node(
            node_probe,
            ha_role="primary" if is_primary else "secondary",
            ha_group=group, ha_mode=mode,
            ha_peer=(f"{peer['hostname'] or peer['serial']} ({peer['serial']})"
                     if peer else None))
        if is_primary:
            ensure_primary_ip(dev_id, probe["ip"], node_probe.get("hostname"))
            primary_id = dev_id
        else:
            ensure_shared_primary_ip(dev_id, probe["ip"], node_probe.get("hostname"))
    return primary_id

def _status_value(status):
    """Normalize a device status to its bare value.

    pynetbox returns choice fields (like `status`) as a Record object whose
    str() is the label ('Offline') and whose `.value` is 'offline'. Comparing
    the Record directly to the string 'offline' is always True, which made
    _mark_offline log a fresh 'offline' row on every run for a device that was
    already offline.
    """
    if status is None:
        return None
    value = getattr(status, "value", None)
    if value is not None:
        return str(value)
    return str(status).strip().lower()


def _mark_offline(dev_id, dev_name, cf_key, label):
    try:
        api = get_netbox()
        previous = None
        try:
            rec = api.dcim.devices.get(id=dev_id)
            previous = getattr(rec, "status", None)
        except Exception:
            pass
        _device_endpoint(api).update([{
            "id": dev_id, "status": "offline",
            "custom_fields": {cf_key: False},
        }])
        from netbox_sync.report import get_reporter
        get_reporter().record_device_outcome("offline", dev_id)
        if _status_value(previous) != "offline":
            change_log.record("status", "offline", dev_name, device_id=dev_id,
                              object_desc=f"{label} offline",
                              after="offline",
                              details={"family": label})
            try:
                from netbox_sync.ops_tracking import record_device_offlined
                record_device_offlined(dev_id, label=label, api=api)
            except Exception:
                pass
        log("WARN", f"  {label} marked offline: {dev_name} (id={dev_id})")
    except Exception as e:
        log("ERROR", f"  Could not mark {label} offline {dev_name}: {e}")


def mark_server_offline(dev_id, dev_name):
    return _mark_offline(dev_id, dev_name, "redfish_enabled", "Server")


def mark_storage_offline(dev_id, dev_name):
    return _mark_offline(dev_id, dev_name, "storage_enabled", "Storage")


def mark_san_offline(dev_id, dev_name):
    return _mark_offline(dev_id, dev_name, "san_switch_enabled", "SAN switch")


def mark_cisco_offline(dev_id, dev_name):
    return _mark_offline(dev_id, dev_name, "cisco_enabled", "Cisco switch")


def mark_fortigate_offline(dev_id, dev_name):
    return _mark_offline(dev_id, dev_name, "fortigate_enabled", "FortiGate")


def _ensure_fortiweb_node(probe, extra, ha_role=None, ha_group=None,
                          ha_peer=None):
    """Ensure ONE FortiWeb node device. Identity = serial (FV-...), matched
    regardless of role (so an AE-created device is adopted, not duplicated).
    ha_role/ha_group/ha_peer are set only for cluster members."""
    from netbox_sync.config import FORTIWEB_ROLE
    extra = extra or {}
    cf = {"fortiweb_ip": probe["ip"], "fortiweb_enabled": True,
          "fortiweb_model": probe.get("model"),
          "fortiweb_firmware": probe.get("firmware"),
          "fortiweb_mode": extra.get("op_mode"),
          "fortiweb_ha": extra.get("ha_status"),
          "fortiweb_port_count": extra.get("port_count")}
    if ha_role:
        cf["fortiweb_ha_role"] = ha_role
    if ha_group:
        cf["fortiweb_ha_group"] = ha_group
    if ha_peer:
        cf["fortiweb_ha_peer"] = ha_peer
    return _ensure_device(
        probe=probe,
        manufacturer=probe.get("manufacturer") or "Fortinet",
        role_name=FORTIWEB_ROLE, role_color="c62828",
        model_map=None, prefix="fortiweb", log_label="FortiWeb",
        default_model="FortiWeb",
        adopt_any_role=True,
        platform_name=resolve_device_platform("fortiweb", manufacturer="Fortinet"),
        cf=cf)


def ensure_fortiweb_device(probe, extra=None):
    """Ensure NetBox devices for a FortiWeb WAF. A Standalone box -> one
    device. An HA pair -> TWO devices (one per node), each with its own
    serial, BOTH sharing the same management IP (the passive node gets the
    address as a role='vrrp' record). Returns the primary node's device id."""
    extra = extra or {}
    members = [m for m in (extra.get("ha_members") or []) if m.get("serial")]
    probed_serial = (probe.get("serial") or "").strip()

    if len(members) < 2:
        # Standalone (or no cluster data) -> single device, normal primary IP.
        dev_id = _ensure_fortiweb_node(probe, extra)
        return dev_id

    # HA pair: identify the primary (role==primary, else the probed serial).
    primary = next((m for m in members if m["role"] == "primary"), None) \
        or next((m for m in members if m["serial"] == probed_serial), members[0])
    ha_group = extra.get("ha_group")
    primary_id = None
    for m in members:
        is_primary = (m["serial"] == primary["serial"])
        peer = primary if not is_primary else \
            next((x for x in members if x["serial"] != primary["serial"]), None)
        node_probe = dict(probe)
        node_probe["serial"] = m["serial"]
        # hostname: member's own, else primary-hostname + suffix for the peer
        if m.get("hostname"):
            node_probe["hostname"] = m["hostname"]
        elif is_primary:
            node_probe["hostname"] = probe.get("hostname")
        else:
            base = probe.get("hostname") or f"fortiweb-{probe['ip'].replace('.', '-')}"
            node_probe["hostname"] = f"{base}-HA2"
        node_extra = dict(extra)
        dev_id = _ensure_fortiweb_node(
            node_probe, node_extra,
            ha_role="primary" if is_primary else "secondary",
            ha_group=ha_group,
            ha_peer=(f"{peer['hostname'] or peer['serial']} ({peer['serial']})"
                     if peer else None))
        # shared mgmt IP: primary owns it (normal), secondary gets a vrrp copy
        if is_primary:
            ensure_primary_ip(dev_id, probe["ip"], node_probe.get("hostname"))
            primary_id = dev_id
        else:
            ensure_shared_primary_ip(dev_id, probe["ip"],
                                     node_probe.get("hostname"))
    return primary_id


def mark_fortiweb_offline(dev_id, dev_name):
    return _mark_offline(dev_id, dev_name, "fortiweb_enabled", "FortiWeb")


def ensure_mikrotik_device(probe, extra=None):
    """Ensure NetBox device for a MikroTik RouterOS router or switch."""
    from netbox_sync.config import MIKROTIK_ROLE
    return _ensure_device(
        probe=probe,
        manufacturer=probe.get("manufacturer") or "MikroTik",
        role_name=MIKROTIK_ROLE, role_color="1565c0",
        model_map=None, prefix="mikrotik", log_label="MikroTik",
        default_model="MikroTik RouterOS",
        adopt_any_role=True,
        platform_name=resolve_device_platform("mikrotik", manufacturer="MikroTik"),
        cf={
            "mikrotik_ip": probe["ip"],
            "mikrotik_enabled": True,
            "mikrotik_model": probe.get("model"),
            "mikrotik_firmware": probe.get("firmware"),
        },
    )


def mark_mikrotik_offline(dev_id, dev_name):
    return _mark_offline(dev_id, dev_name, "mikrotik_enabled", "MikroTik")


def ensure_ftd_device(ftd, fmc_ip=None):
    """Ensure the NetBox device for a Cisco FTD (discovered via FMC). Identity
    = chassis serial (metadata.deviceSerialNumber), matched regardless of role
    (adopts AE-created records). Each FTD has its own distinct mgmt IP, so no
    shared-IP/VRF handling is needed."""
    from netbox_sync.config import FTD_ROLE
    serial = (ftd.get("serial") or "").strip()
    mgmt_ip = (ftd.get("mgmt_ip") or "").strip()
    name = (ftd.get("name")
            or (f"ftd-{mgmt_ip.replace('.', '-')}" if mgmt_ip
                else f"ftd-{serial}"))[:64]
    return _ensure_device(
        probe={"model": ftd.get("model"), "ip": mgmt_ip},
        manufacturer="Cisco",
        role_name=FTD_ROLE, role_color="009688",
        model_map=None, prefix="ftd", log_label="FTD",
        name=name, serial=serial,
        site_ip=mgmt_ip, site_host=ftd.get("name") or "",
        adopt_any_role=True,
        # AE or HA failovers may hold the same FTD under a different serial —
        # adopt/reconcile by name+site so the record is never duplicated.
        name_any_role=True,
        default_model="Cisco FTD",
        platform_name=resolve_device_platform("ftd", manufacturer="Cisco"),
        cf={"ftd_ip": mgmt_ip, "ftd_enabled": True,
            "ftd_model": ftd.get("model"),
            "ftd_firmware": ftd.get("sw_version"),
            "ftd_health": ftd.get("health"),
            "ftd_mode": ftd.get("mode"),
            "ftd_group": ftd.get("group"),
            "ftd_fmc": fmc_ip})


def _ensure_fmc_custom_field(api):
    extras = getattr(api, "extras", None)
    cf_ep = getattr(extras, "custom_fields", None) if extras is not None else None
    if cf_ep is None:
        return
    try:
        existing = cf_ep.get(name="fmc_firmware")
        if existing is None:
            cf_ep.create({
                "name": "fmc_firmware",
                "label": "FMC software version",
                "type": "text",
                "object_types": ["dcim.device", "virtualization.virtualmachine"],
                "ui_visible": "if-set",
                "description": "netbox-sync: managed field",
            })
        else:
            otypes = list(getattr(existing, "object_types", None) or [])
            if otypes and ("dcim.device" not in otypes or "virtualization.virtualmachine" not in otypes):
                merged = sorted(set(otypes) | {"dcim.device", "virtualization.virtualmachine"})
                cf_ep.update([{"id": existing.id, "object_types": merged}])
    except Exception as e:
        log("WARN", f"  fmc_firmware custom field check failed: {e}")


def ensure_fmc_record(fmc_ip, fmc_info):
    """Persist collected FMC software version onto its existing VM or Device."""
    version = str((fmc_info or {}).get("version") or "").strip()
    if not version:
        return None
    bare_ip = str(fmc_ip or "").split("/")[0].strip()
    api = get_netbox()
    _ensure_fmc_custom_field(api)
    ipam_ep = getattr(getattr(api, "ipam", None), "ip_addresses", None)
    vm_ep = getattr(getattr(api, "virtualization", None), "virtual_machines", None)

    vm_obj = None
    dev_obj = None
    if ipam_ep is not None and bare_ip:
        candidates = list(ipam_ep.filter(address=bare_ip)) or list(ipam_ep.filter(address=f"{bare_ip}/32"))
        for ip_rec in candidates:
            atype = str(getattr(ip_rec, "assigned_object_type", "") or "").lower()
            ao = getattr(ip_rec, "assigned_object", None)
            if ("vminterface" in atype or hasattr(ao, "virtual_machine")) and ao is not None:
                vm_ref = getattr(ao, "virtual_machine", None)
                vm_id = getattr(vm_ref, "id", None) if vm_ref is not None else getattr(ao, "virtual_machine_id", None)
                if vm_id and vm_ep is not None:
                    vm_obj = vm_ep.get(id=vm_id)
                    break
            elif ("dcim.interface" in atype or hasattr(ao, "device")) and ao is not None:
                dev_ref = getattr(ao, "device", None)
                dev_id = getattr(dev_ref, "id", None) if dev_ref is not None else getattr(ao, "device_id", None)
                if dev_id:
                    dev_obj = api.dcim.devices.get(id=dev_id)

    if vm_obj is not None and vm_ep is not None:
        vm_ep.update([{"id": vm_obj.id, "custom_fields": {"fmc_firmware": version}}])
        log("INFO", f"  FMC VM updated: {vm_obj.name} (id={vm_obj.id}, version={version})")
        return ("vm", vm_obj.id)

    if dev_obj is not None:
        mfr_id = get_or_create_manufacturer("Cisco")
        plat_id = get_or_create_platform(
            resolve_device_platform("fmc", manufacturer="Cisco"),
            manufacturer_id=mfr_id)
        upd = {"id": dev_obj.id, "custom_fields": {"fmc_firmware": version}}
        if plat_id is not None:
            upd["platform"] = plat_id
        _device_endpoint(api).update([upd], current=dev_obj)
        log("INFO", f"  FMC device updated: {dev_obj.name} (id={dev_obj.id}, version={version})")
        return ("device", dev_obj.id)

    from netbox_sync.config import FTD_ROLE
    hostname = str((fmc_info or {}).get("hostname") or "").strip()
    name = (hostname or f"fmc-{bare_ip.replace('.', '-')}")[:64]
    dev_id = _ensure_device(
        probe={"model": "Cisco Secure Firewall Management Center", "ip": bare_ip, "hostname": name},
        manufacturer="Cisco",
        role_name=FTD_ROLE, role_color="009688",
        prefix="fmc", log_label="FMC",
        name=name, serial="",
        site_ip=bare_ip, site_host=hostname or name,
        adopt_any_role=True, name_any_role=True,
        default_model="Cisco Secure Firewall Management Center",
        platform_name=resolve_device_platform("fmc", manufacturer="Cisco"),
        cf={"fmc_firmware": version, "ftd_fmc": bare_ip},
    )
    ensure_primary_ip(dev_id, bare_ip, name)
    return ("device", dev_id)


def mark_ftd_offline(dev_id, dev_name):
    return _mark_offline(dev_id, dev_name, "ftd_enabled", "FTD")


def ensure_ap_device(ap, wlc_name, role_name=None, manufacturer="Ruckus",
                     site_name=None):
    """Ensure a NetBox device for an access point (Ruckus or UniFi). APs have
    no reliable serial — identity is the MAC (wap_mac custom field).
    site_name overrides keyword-based site resolution (no current caller passes
    it — AP sites resolve via SITE_IP_MAP / SITE_KEYWORD_MAP)."""
    from netbox_sync.config import AP_ROLE
    mac = ap["mac"]
    role = role_name or AP_ROLE
    mfr_id = get_or_create_manufacturer(manufacturer)
    role_id = get_or_create_role(role, "00acc1")
    site_name = site_name or resolve_site(ap.get("name") or "",
                                          ap.get("ip") or "")
    site_id = get_or_create_site(site_name)
    dtype_id = get_or_create_device_type(ap.get("model") or f"{manufacturer} AP",
                                         mfr_id)
    name = (ap.get("name") or mac)[:64]
    api = get_netbox()
    dev = next(iter(api.dcim.devices.filter(cf_wap_mac=mac)), None)
    if dev is None:
        # adopt by name+site+role only when the candidate has no wap_mac of
        # its own — a device with a DIFFERENT wap_mac is a different AP
        cands = [d for d in api.dcim.devices.filter(name=name, site_id=site_id,
                                                    role_id=role_id)
                 if not (d.custom_fields or {}).get("wap_mac")]
        dev = cands[0] if cands else None
        if dev:
            log("INFO", f"  Found AP by name+site: {name} (id={dev.id})")
    # NetBox enforces device-name uniqueness per site. AP names are not
    # unique across controller sites (two "F1"s whose sites resolve to one
    # NetBox site) — disambiguate with a stable MAC-based suffix when the
    # plain name is held by any other device. Recomputed every run, so the
    # name reverts to plain once the clash disappears.
    clash = any(d.id != (dev.id if dev else None)
                and (d.custom_fields or {}).get("wap_mac") != mac
                for d in api.dcim.devices.filter(name=name, site_id=site_id))
    if clash:
        name = f"{name} ({mac.replace(':', '')[-4:]})"
    platform_id = get_or_create_platform(
        resolve_device_platform("ap", manufacturer=manufacturer),
        manufacturer_id=mfr_id)
    payload = {
        "name": name, "status": "active", "site": site_id,
        "device_type": dtype_id, "role": role_id,
        "custom_fields": _successful_reconciliation_fields(dev, {
            "wap_mac":      mac,
            "wap_enabled":  True,
            "wap_group":    ap.get("group"),
            "wap_wlc":      wlc_name,
            "wap_firmware": ap.get("firmware"),
        }),
    }
    if platform_id is not None:
        payload["platform"] = platform_id
    if ap.get("serial") and not _invalid_serial(ap["serial"]):
        payload["serial"] = ap["serial"].strip()
    elif (manufacturer or "").lower() == "ubiquiti":
        # UniFi APs expose no real serial via the controller API — derive it
        # from the MAC (colons stripped) so NetBox matches AE records.
        payload["serial"] = mac.replace(":", "").lower()
    if dev:
        _device_endpoint(api).update([{"id": dev.id, **payload}], current=dev)
        return dev.id
    new = api.dcim.devices.create(payload)
    log("INFO", f"  AP created: {name} (id={new.id})")
    return new.id


def mark_ap_offline(dev_id, dev_name):
    return _mark_offline(dev_id, dev_name, "wap_enabled", "AP")


def mark_ruckus_offline(dev_id, dev_name):
    return _mark_offline(dev_id, dev_name, "wlc_enabled", "ZD")


def ensure_unifi_console(probe, ap_count=0, site_count=0):
    """Ensure the NetBox device for a UniFi OS console. Identity: the console
    uuid (serial field), then unifi_ip, then name+site+role."""
    from netbox_sync.config import UNIFI_ROLE
    return _ensure_device(
        probe=probe,
        manufacturer="Ubiquiti",
        role_name=UNIFI_ROLE, role_color="8e44ad",
        model_map=None, prefix="unifi", log_label="UniFi console",
        default_model="UniFi OS Console",
        platform_name=resolve_device_platform("unifi", manufacturer="Ubiquiti"),
        # console re-IP: fall back to the management-IP custom field
        extra_find=lambda api, role_id: next(
            iter(api.dcim.devices.filter(cf_unifi_ip=probe["ip"])), None),
        cf={"unifi_ip": probe["ip"], "unifi_enabled": True,
            "unifi_version": probe.get("firmware"),
            "unifi_ap_count": ap_count, "unifi_sites": site_count})


def mark_unifi_offline(dev_id, dev_name):
    return _mark_offline(dev_id, dev_name, "unifi_enabled", "UniFi console")


def _ensure_nvr_device(probe, manufacturer, role_name):
    """Ensure the NetBox device for an NVR of any vendor. Match by serial
    first, then name+site+role. The nvr_* custom fields are vendor-neutral and
    shared by the Hikvision/Dahua/Uniview families (the offline sweeps
    disambiguate per vendor by manufacturer)."""
    return _ensure_device(
        probe=probe,
        manufacturer=manufacturer,
        role_name=role_name, role_color="7b1fa2",
        model_map=None, prefix="nvr", log_label="NVR",
        site_ip=probe.get("reported_ip") or probe["ip"],
        default_model="NVR",
        platform_name=resolve_device_platform("nvr", manufacturer=manufacturer),
        cf={"nvr_ip": probe["ip"], "nvr_enabled": True,
            "nvr_model": probe.get("model"),
            "nvr_firmware": probe.get("firmware")})


def ensure_hikvision_device(probe):
    from netbox_sync.config import HIKVISION_ROLE
    return _ensure_nvr_device(probe, "Hikvision", HIKVISION_ROLE)


def ensure_dahua_device(probe):
    from netbox_sync.config import DAHUA_ROLE
    return _ensure_nvr_device(probe, "Dahua", DAHUA_ROLE)


def ensure_unv_device(probe):
    from netbox_sync.config import UNV_ROLE
    return _ensure_nvr_device(probe, "Uniview", UNV_ROLE)


def mark_hikvision_offline(dev_id, dev_name):
    return _mark_offline(dev_id, dev_name, "nvr_enabled", "NVR")


def mark_dahua_offline(dev_id, dev_name):
    return _mark_offline(dev_id, dev_name, "nvr_enabled", "NVR")


def mark_unv_offline(dev_id, dev_name):
    return _mark_offline(dev_id, dev_name, "nvr_enabled", "NVR")


def ensure_camera_device(cam, nvr_name, role_name=None, manufacturer="Hikvision"):
    """Ensure a NetBox device for a camera behind any NVR vendor (Hikvision,
    Dahua, Uniview). Cameras are real devices (not inventory items); identity
    is the camera serial. The parent NVR is recorded in the cam_nvr custom
    field. cam_mac is set only when the collector supplies a real MAC —
    Dahua's ONVIF-registered cameras usually have none."""
    from netbox_sync.config import HIKVISION_CAMERA_ROLE
    from netbox_sync.collectors.hikvision import _extract_camera_serial
    # Defence in depth: never trust the collector to have normalized this.
    # A raw combined string ("DS-2CD...AAWRJ21083400") must be reduced to the
    # hardware serial ("J21083400") before it reaches NetBox.
    raw_serial = (cam.get("serial") or "").strip()
    serial = (_extract_camera_serial(raw_serial) or "").strip()
    role = role_name or HIKVISION_CAMERA_ROLE
    mfr_id = get_or_create_manufacturer(manufacturer or "Hikvision")
    role_id = get_or_create_role(role, "4a90d9")
    site_name = resolve_site(cam.get("name") or "", cam.get("ip") or "")
    site_id = get_or_create_site(site_name)
    dtype_id = get_or_create_device_type(cam.get("model") or "Camera", mfr_id)
    name = (cam.get("name") or f"camera-ch{cam.get('channel')}")[:64]
    # NetBox enforces device-name uniqueness per site: a camera title can
    # collide with an unrelated device (e.g. a UniFi AP named "GF"). Try the
    # plain title first; on collision use a deterministic '<title>-cam<ch>'.
    ch = cam.get("channel")
    names = [name]
    if ch is not None:
        suffix = f"-cam{ch}"
        names.append(f"{name[:64 - len(suffix)]}{suffix}")
    api = get_netbox()
    dev = None
    if not _invalid_serial(serial):
        dev = find_device(serial, role_name=role)
        # An earlier run may have stored the raw combined string on the device
        # itself (device.serial == "DS-2CD...AAWR..."). Looking up only the
        # normalized serial would miss it and create a duplicate, so try the
        # raw form too and migrate it in place.
        if dev is None and raw_serial and raw_serial != serial:
            dev = find_device(raw_serial, role_name=role)
            if dev is not None:
                log("INFO", f"  camera matched by raw serial; normalizing "
                            f"{raw_serial} -> {serial} (id={dev.id})")
        # A truncated NVR serial can be shared by cameras at DIFFERENT sites
        # (e.g. '771948' on both a Hamedan and a Zahedan camera). Adopting a
        # device from another site makes the two sites fight over it: each
        # run moves the device, renames it and reassigns its management IP,
        # producing endless ip/changed rows. Serial identity is only trusted
        # within the camera's own site — if this site already has a camera
        # carrying that cam_serial, that record is the right one.
        if dev is not None and site_id is not None:
            dev_site = getattr(dev, "site_id", None)
            if dev_site is None:
                dev_site = getattr(getattr(dev, "site", None), "id", None)
            if dev_site is not None and dev_site != site_id:
                same_site = None
                # cam_serial lives in a custom field (cf_* filters are
                # unreliable here), so compare in Python over this site's
                # cameras — a small, bounded set.
                try:
                    for d in api.dcim.devices.filter(site_id=site_id,
                                                     role_id=role_id):
                        if (d.custom_fields or {}).get("cam_serial") == serial:
                            same_site = d
                            break
                except Exception:
                    same_site = None
                if same_site is not None:
                    log("INFO", f"  camera serial {serial} also exists at this "
                                f"site — using device id={same_site.id} "
                                f"instead of id={dev.id}")
                    dev = same_site
                else:
                    log("INFO", f"  camera serial {serial} belongs to a device "
                                f"at another site (id={dev.id}) — creating a "
                                f"new camera at site {site_id} instead")
                    dev = None
    if dev is None:
        # Slot match: a camera is unambiguously the same device when this NVR
        # owns the same channel. This heals two production cases:
        #   1. the collector returned no serial this run (proxied deviceInfo
        #      failed), so find_device() could not match by serial;
        #   2. an earlier run left cam_serial holding the raw combined blob,
        #      which makes name+site adoption (below) skip the real device and
        #      spawn a duplicate.
        # Channel numbers repeat across NVRs, so cam_nvr MUST also match.
        try:
            for d in api.dcim.devices.filter(site_id=site_id, role_id=role_id):
                dcf = d.custom_fields or {}
                if (dcf.get("cam_nvr") == nvr_name
                        and str(dcf.get("cam_channel")) == str(ch)
                        and ch is not None):
                    dev = d
                    log("INFO", f"  camera matched by NVR+channel "
                                f"{nvr_name}/{ch}: id={dev.id}")
                    break
        except Exception:
            pass
    if dev is not None and _invalid_serial(serial):
        # No serial from the collector — recover it from the device we matched
        # (device.serial is authoritative and already normalized).
        recovered = _extract_camera_serial(getattr(dev, "serial", None)) or ""
        if recovered.strip():
            serial = recovered.strip()
    if dev is None:
        for cand in names:
            # adopt by name+site+role only when the candidate has no
            # cam_serial of its own — a device with a DIFFERENT serial is
            # another camera, not this one
            cands = [d for d in api.dcim.devices.filter(
                         name=cand, site_id=site_id, role_id=role_id)
                     if not (d.custom_fields or {}).get("cam_serial")]
            if cands:
                dev = cands[0]
                log("INFO", f"  Found camera by name+site: {cand} (id={dev.id})")
                break
    # Final name: first candidate not held by a DIFFERENT device (any role).
    # Applies to updates too — a serial-matched camera must NOT be renamed
    # into a colliding plain title (that 400'd, and the failed ensure then
    # kept the serial out of seen_camera_serials, so the sweep offlined a
    # healthy camera).
    own_id = dev.id if dev else None
    final = None
    for cand in names:
        if not any(d.id != own_id
                   for d in api.dcim.devices.filter(name=cand, site_id=site_id)):
            final = cand
            break
    if final is None:
        tail = serial[-4:] if serial else (f"ch{ch}" if ch is not None else "x")
        cand = f"{name[:63 - len(tail)]}-{tail}"
        if not any(d.id != own_id
                   for d in api.dcim.devices.filter(name=cand, site_id=site_id)):
            final = cand
    if final is None:
        log("WARN", f"  all camera name candidates taken at site: {names}")
        final = name
    name = final
    cf = {"cam_ip": cam.get("ip"), "cam_enabled": bool(cam.get("online")),
          "cam_nvr": nvr_name, "cam_model": cam.get("model")}
    if serial:
        cf["cam_serial"] = serial
    try:
        cf["cam_channel"] = int(ch)
    except (TypeError, ValueError):
        pass
    if cam.get("mac"):
        cf["cam_mac"] = cam["mac"]
    if cam.get("firmware"):
        cf["cam_firmware"] = cam["firmware"]
    platform_id = get_or_create_platform(
        resolve_device_platform("camera", manufacturer=manufacturer or "Hikvision"),
        manufacturer_id=mfr_id)
    payload = {"name": name, "status": "active", "site": site_id,
               "device_type": dtype_id, "role": role_id,
               "custom_fields": _successful_reconciliation_fields(dev, cf),
               **({"serial": serial} if not _invalid_serial(serial) else {})}
    if platform_id is not None:
        payload["platform"] = platform_id
    if dev:
        _device_endpoint(api).update([{"id": dev.id, **payload}], current=dev)
        return dev.id
    new = api.dcim.devices.create(payload)
    log("INFO", f"  camera created: {name} (id={new.id})")
    return new.id


CAMERA_IFACE_NAME = "eth0"

def ensure_camera_interface(dev_id, online=True, mac=None):
    """Get-or-create the camera's single LAN interface — the cable
    termination point for camera<->switch cabling. Only `enabled` (and
    optional native MACAddress) are refreshed on existing interfaces."""
    api = get_netbox()
    existing = api.dcim.interfaces.get(device_id=dev_id, name=CAMERA_IFACE_NAME)
    if existing:
        if bool(getattr(existing, "enabled", True)) != bool(online):
            api.dcim.interfaces.update([{"id": existing.id,
                                         "enabled": bool(online)}])
        iface_id = existing.id
    else:
        new = api.dcim.interfaces.create({
            "device": dev_id, "name": CAMERA_IFACE_NAME, "type": "1000base-t",
            "enabled": bool(online), "mgmt_only": False,
            "description": "netbox-sync: camera LAN"})
        log("INFO", f"  camera interface created: {CAMERA_IFACE_NAME} "
                    f"(device id={dev_id})")
        existing = new
        iface_id = new.id
    if mac and iface_id:
        try:
            ensure_interface_mac("dcim.interface", iface_id, mac,
                                 description="netbox-sync: camera LAN",
                                 iface_obj=existing, api=api)
        except Exception as exc:
            log("DEBUG", f"  camera MAC sync skipped for dev id={dev_id}: {exc}")
    return iface_id


def mark_camera_offline(dev_id, dev_name):
    return _mark_offline(dev_id, dev_name, "cam_enabled", "camera")


DEVICE_IFACE_NAME = "eth0"


def ensure_device_interface(dev_id, iface_name=DEVICE_IFACE_NAME,
                            description="netbox-sync: device LAN", mac=None):
    """Get-or-create the single LAN interface used as the cable termination
    for managed end devices that NetBox has no interface for (APs, NVRs,
    firewalls, storage systems, UniFi consoles, WLCs). Idempotent."""
    api = get_netbox()
    existing = api.dcim.interfaces.get(device_id=dev_id, name=iface_name)
    if existing:
        iface_id = existing.id
    else:
        try:
            existing = api.dcim.interfaces.create({
                "device": dev_id, "name": iface_name, "type": "1000base-t",
                "enabled": True, "mgmt_only": False, "description": description})
            log("INFO", f"  device interface created: {iface_name} (device id={dev_id})")
            iface_id = existing.id
        except Exception as e:
            # concurrent create or a name clash: fetch whatever is there
            rec = api.dcim.interfaces.get(device_id=dev_id, name=iface_name)
            if rec:
                existing = rec
                iface_id = rec.id
            else:
                log("WARN", f"  device interface create failed (dev {dev_id}): {e}")
                return None
    if mac and iface_id:
        try:
            ensure_interface_mac("dcim.interface", iface_id, mac,
                                 description=description, iface_obj=existing, api=api)
        except Exception as exc:
            log("DEBUG", f"  device MAC sync skipped for dev id={dev_id}: {exc}")
    return iface_id


def ensure_custom_fields_if_set():
    """Normalize visibility only for fields registered by this plugin."""
    api = get_netbox()
    updates = []
    owned = {name for name, _, _ in CUSTOM_FIELDS + RACK_CUSTOM_FIELDS}
    for cf in api.extras.custom_fields.all():
        if getattr(cf, "name", None) not in owned:
            continue
        vis = getattr(cf, "ui_visible", None)
        value = vis.get("value") if isinstance(vis, dict) else vis
        # pynetbox returns choice fields as label strings ("If set") — normalize
        normalized = str(value or "").strip().lower().replace(" ", "-")
        if normalized != "if-set":
            updates.append({"id": cf.id, "ui_visible": "if-set"})
    if updates:
        api.extras.custom_fields.update(updates)
        log("INFO", f"  custom fields: set ui_visible=if-set on "
                    f"{len(updates)} field(s)")
    else:
        log("DEBUG", "  custom fields: all already ui_visible=if-set")


# ── Custom-field registry ────────────────────────────────────────────────────
# Every custom field the tool writes/filters, on dcim.device. Source of truth
# for automatic creation — keep in sync with the README tables.
CUSTOM_FIELDS = [
    # Durable offline sweep state (managed only by netbox-sync).
    ("scan_misses",               "integer", "Consecutive scan misses"),
    # (name, type, label) — servers (Redfish)
    ("bmc_ip",                    "text",    "BMC IP"),
    ("redfish_enabled",           "boolean", "Redfish enabled"),
    ("redfish_model",             "text",    "Redfish model"),
    ("redfish_power_state",       "text",    "Power state"),
    ("redfish_bios_version",      "text",    "BIOS version"),
    ("redfish_ilo_firmware",      "text",    "BMC / iLO firmware"),
    ("redfish_cpu_model",         "text",    "CPU model"),
    ("redfish_cpu_sockets",       "integer", "CPU sockets"),
    ("redfish_cpu_cores",         "integer", "CPU cores"),
    ("redfish_cpu_threads",       "integer", "CPU threads"),
    ("redfish_ram_gib",           "integer", "RAM (GiB)"),
    ("redfish_disk_total_gib",    "integer", "Total disk (GiB)"),
    ("redfish_power_watts",       "integer", "Power draw (W, live Redfish)"),
    # storage (MSA)
    ("storage_ip",                "text",    "Storage IP"),
    ("storage_enabled",           "boolean", "Storage enabled"),
    ("storage_health",            "text",    "Health"),
    ("storage_firmware",          "text",    "Firmware"),
    ("storage_model",             "text",    "Model"),
    ("storage_disk_count",        "integer", "Disk count"),
    ("storage_total_capacity_gib", "integer", "Total capacity (GiB)"),
    # SAN switches (Brocade)
    ("san_switch_ip",             "text",    "SAN switch IP"),
    ("san_switch_enabled",        "boolean", "SAN switch enabled"),
    ("san_switch_wwn",            "text",    "Switch WWN"),
    ("san_switch_firmware",       "text",    "Firmware (Fabric OS)"),
    ("san_switch_model",          "text",    "Model"),
    ("san_switch_port_count",     "integer", "Port count"),
    # Cisco Catalyst
    ("cisco_ip",                  "text",    "Cisco switch IP"),
    ("cisco_enabled",             "boolean", "Cisco switch enabled"),
    ("cisco_firmware",            "text",    "IOS version"),
    ("cisco_model",               "text",    "Model"),
    ("cisco_port_count",          "integer", "Port count"),
    ("cisco_stack_role",          "text",    "Stack role (active/standby)"),
    ("cisco_stack_members",       "integer", "Stack member count"),
    ("cisco_stack_peer",          "text",    "Stack peer unit(s)"),
    # FortiGate
    ("fortigate_ip",              "text",    "FortiGate IP"),
    ("fortigate_enabled",         "boolean", "FortiGate enabled"),
    ("fortigate_firmware",        "text",    "FortiOS version"),
    ("fortigate_model",           "text",    "Model"),
    ("fortigate_port_count",      "integer", "Port count"),
    ("fortigate_ha_group",        "text",    "HA cluster group name"),
    ("fortigate_ha_mode",         "text",    "HA mode (a-p / a-a)"),
    ("fortigate_ha_peer",         "text",    "HA peer units"),
    ("fortigate_ha_role",         "text",    "Role of the probed unit"),
    # FortiWeb WAF
    ("fortiweb_ip",               "text",    "FortiWeb IP"),
    ("fortiweb_enabled",          "boolean", "FortiWeb enabled"),
    ("fortiweb_model",            "text",    "Model"),
    ("fortiweb_firmware",         "text",    "FortiWeb firmware"),
    ("fortiweb_mode",             "text",    "Operation mode"),
    ("fortiweb_ha",               "text",    "HA status"),
    ("fortiweb_ha_role",          "text",    "HA role (primary/secondary)"),
    ("fortiweb_ha_group",         "text",    "HA cluster group name"),
    ("fortiweb_ha_peer",          "text",    "HA peer unit"),
    ("fortiweb_port_count",       "integer", "Port count"),
    # Cisco FTD (via FMC)
    ("ftd_ip",                    "text",    "FTD management IP"),
    ("ftd_enabled",               "boolean", "FTD enabled"),
    ("ftd_model",                 "text",    "Model"),
    ("ftd_firmware",              "text",    "FTD software version"),
    ("ftd_health",                "text",    "Health status"),
    ("ftd_mode",                  "text",    "FTD mode"),
    ("ftd_group",                 "text",    "FMC device group"),
    ("ftd_fmc",                   "text",    "Managing FMC IP"),
    # Ruckus ZoneDirector
    ("wlc_ip",                    "text",    "Controller IP"),
    ("wlc_enabled",               "boolean", "Controller enabled"),
    ("wlc_model",                 "text",    "Model"),
    ("wlc_firmware",              "text",    "Firmware"),
    ("wlc_ap_count",              "integer", "AP count"),
    ("wlc_ha_role",               "text",    "HA role"),
    ("wlc_vip",                   "text",    "HA virtual IP"),
    # access points (shared Ruckus/UniFi)
    ("wap_mac",                   "text",    "AP MAC"),
    ("wap_enabled",               "boolean", "AP enabled"),
    ("wap_group",                 "text",    "AP group / site"),
    ("wap_wlc",                   "text",    "Controller name"),
    ("wap_firmware",              "text",    "AP firmware"),
    # MikroTik routers
    ("mikrotik_ip",               "text",    "MikroTik IP"),
    ("mikrotik_enabled",          "boolean", "MikroTik enabled"),
    ("mikrotik_model",            "text",    "Model"),
    ("mikrotik_firmware",         "text",    "RouterOS version"),
    # NVRs (Hikvision / Dahua / Uniview) + cameras
    ("nvr_ip",                    "text",    "NVR IP"),
    ("nvr_enabled",               "boolean", "NVR enabled"),
    ("nvr_model",                 "text",    "Model"),
    ("nvr_firmware",              "text",    "Firmware version"),
    ("nvr_camera_count",          "integer", "Number of attached cameras"),
    ("cam_ip",                    "text",    "Camera IP"),
    ("cam_mac",                   "text",    "Camera MAC (if known)"),
    ("cam_enabled",               "boolean", "Camera enabled (online)"),
    ("cam_nvr",                   "text",    "Parent NVR name"),
    ("cam_channel",               "integer", "NVR channel number"),
    ("cam_model",                 "text",    "Model"),
    ("cam_serial",                "text",    "Camera serial"),
    ("cam_firmware",              "text",    "Camera firmware"),
    # UniFi OS consoles
    ("unifi_ip",                  "text",    "UniFi console IP"),
    ("unifi_enabled",             "boolean", "UniFi enabled"),
    ("unifi_version",             "text",    "UniFi OS version"),
    ("unifi_ap_count",            "integer", "Number of managed APs"),
    ("unifi_sites",               "integer", "Number of sites"),
    # AssetExplorer (offline/inventory assets, AE-managed)
    ("ae_asset_id",               "text",    "AssetExplorer asset ID"),
    ("ae_department",             "text",    "Department (AssetExplorer)"),
    ("ae_location",               "text",    "Location (AssetExplorer)"),
    ("venture",                   "text",    "Venture (AssetExplorer)"),
    ("config_sha256",             "text",    "Running Config SHA-256"),
]

# Rack-scoped custom fields (object_types=["dcim.rack"]) — separate from the
# device fields above. amps_draw is the rack's measured total amperes, written
# nightly by the power pass and sortable in the Racks list.
RACK_CUSTOM_FIELDS = [
    ("amps_draw",                 "decimal", "Power draw (A)"),
]


def ensure_custom_fields():
    """Create every missing custom field from CUSTOM_FIELDS (dcim.device,
    ui_visible=if-set), then normalize visibility on all. MUST run before any
    cf_* filter is used in a sync: NetBox SILENTLY IGNORES filters on
    nonexistent custom fields (the filter matches every device) — on a fresh
    NetBox that made the camera sweep mark the whole fleet offline and AP
    MAC lookups adopt random devices."""
    api = get_netbox()
    existing = {cf.name for cf in api.extras.custom_fields.all()}
    created = 0
    for name, typ, label in CUSTOM_FIELDS:
        if name in existing:
            continue
        api.extras.custom_fields.create({
            "name": name, "label": label, "type": typ,
            "object_types": ["dcim.device"], "ui_visible": "if-set",
            "description": "netbox-sync: managed field"})
        created += 1
    # Rack-scoped fields (amps_draw) live on dcim.rack, not dcim.device.
    for name, typ, label in RACK_CUSTOM_FIELDS:
        if name in existing:
            continue
        api.extras.custom_fields.create({
            "name": name, "label": label, "type": typ,
            "object_types": ["dcim.rack"], "ui_visible": "if-set",
            "description": "netbox-sync: rack power draw in amperes (measured)"})
        created += 1
    if created:
        log("INFO", f"  custom fields: created {created} missing field(s)")
    ensure_custom_fields_if_set()
    # Guard: verify custom-field filters actually filter. If a required field
    # is missing (misspelled, deleted in the UI, API hiccup), NetBox silently
    # ignores the filter and returns every device — which once mass-offlined
    # the fleet. Fail fast so the operator sees it immediately.
    try:
        probe = api.extras.custom_fields.get(name="redfish_enabled")
        if probe is None:
            raise RuntimeError(
                "Custom field 'redfish_enabled' missing after bootstrap — "
                "aborting to prevent unfiltered cf_* sweeps. "
                "Check NetBox /extras/custom-fields/ or re-run the sync.")
    except RuntimeError:
        raise
    except Exception as e:
        log("WARN", f"  custom-field guard check failed (non-fatal): {e}")


_WLAN_AUTH_MAP = {"open": "open", "wpa": "wpa-personal",
                  "wpa2": "wpa-personal", "wpa3": "wpa-personal",
                  "802.1x": "wpa-enterprise", "8021x": "wpa-enterprise",
                  "dot1x": "wpa-enterprise"}


def ensure_wireless_lan_group(name):
    api = get_netbox()
    g = api.wireless.wireless_lan_groups.get(name=name)
    if g:
        return g.id
    return api.wireless.wireless_lan_groups.create(
        {"name": name, "slug": slugify(name),
         "description": f"netbox-sync: {name}"}).id


def sync_wireless_lans(wlc_name, wlans, vid_map, group_prefix="ZD"):
    """Sync controller WLANs as NetBox Wireless LANs (ssid/auth/vlan).
    Passphrases are never written. Returns the set of SSIDs seen (for
    sweeping). group_prefix names the Wireless LAN group ('ZD' for Ruckus,
    'UniFi' for UniFi consoles)."""
    api = get_netbox()
    group_id = ensure_wireless_lan_group(f"{group_prefix} {wlc_name}")
    seen = set()
    for w in wlans:
        ssid = (w.get("ssid") or w.get("name") or "").strip()[:32]
        if not ssid:
            continue
        seen.add(ssid)
        payload = {
            "ssid": ssid,
            "group": group_id,
            "auth_type": _WLAN_AUTH_MAP.get((w.get("auth") or "").lower(), "open"),
            "status": "active",
            "description": f"netbox-sync: {wlc_name} {w.get('name')}"[:200],
        }
        if w.get("vlan_id") and w["vlan_id"] in vid_map:
            payload["vlan"] = vid_map[w["vlan_id"]]
        existing = next(iter(api.wireless.wireless_lans.filter(ssid=ssid)), None)
        if existing:
            api.wireless.wireless_lans.update([{"id": existing.id, **payload}])
        else:
            try:
                api.wireless.wireless_lans.create(payload)
            except Exception as exc:
                log("WARN", f"  wlan {ssid}: create failed: {exc}")
    return seen


def sweep_wireless_lans(wlc_name, seen_ssids):
    """Delete marker-owned Wireless LANs of the controller not seen this run."""
    api = get_netbox()
    for wl in list(api.wireless.wireless_lans.filter()):
        desc = getattr(wl, "description", None) or ""
        if not desc.startswith(f"netbox-sync: {wlc_name}"):
            continue
        if wl.ssid not in seen_ssids:
            try:
                wl.delete()
                log("INFO", f"  wireless lan {wl.ssid} deleted — no longer seen")
            except Exception as exc:
                log("WARN", f"  could not delete wireless lan {wl.ssid}: {exc}")


def ensure_ruckus_device(probe, role, vip):
    """Ensure the NetBox device for a Ruckus ZoneDirector. For HA pairs the
    device represents the CLUSTER (matched by wlc_vip); secondary-unit probes
    only update liveness/role, never cluster identity."""
    from netbox_sync.config import RUCKUS_ROLE
    serial = (probe.get("serial") or "").strip()
    mfr_id = get_or_create_manufacturer("Ruckus")
    role_id = get_or_create_role(RUCKUS_ROLE, "8e44ad")
    site_name = resolve_site(probe.get("hostname") or "",
                             probe.get("reported_ip") or probe["ip"])
    site_id = get_or_create_site(site_name)
    dtype_id = get_or_create_device_type(probe.get("model") or "ZoneDirector",
                                         mfr_id)
    name = (probe.get("hostname") or f"ruckus-{probe['ip'].replace('.', '-')}")[:64]
    api = get_netbox()
    dev = None
    if vip:
        dev = next(iter(api.dcim.devices.filter(cf_wlc_vip=vip)), None)
    if dev is None and not _invalid_serial(serial):
        dev = find_device(serial, role_name=RUCKUS_ROLE)
    if dev is None:
        cands = list(api.dcim.devices.filter(name=name, site_id=site_id,
                                             role_id=role_id))
        dev = cands[0] if cands else None
        if dev:
            log("INFO", f"  Found ZD by name+site: {name} (id={dev.id})")
    cf = {"wlc_ip": probe["ip"], "wlc_enabled": True,
          "wlc_model": probe.get("model"),
          "wlc_firmware": probe.get("firmware"),
          "wlc_ha_role": role}
    if vip:
        cf["wlc_vip"] = vip
    platform_id = get_or_create_platform(
        resolve_device_platform("ruckus", manufacturer="Ruckus"),
        manufacturer_id=mfr_id)
    payload = {"name": name, "status": "active", "site": site_id,
               "device_type": dtype_id, "role": role_id,
               "custom_fields": _successful_reconciliation_fields(dev, cf),
               **({"serial": serial} if not _invalid_serial(serial) else {})}
    if platform_id is not None:
        payload["platform"] = platform_id
    if dev:
        if role == "secondary":
            # never overwrite cluster identity from a secondary-unit probe
            upd = {"id": dev.id, "status": "active",
                   "custom_fields": _successful_reconciliation_fields(dev, cf)}
            if platform_id is not None:
                upd["platform"] = platform_id
            _device_endpoint(api).update([upd], current=dev)
        else:
            _device_endpoint(api).update([{"id": dev.id, **payload}], current=dev)
        log("INFO", f"  ZD updated: {name} (id={dev.id})")
        return dev.id
    new = api.dcim.devices.create(payload)
    log("INFO", f"  ZD created: {name} (id={new.id})")
    return new.id

# ── Consecutive-failure tracking (prevents flapping) ─────────────────────────
# A device must fail to appear in the scan for OFFLINE_THRESHOLD consecutive
# runs before being marked offline. The counter persists in the device's
# scan_misses custom field and resets to 0 the moment the device is seen again.
# _scan_fail_counts is only the legacy fallback for callers without a device.
_scan_fail_counts = {}   # {ip: consecutive_miss_count}

def _persist_scan_misses(device, misses, endpoint=None):
    """Merge only the scan-miss counter; never replace unrelated custom data."""
    from netbox_sync.report import classify_error, record_processing_failure

    current = getattr(device, "custom_fields", None) or {}
    try:
        if int(current.get("scan_misses") or 0) == misses:
            return True
        endpoint = endpoint or get_netbox().dcim.devices
        if isinstance(endpoint, ReportingDevices):
            endpoint.update([{
                "id": device.id,
                "custom_fields": {**current, "scan_misses": misses},
            }], report=False)
        else:
            endpoint.update([{
                "id": device.id,
                "custom_fields": {**current, "scan_misses": misses},
            }])
        current["scan_misses"] = misses
        device.custom_fields = current
        return True
    except Exception as exc:
        record_processing_failure("Offline sweep", str(getattr(device, "name", device.id)),
                                  classify_error(exc))
        log("ERROR", f"  scan-miss state update failed for {device.name}: {exc}")
        return False


def check_device_missing(device, seen, mark_fn, label, endpoint=None):
    """Apply the shared miss threshold to one already-fetched device.

    Cameras use this too: a camera is only "alive" when its NVR reports it, so
    a single unreachable NVR must not mark the whole camera set offline.
    Returns True when the device was marked offline this run.
    """
    cf = getattr(device, "custom_fields", None) or {}
    if seen:
        _persist_scan_misses(device, 0, endpoint)
        return False
    misses = int(cf.get("scan_misses") or 0) + 1
    threshold_reached = misses >= OFFLINE_THRESHOLD
    if not _persist_scan_misses(device, 0 if threshold_reached else misses, endpoint):
        return False
    if threshold_reached:
        mark_fn(device.id, device.name)
        return True
    log("INFO", f"  {label} {device.name} not seen this run "
        f"(miss {misses}/{OFFLINE_THRESHOLD}) -- keeping active")
    return False


def _check_offline(ip, live_ips, dev_id, dev_name, mark_fn, label, device=None,
                   endpoint=None):
    """Persist miss state when supplied a device; retain legacy callers too."""
    if device is None:
        if ip in live_ips:
            if ip in _scan_fail_counts:
                _scan_fail_counts.pop(ip, None)
                change_log.record("status", "online", dev_name, device_id=dev_id,
                                  object_desc=f"{label} reachable again",
                                  before="offline", after="active",
                                  details={"ip": ip, "family": label})
            return
        misses = _scan_fail_counts.get(ip, 0) + 1
        _scan_fail_counts[ip] = misses
        if misses >= OFFLINE_THRESHOLD:
            mark_fn(dev_id, dev_name)
            _scan_fail_counts.pop(ip, None)
        else:
            log("INFO", f"  {label} {dev_name} not seen this run "
                f"(miss {misses}/{OFFLINE_THRESHOLD}) -- keeping active")
        return

    if ip in live_ips and str(getattr(getattr(device, "status", None), "value", getattr(device, "status", None)) or "").lower() == "offline":
        change_log.record("status", "online", dev_name, device_id=dev_id,
                          object_desc=f"{label} reachable again",
                          before="offline", after="active",
                          details={"ip": ip, "family": label})
    check_device_missing(device, ip in live_ips, mark_fn, label, endpoint)

# ── power monitoring ─────────────────────────────────────────────────────────
POWER_PORT_NAME = "PSU1"

def _get_rack_feed(api, rack_id):
    """The Power Feed attached to a rack (one feed per rack is the convention).
    Returns the feed record or None."""
    feeds = list(api.dcim.power_feeds.filter(rack_id=rack_id))
    return feeds[0] if feeds else None


def _get_or_create_power_port(api, dev_id, watts=None):
    """Ensure a single Power Port on the device, with the draw set at creation.
    Reuses an existing port when present. NetBox requires allocated_draw >= 1
    and uses the iec-60320-c14 enum value for C14 inlets."""
    pp = api.dcim.power_ports.get(device_id=dev_id, name=POWER_PORT_NAME)
    if pp:
        return pp
    payload = {"device": dev_id, "name": POWER_PORT_NAME,
               "type": "iec-60320-c14"}
    if watts is not None:
        payload["allocated_draw"] = max(1, int(watts))
    return api.dcim.power_ports.create(payload)


def _power_ports_in_rack(api, rack_id):
    """All Power Ports whose device lives in this rack AND is a real power
    consumer (excludes the virtual PDU aggregation device, whose inlet is not a
    load). Power Ports carry no rack_id, so filter by the rack's devices."""
    dev_ids = set()
    for d in api.dcim.devices.filter(rack_id=rack_id):
        role = getattr(d, "role", None)
        if getattr(role, "name", None) == "PDU":
            continue   # the virtual PDU is the aggregation point, not a load
        dev_ids.add(getattr(d, "id", None))
    dev_ids.discard(None)
    out = []
    for pp in api.dcim.power_ports.filter():
        did = _power_port_device_id(pp)
        if did in dev_ids:
            out.append(pp)
    return out


def _power_port_device_id(port):
    """Resolve a power port's device id whether `device` is a nested record
    (real pynetbox), a plain int (create payload echo), or only device_id."""
    d = getattr(port, "device", None)
    if hasattr(d, "id"):
        return d.id
    if isinstance(d, int):
        return d
    return getattr(port, "device_id", None)


_PDU_DEVICE_TYPE = {}

def _get_or_create_pdu(api, rack_id, site_id):
    """Ensure a virtual PDU device for per-rack power aggregation, with the
    given rack/site. NetBox constraints drive this: a Power Feed terminates on
    exactly ONE downstream object, so feed->PDU-inlet and each device PSU
    cables to a PDU outlet; NetBox sums outlet-connected draws for utilization.
    Returns the PDU device record."""
    if rack_id in _PDU_DEVICE_TYPE:
        return _PDU_DEVICE_TYPE[rack_id]
    mfr_id = get_or_create_manufacturer("Generic")
    role_id = get_or_create_role("PDU")
    dt_id = get_or_create_device_type("PDU", mfr_id)
    rack = api.dcim.racks.get(id=rack_id)
    rack_name = getattr(rack, "name", f"rack-{rack_id}")
    name = f"PDU-{rack_name}"
    pdu = api.dcim.devices.get(name=name, rack_id=rack_id)
    if pdu is None:
        pdu = api.dcim.devices.create({
            "name": name, "device_type": dt_id, "role": role_id,
            "site": site_id, "rack": rack_id, "status": "active",
            "comments": "Virtual PDU for per-rack power aggregation (netbox-sync)"})
        log("INFO", f"  created virtual PDU {name} for {rack_name}")
    _PDU_DEVICE_TYPE[rack_id] = pdu
    return pdu


def _get_or_create_pdu_inlet(api, pdu):
    pp = api.dcim.power_ports.get(device_id=pdu.id, name="inlet")
    if pp:
        return pp
    return api.dcim.power_ports.create({
        "device": pdu.id, "name": "inlet", "type": "iec-60320-c14"})


def _get_or_create_pdu_outlet(api, pdu, device, inlet):
    """Ensure a PDU outlet named for the connected device, fed from the PDU
    inlet (NetBox uses the outlet.power_port link to roll draw up to the inlet).
    """
    name = getattr(device, "name", None) or f"dev-{getattr(device,'id','x')}"
    o = api.dcim.power_outlets.get(device_id=pdu.id, name=name)
    if o:
        return o
    return api.dcim.power_outlets.create({
        "device": pdu.id, "name": name, "type": "iec-60320-c13",
        "power_port": getattr(inlet, "id", None)})


def _try_cable(api, a_type, a_id, b_type, b_id):
    """Create a cable between two terminations. Returns (record, error)."""
    try:
        c = api.dcim.cables.create({
            "a_terminations": [{"object_type": a_type, "object_id": a_id}],
            "b_terminations": [{"object_type": b_type, "object_id": b_id}],
            "status": "connected"})
        return c, None
    except Exception as e:
        return None, str(e)


def sync_device_power(dev_id, watts):
    """Record a device's power draw (watts) and cable it to its rack's feed.
    Sets the Power Port's allocated_draw so NetBox feed utilization computes.
    Idempotent: re-running with the same wattage is a no-op."""
    api = get_netbox()
    dev = api.dcim.devices.get(id=dev_id)
    if dev is None:
        return False
    rack = getattr(dev, "rack", None)
    rack_id = getattr(rack, "id", None) if rack else None
    if not rack_id:
        log("DEBUG", f"  power: device id={dev_id} has no rack — skipping")
        return False
    try:
        pp = _get_or_create_power_port(api, dev_id, watts)
        # update allocated_draw only when it changed
        current = getattr(pp, "allocated_draw", None)
        if current != int(watts):
            api.dcim.power_ports.update([{"id": pp.id, "allocated_draw": int(watts)}])
        feed = _get_rack_feed(api, rack_id)
        if feed is None:
            return True
        # Wire feed -> PDU inlet -> device PSU outlet (NetBox power topology).
        # The PDU aggregates all device draws so the feed's utilization computes.
        site = getattr(dev, "site", None)
        site_id = getattr(site, "id", None) if site else None
        pdu = _get_or_create_pdu(api, rack_id, site_id)
        if getattr(dev, "id", None) == getattr(pdu, "id", None):
            return True   # never cable the PDU to itself
        inlet = _get_or_create_pdu_inlet(api, pdu)
        if getattr(feed, "cable", None) is None:
            _, err = _try_cable(api, "dcim.powerfeed", feed.id,
                                "dcim.powerport", inlet.id)
            if err:
                log("DEBUG", f"  power: feed->PDU-inlet for rack {rack_id}: {err}")
        if getattr(pp, "cable", None) is None:
            outlet = _get_or_create_pdu_outlet(api, pdu, dev, inlet)
            if getattr(outlet, "cable", None) is None:
                _, err = _try_cable(api, "dcim.powerport", pp.id,
                                    "dcim.poweroutlet", outlet.id)
                if err:
                    log("DEBUG", f"  power: device id={dev_id} outlet cable: {err}")
        return True
    except Exception as e:
        log("WARN", f"  power sync failed for device id={dev_id}: {e}")
        return False


THREE_PHASE_SQRT3 = 1.732


def _feed_electrical(feed):
    """(voltage, amperage, phase, max_util) from a feed record, normalised."""
    def _val(x, default=None):
        if isinstance(x, dict):
            return x.get("value", default)
        return x if x is not None else default
    voltage = _val(getattr(feed, "voltage", None), 0)
    amperage = _val(getattr(feed, "amperage", None), 0)
    phase = _val(getattr(feed, "phase", None), "single-phase") or "single-phase"
    max_util = getattr(feed, "max_utilization", None)
    try:
        return float(voltage or 0), float(amperage or 0), str(phase), max_util
    except Exception:
        return 0.0, 0.0, str(phase), max_util


def watts_to_amps(watts, voltage, phase="single-phase"):
    """Convert watts to amperes. Single-phase: A = W / V. Three-phase:
    A = W / (V * sqrt(3)). Returns 0 when voltage is unknown."""
    w = float(watts or 0)
    v = float(voltage or 0)
    if v <= 0:
        return 0.0
    if str(phase).lower().startswith("three"):
        return round(w / (v * THREE_PHASE_SQRT3), 2)
    return round(w / v, 2)


def _feed_capacity_watts(feed):
    """Usable capacity of a feed in watts, honouring max_utilization headroom."""
    v, a, _, max_util = _feed_electrical(feed)
    cap = v * a
    try:
        if max_util:
            cap *= float(max_util) / 100.0
        return cap
    except Exception:
        return cap


def _feed_capacity_amps(feed):
    """Usable capacity of a feed in amperes (= rated amps * max_util headroom)."""
    _, a, _, max_util = _feed_electrical(feed)
    try:
        return round(a * (float(max_util) / 100.0 if max_util else 1.0), 2)
    except Exception:
        return round(a, 2)


def sync_rack_power(rack_id, per_device_watts=None):
    """Recompute a rack's total draw (watts AND amperes) from its devices'
    Power Ports, and the feed utilization %. per_device_watts (optional) is
    {dev_id: watts} for the watts just collected this run; devices without an
    entry keep their stored allocated_draw. Writes the result to the feed's
    description so the numbers are readable in the NetBox UI. Returns
    {watts, amps, utilization_pct} or None."""
    api = get_netbox()
    feed = _get_rack_feed(api, rack_id)
    if feed is None:
        return None
    total = 0
    measured = 0
    ports = _power_ports_in_rack(api, rack_id)
    for pp in ports:
        dev_id = _power_port_device_id(pp)
        w = None
        if per_device_watts and dev_id in per_device_watts:
            w = per_device_watts[dev_id]
            measured += 1
        else:
            w = getattr(pp, "allocated_draw", None)
        if isinstance(w, (int, float)):
            total += int(w)
    cap_w = _feed_capacity_watts(feed)
    voltage, rated_amps, phase, max_util = _feed_electrical(feed)
    total_amps = watts_to_amps(total, voltage, phase)
    cap_amps = _feed_capacity_amps(feed)
    util = round(100.0 * total / cap_w, 1) if cap_w > 0 else None
    util_amps = round(100.0 * total_amps / cap_amps, 1) if cap_amps > 0 else None
    rack = api.dcim.racks.get(id=rack_id)
    rack_name = getattr(rack, "name", rack_id)
    util_txt = f"{util}%" if util is not None else "n/a"
    log("INFO", f"  rack power: {rack_name} — {total}W / {total_amps}A drawn "
                f"({measured}/{len(ports)} measured), utilization {util_txt} "
                f"of usable capacity ({int(cap_w)}W / {cap_amps}A, "
                f"rated {int(voltage)}V×{rated_amps}A {phase})")
    # Write a readable summary onto the feed so it shows in the NetBox UI.
    summary = (f"{rack_name}: {total}W / {total_amps}A drawn, "
               f"utilization {util_txt} of usable "
               f"({int(cap_w)}W/{cap_amps}A). "
               f"Feed: {int(voltage)}V {phase}, rated {rated_amps}A, "
               f"headroom {max_util}%. Updated by netbox-sync.")
    try:
        if getattr(feed, "description", None) != summary:
            api.dcim.power_feeds.update([{"id": feed.id, "description": summary}])
    except Exception as e:
        log("DEBUG", f"  power feed description update failed for {rack_name}: {e}")
    # Store the rack's total amperes on the rack itself (sortable in the racks
    # list) via the dcim.rack 'amps_draw' custom field.
    try:
        cur = getattr(rack, "custom_fields", None) or {}
        if cur.get("amps_draw") != total_amps:
            api.dcim.racks.update([{"id": rack_id,
                                    "custom_fields": {**cur, "amps_draw": total_amps}}])
    except Exception as e:
        log("DEBUG", f"  rack amps_draw update failed for {rack_name}: {e}")
    return {"watts": total, "amps": total_amps, "utilization_pct": util,
            "utilization_amps_pct": util_amps, "capacity_watts": cap_w,
            "capacity_amps": cap_amps, "measured_count": measured,
            "device_count": len(ports)}


# ── inventory sync (shared) ──────────────────────────────────────────────────
_WAREHOUSE_DEVICE_CACHE = {}

def _get_or_create_warehouse_device(api):
    """Return the id of the single HQ warehouse container device
    'Warehouse-Stock-HQ', creating it if missing. Mirrors the AssetExplorer
    rule: Warehouse Stock exists ONLY for the HQ site — every removed or
    unattached inventory item across the whole estate lands here, so a serial
    exists at most once in NetBox and reinstalls reattach the same record."""
    if "id" in _WAREHOUSE_DEVICE_CACHE:
        return _WAREHOUSE_DEVICE_CACHE["id"]
    site_id = get_or_create_site("HQ")
    warehouse_name = "Warehouse-Stock-HQ"
    mfr_id = get_or_create_manufacturer("Generic")
    dtype_id = get_or_create_device_type("Warehouse Inventory", mfr_id)
    role_id = get_or_create_role("Inventory")
    cands = list(api.dcim.devices.filter(name=warehouse_name, site_id=site_id))
    if cands:
        dev_id = cands[0].id
    else:
        dev_id = api.dcim.devices.create({
            "name": warehouse_name, "site": site_id,
            "device_type": dtype_id, "role": role_id, "status": "inventory",
            "comments": "Container for removed/spare inventory items",
        }).id
    _WAREHOUSE_DEVICE_CACHE["id"] = dev_id
    return dev_id

def _move_inventory_items(api, item_ids, assignments, batch=1000):
    """Move inventory items to another device without relying on PATCH device.

    NetBox's bulk PATCH for dcim.inventory-items ignores/forbids FK changes, so
    a move is modelled as: create the item again on the target device (fresh
    id, same serial), then delete the old record. A failure in the create half
    leaves the original untouched, so nothing is lost. Returns True on success.
    """
    import time
    payloads = []
    for iid in item_ids:
        if iid not in assignments:
            continue
        p = dict(assignments[iid])
        p.pop("id", None)
        payloads.append((iid, p))
    if not payloads:
        return True
    try:
        for start in range(0, len(payloads), batch):
            chunk = payloads[start:start + batch]
            api.dcim.inventory_items.create([p for _, p in chunk])
            api.dcim.inventory_items.delete([{"id": iid} for iid, _ in chunk])
        return True
    except Exception as e:
        log("WARN", f"  inventory move failed ({len(payloads)} item(s)): {e}")
        time.sleep(2)   # let ids propagate if the create half succeeded
        return False


def _change_device_name(api, dev_id):
    """Human name of a device for the change log (falls back to the id)."""
    try:
        rec = api.dcim.devices.get(id=dev_id)
        name = getattr(rec, "name", None)
        if name:
            return name
    except Exception:
        pass
    return f"device-{dev_id}"


def sync_inventory(dev_id, new_inventory, live_device_ids=None):
    api = get_netbox()
    dev_name = _change_device_name(api, dev_id)
    # Single fetch — group this device's existing items by serial
    by_serial = {}
    for item in api.dcim.inventory_items.filter(device_id=dev_id):
        s = str(item.serial or "").strip()
        if s: by_serial.setdefault(s, []).append(item)

    # One serial must map to one NetBox record. Every serial relevant to this
    # device is looked up once (bulk `serial=<list>`) so duplicate copies left
    # on other devices (typically Warehouse-Stock-HQ) are handled here too.
    # `live_device_ids` is the set of devices successfully scanned in this run;
    # records on those devices are genuine live data and are never removed.
    new_serials = {str(k).strip() for k in new_inventory if str(k or "").strip()}
    reported = set(new_serials) | set(by_serial)
    records_by_serial = {}
    if reported:
        for it in api.dcim.inventory_items.filter(serial=sorted(reported)):
            s = str(it.serial or "").strip()
            if s:
                records_by_serial.setdefault(s, []).append(it)

    def _rec_device_id(rec):
        dev = getattr(rec, "device", None)
        if dev is None:
            return getattr(rec, "device_id", None)
        return getattr(dev, "id", dev)

    # Records live on THIS device: the freshest one per serial wins; extra
    # copies on the same device are deleted and the winner is updated in place.
    for s, items in by_serial.items():
        if len(items) > 1:
            keep = max(items, key=lambda i: str(getattr(i, "last_updated", "") or ""))
            for item in items:
                if item is not keep:
                    item.delete()
            by_serial[s] = [keep]

    warehouse_id = _get_or_create_warehouse_device(api)

    # Items the device no longer reports are MOVED to Warehouse-Stock-HQ
    # instead of deleted: the physical item still exists (spare/warehouse), and
    # keeping the serial means a later reinstall reattaches it instead of
    # creating a duplicate. On failure they stay on the device and retry next run.
    moved_serials = [s for s, items in by_serial.items()
                     if items and s not in new_serials]
    if moved_serials:
        move_payload, drop_dupes, move_meta = {}, [], {}
        for s in moved_serials:
            it = by_serial[s][0]
            copies = [r for r in records_by_serial.get(s, [])
                      if not getattr(r, "deleted", False)
                      and getattr(r, "id", None) != getattr(it, "id", None)]
            # A stale copy of the serial already in the warehouse must not block
            # the move: the item physically exists in hand, so it has to end up
            # in the warehouse with the device's current data. Drop the stale
            # copy first (same serial on two devices is what breaks the ledger),
            # then fall through to the normal move below.
            for r in copies:
                if _rec_device_id(r) == warehouse_id:
                    drop_dupes.append((s, r))
            label = getattr(it, "name", None) or "Item"
            move_payload[it.id] = {
                "device": warehouse_id,
                "name": label,
                "manufacturer": getattr(getattr(it, "manufacturer", None), "id", None),
                "part_id": getattr(it, "part_id", None) or "",
                "serial": getattr(it, "serial", None) or s,
                "description": getattr(it, "description", None) or "",
                **({"role": getattr(getattr(it, "role", None), "id", None)}
                   if getattr(getattr(it, "role", None), "id", None) else {}),
            }
            move_meta[it.id] = (s, label)
        # Delete stale warehouse copies FIRST so the move below is the only
        # record left for this serial (one serial = one item, on one device).
        for s, it in drop_dupes:
            try:
                it.delete()
                log("INFO", f"  inventory serial {s}: stale warehouse copy "
                            f"id={it.id} removed before moving the live one")
            except Exception as e:
                log("WARN", f"  inventory duplicate delete failed for id={it.id}: {e}")
        if move_payload and _move_inventory_items(api, list(move_payload), move_payload):
            moved_ids = set(move_payload)
            for iid in moved_ids:
                serial, label = move_meta[iid]
                change_log.record(
                    "inventory", "moved", dev_name, device_id=dev_id,
                    peer_device="Warehouse-Stock-HQ",
                    object_desc=f"{label} serial={serial}",
                    before=dev_name, after="Warehouse-Stock-HQ",
                    details={"item_id": iid, "to_warehouse": True})
            for s in list(by_serial):
                items = by_serial.get(s) or []
                if items and items[0].id in moved_ids:
                    log("INFO", f"  inventory item {s} moved from device id={dev_id} "
                                f"to Warehouse-Stock-HQ")
                    by_serial[s] = []

    # What remains are live single items whose serial is still reported
    live = {s: items[0] for s, items in by_serial.items() if items}

    def _not_live(rec):
        """True when a record may be reclaimed: in the warehouse, or on a
        device that was NOT successfully scanned in this run (stale copy)."""
        rid = _rec_device_id(rec)
        if warehouse_id is not None and rid == warehouse_id:
            return True
        return live_device_ids is not None and rid not in live_device_ids

    # Bulk write: one HTTP call per operation regardless of item count
    updates, creates, moves, deletes = [], [], {}, []
    moves_meta = {}
    for serial, item in new_inventory.items():
        mfr_id = get_or_create_manufacturer(item.get("manufacturer"))
        payload = {
            "device":      dev_id,
            "name":        item["name"],
            "manufacturer": mfr_id,
            "part_id":     item.get("part_number") or "",
            "serial":      serial,
            "description": item.get("description") or "",
            **({"role": item["role"]} if item.get("role") else {}),
        }
        if serial in live:
            updates.append({"id": live[serial].id, **payload})
            for r in records_by_serial.get(serial, []):
                if getattr(r, "deleted", False) or r.id == live[serial].id:
                    continue
                if _not_live(r):
                    deletes.append(r)
                else:
                    log("WARN", f"  inventory serial {serial} is also reported by "
                                f"live device id={_rec_device_id(r)}; keeping both")
            continue
        copies = [r for r in records_by_serial.get(serial, [])
                  if not getattr(r, "deleted", False)]
        reusable = [r for r in copies if _not_live(r)]
        if not reusable:
            # No warehouse/stale copy: either brand new, or another live device
            # reports the same serial (leave that device's record alone).
            creates.append(payload)
            continue
        delete_ids, ordered = plan_inventory_dedupe(
            [{"id": r.id,
              "device_id": _rec_device_id(r),
              "last_updated": str(getattr(r, "last_updated", "") or "")}
             for r in reusable],
            warehouse_id=warehouse_id)
        by_id = {str(r.id): r for r in reusable}
        keep = by_id.get(str(ordered[0]["id"]))
        for d in delete_ids:
            rec = by_id.get(str(d))
            if rec is not None:
                deletes.append(rec)
        if keep is not None:
            moves[keep.id] = payload
            src_id = _rec_device_id(keep)
            if src_id == warehouse_id:
                src_name = "Warehouse-Stock-HQ"
            else:
                src_name = (getattr(getattr(keep, "device", None), "name", None)
                            or (dev_name if src_id == dev_id else f"device-{src_id}"))
            moves_meta[keep.id] = (src_name, serial, payload.get("name") or "Item")
            if src_id == warehouse_id:
                log("INFO", f"  inventory item {serial} restored from "
                            f"Warehouse-Stock-HQ to device id={dev_id}")
            else:
                log("INFO", f"  inventory item {serial} moved from device id="
                            f"{src_id} to device id={dev_id}")
        else:
            creates.append(payload)
    if updates:
        api.dcim.inventory_items.update(updates)
    if moves:
        if _move_inventory_items(api, list(moves),
                                 {k: {"id": k, **v} for k, v in moves.items()}):
            for iid, (src_name, serial, label) in moves_meta.items():
                change_log.record(
                    "inventory", "moved", dev_name, device_id=dev_id,
                    peer_device=src_name,
                    object_desc=f"{label} serial={serial}",
                    before=src_name, after=dev_name,
                    details={"item_id": iid})
    if creates:
        api.dcim.inventory_items.create(creates)
    for rec in deletes:
        try:
            rec.delete()
            log("INFO", f"  inventory duplicate serial {rec.serial} "
                        f"(id={rec.id}) deleted")
        except Exception as e:
            log("WARN", f"  inventory duplicate delete failed for id={rec.id}: {e}")
