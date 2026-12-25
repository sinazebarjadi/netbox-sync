"""vCenter -> NetBox virtualization writer.

Turns the plain VM dicts from collectors.vcenter into NetBox objects:
one Cluster per vCenter Datacenter (ClusterType "VMware"), one VirtualMachine
per VM (site resolved from the Datacenter name), VMInterfaces + IPAddresses,
and VirtualDisks, plus vc_* custom fields for full vCenter fidelity.

Idempotent: re-running updates in place, creates nothing twice. Only writes
when VCENTER_SYNC_ENABLED and VMs were collected.
"""
from netbox_sync.config import VCENTER_SYNC_ENABLED, log
from netbox_sync.netbox import _get_or_create, _safe_slug, get_netbox
from netbox_sync.utils import resolve_site

# ── Custom-field registry (vc_* on virtualization objects) ───────────────────
# Created by ensure_custom_fields(); keep in sync with README.
VM_CUSTOM_FIELDS = [
    ("vc_uuid",           "text", "vCenter UUID"),
    ("vc_instance_uuid",  "text", "vCenter Instance UUID"),
    ("vc_hostname",       "text", "Guest Hostname"),
    ("vc_environment",    "text", "Environment"),
    ("vc_owner",          "text", "Service Owner"),
    ("vc_host",           "text", "ESXi Host"),
    ("vc_cluster",        "text", "vCenter Cluster"),
    ("vc_datastore",      "text", "Datastore"),
    ("vc_folder",         "text", "VM Folder"),
    ("vc_tools_version",  "text", "VMware Tools Version"),
    ("vc_hw_version",     "text", "VM Hardware Version"),
    ("vc_guest_id",       "text", "Guest OS ID"),
    ("vc_vcenter",        "text", "Source vCenter"),
]
IFACE_CUSTOM_FIELDS = [
    ("vc_network",        "text", "Port Group / Network"),
    ("vc_connected",      "boolean", "NIC Connected"),
]
DISK_CUSTOM_FIELDS = [
    ("vc_thin",           "boolean", "Thin Provisioned"),
    ("vc_ds_name",        "text", "Datastore"),
    ("vc_file",           "text", "VMDK File"),
]

# Resolution caches (process-lifetime; names/slugs unique in NetBox)
_CLUSTER_TYPE_CACHE = {}
_CLUSTER_CACHE = {}
_SITE_CACHE = {}
_PLATFORM_CACHE = {}

# Datacenter-name -> NetBox site-name. NetBox site names differ from the
# vCenter Datacenter label in a few cases; everything else falls back to the
# generic resolve_site() (IP-range/hostname) -> SITE_UNKNOWN.
# Override with VCENTER_DC_SITE_MAP="dc1:Site1,dc2:Site2" in your .env so the
# real site names never live in the repository.
_DEFAULT_DC_SITE_MAP = {
    "hq": "HQ",
}
_DC_SITE_MAP = dict(_DEFAULT_DC_SITE_MAP)


def _load_dc_site_map():
    """Parse VCENTER_DC_SITE_MAP ("dc:Site,...") and per-vCenter overrides over defaults."""
    import json
    import os
    from netbox_sync.config import VCENTER_DC_SITE_MAP as raw
    out = dict(_DEFAULT_DC_SITE_MAP)
    if raw:
        for pair in str(raw).split(","):
            pair = pair.strip()
            if ":" not in pair:
                continue
            key, site = pair.split(":", 1)
            key, site = key.strip().lower(), site.strip()
            if key and site:
                out[key] = site
    raw_vc = os.getenv("NETBOX_SYNC_VCENTERS_JSON")
    if raw_vc:
        try:
            for item in json.loads(raw_vc):
                for pair in item.get("dc_site_map") or []:
                    if isinstance(pair, (list, tuple)) and len(pair) == 2:
                        k, s = str(pair[0]).strip().lower(), str(pair[1]).strip()
                        if k and s:
                            out[k] = s
        except Exception:
            pass
    return out


_DC_SITE_MAP = _load_dc_site_map()


def dc_to_site(dc_name):
    """Map a vCenter Datacenter name to a NetBox site name."""
    base = (dc_name or "").strip()
    if base.lower().endswith("-dc"):
        base = base[:-3]
    return _DC_SITE_MAP.get(base.lower(), base or "Unknown")


# ── lookups ──────────────────────────────────────────────────────────────────
def _cluster_type_id(api):
    if "vmware" not in _CLUSTER_TYPE_CACHE:
        _CLUSTER_TYPE_CACHE["vmware"] = _get_or_create(
            api.virtualization.cluster_types,
            {"name": "VMware"},
            {"name": "VMware", "slug": "vmware"})
    return _CLUSTER_TYPE_CACHE["vmware"]


def _site_id(api, site_name):
    key = site_name.lower()
    if key not in _SITE_CACHE:
        slug = _safe_slug(site_name)
        existing = api.dcim.sites.get(name=site_name) or api.dcim.sites.get(slug=slug)
        if existing:
            _SITE_CACHE[key] = existing.id
        else:
            _SITE_CACHE[key] = _get_or_create(
                api.dcim.sites, {"name": site_name},
                {"name": site_name, "slug": slug, "status": "active"})
    return _SITE_CACHE[key]


def ensure_cluster(v):
    """One Cluster per vCenter ESXi cluster (e.g. 'HQ-Cluster', type VMware).
    Standalone hosts (no cluster) fall back to the Datacenter name."""
    api = get_netbox()
    ct = _cluster_type_id(api)
    name = v.get("cluster") or v["datacenter"]
    key = (name, ct)
    if key not in _CLUSTER_CACHE:
        _CLUSTER_CACHE[key] = _get_or_create(
            api.virtualization.clusters,
            {"name": name, "type_id": ct},
            {"name": name, "type": ct, "status": "active",
             "comments": f"netbox-sync: vCenter {v['vcenter']}"})
    return _CLUSTER_CACHE[key]


def ensure_platform(api, guest_os):
    if not guest_os:
        return None
    key = guest_os.lower()
    if key not in _PLATFORM_CACHE:
        _PLATFORM_CACHE[key] = _get_or_create(
            api.dcim.platforms, {"name": guest_os},
            {"name": guest_os, "slug": _safe_slug(guest_os)})
    return _PLATFORM_CACHE[key]


def _status(power):
    return "active" if power == "poweredOn" else "offline"


# ── VM + children ─────────────────────────────────────────────────────────────
def sync_vm(v):
    """Create/update one VM and its interfaces, IPs, disks. Returns a summary."""
    api = get_netbox()
    cluster_id = ensure_cluster(v)
    site_id = _site_id(api, dc_to_site(v["datacenter"]))
    platform_id = ensure_platform(api, v.get("guest_os"))

    disk_total = sum(d["size_gb"] for d in v["disks"])
    cf = {
        "vc_uuid": v["uuid"], "vc_instance_uuid": v["instance_uuid"],
        "vc_hostname": v["hostname"], "vc_environment": v["attrs"].get("Environment"),
        "vc_owner": v["attrs"].get("Service-Owner"), "vc_host": v["host"],
        "vc_cluster": v.get("cluster") or "",
        "vc_datastore": ", ".join(v["datastores"]), "vc_folder": v["folder"],
        "vc_tools_version": v["tools_version"], "vc_hw_version": v["hw_version"],
        "vc_guest_id": v["guest_id"], "vc_vcenter": v["vcenter"],
    }
    # Identity = vCenter UUID (stable across cluster/host moves) — match on the
    # vc_uuid CF. Fall back to name+cluster only for legacy rows without it.
    existing = None
    if v["uuid"]:
        matches = list(api.virtualization.virtual_machines.filter(cf_vc_uuid=v["uuid"]))
        existing = matches[0] if matches else None
    if existing is None:
        existing = api.virtualization.virtual_machines.get(name=v["name"], cluster_id=cluster_id)
    payload = {
        "name": v["name"], "status": _status(v["power"]), "cluster": cluster_id,
        "site": site_id, "vcpus": v["vcpus"], "memory": v["memory_mb"],
        "disk": disk_total, "comments": v["annotation"] or "", "custom_fields": cf,
    }
    if platform_id:
        payload["platform"] = platform_id
    if existing:
        payload["id"] = existing.id
        api.virtualization.virtual_machines.update([payload])
        vm_id, created = existing.id, False
    else:
        vm_id = api.virtualization.virtual_machines.create(payload).id
        created = True

    _sync_interfaces(api, vm_id, v)
    _sync_disks(api, vm_id, v["disks"])
    return {"id": vm_id, "created": created}


def _sync_interfaces(api, vm_id, v):
    from netbox_sync.netbox import ensure_interface_mac
    first_ipv4 = None
    for nic in v["nics"]:
        iface = api.virtualization.interfaces.get(virtual_machine_id=vm_id, name=nic["label"])
        payload = {
            "virtual_machine": vm_id, "name": nic["label"], "enabled": bool(nic["connected"]),
            "custom_fields": {"vc_network": nic["network"], "vc_connected": bool(nic["connected"])},
        }
        if nic["mac"]:
            payload["mac_address"] = nic["mac"]
        if iface:
            payload["id"] = iface.id
            api.virtualization.interfaces.update([payload])
            iface_id = iface.id
        else:
            iface = api.virtualization.interfaces.create(payload)
            iface_id = iface.id
        if nic["mac"] and iface_id:
            try:
                ensure_interface_mac(
                    "virtualization.vminterface", iface_id, nic["mac"],
                    description=f"netbox-sync: vCenter {v['name']} {nic['label']}",
                    iface_obj=iface, api=api)
            except Exception as exc:
                log("DEBUG", f"  VM MAC sync skipped for {v['name']} {nic['label']}: {exc}")
        for ip in nic["ips"]:
            if _is_ipv4(ip):
                # only an IP actually linked to THIS iface can become primary
                if _ensure_vm_ip(api, iface_id, ip) and first_ipv4 is None:
                    first_ipv4 = ip
    if first_ipv4:
        _set_primary_ip(api, vm_id, first_ipv4)


def _is_ipv4(ip):
    return ip and ":" not in ip and not ip.startswith("169.254.")


def _ensure_vm_ip(api, iface_id, ip):
    """Create/reuse the IP and attach it to the VM interface. If the IP is
    already assigned to a DIFFERENT object (e.g. a physical device, or another
    VM from a duplicate/stale record), leave it alone and warn — never steal an
    IP from a live object. The VM still syncs; that one IP just isn't linked."""
    existing = api.ipam.ip_addresses.get(address=ip)
    if existing:
        owner = getattr(existing, "assigned_object_id", None)
        if owner not in (None, iface_id):
            log("WARN", f"  IP {ip} already assigned to another object "
                        f"({getattr(existing, 'assigned_object_type', '?')} "
                        f"id={owner}) — left unchanged")
            return None  # not owned by this iface -> can't be this VM's primary
        return existing.id
    try:
        return api.ipam.ip_addresses.create({
            "address": f"{ip}/32", "status": "active",
            "description": "netbox-sync: vCenter VM",
            "assigned_object_type": "virtualization.vminterface",
            "assigned_object_id": iface_id}).id
    except Exception as e:
        log("WARN", f"  create IP {ip} for iface {iface_id} failed: {e}")
        return None


def _set_primary_ip(api, vm_id, ip):
    rec = api.ipam.ip_addresses.get(address=ip)
    if rec:
        api.virtualization.virtual_machines.update([{"id": vm_id, "primary_ip4": rec.id}])


def _sync_disks(api, vm_id, disks):
    for d in disks:
        existing = api.virtualization.virtual_disks.get(virtual_machine_id=vm_id, name=d["label"])
        payload = {
            "virtual_machine": vm_id, "name": d["label"], "size": d["size_gb"],
            "custom_fields": {"vc_thin": bool(d["thin"]), "vc_ds_name": d["datastore"],
                              "vc_file": d["file"]},
        }
        if existing:
            payload["id"] = existing.id
            api.virtualization.virtual_disks.update([payload])
        else:
            api.virtualization.virtual_disks.create(payload)


# ── custom fields ─────────────────────────────────────────────────────────────
def ensure_custom_fields():
    """Create every vc_* custom field (idempotent)."""
    api = get_netbox()
    existing = {cf.name for cf in api.extras.custom_fields.all()}
    for name, typ, label in VM_CUSTOM_FIELDS:
        if name not in existing:
            api.extras.custom_fields.create({
                "name": name, "label": label, "type": typ,
                "object_types": ["virtualization.virtualmachine"], "ui_visible": "if-set",
                "description": "netbox-sync: vCenter managed field"})
    for name, typ, label in IFACE_CUSTOM_FIELDS:
        if name not in existing:
            api.extras.custom_fields.create({
                "name": name, "label": label, "type": typ,
                "object_types": ["virtualization.vminterface"], "ui_visible": "if-set",
                "description": "netbox-sync: vCenter managed field"})
    for name, typ, label in DISK_CUSTOM_FIELDS:
        if name not in existing:
            api.extras.custom_fields.create({
                "name": name, "label": label, "type": typ,
                "object_types": ["virtualization.virtualdisk"], "ui_visible": "if-set",
                "description": "netbox-sync: vCenter managed field"})


def _vcenter_aliases(vc_name, all_vc_names):
    """Return canonical vc_name plus unprefixed legacy alias (e.g. 'vCenter-afra' -> 'afra')."""
    aliases = {vc_name}
    lowered_all = {n.lower() for n in all_vc_names}
    if vc_name.lower().startswith("vcenter-"):
        short = vc_name[len("vcenter-"):].strip()
        if short and short.lower() not in lowered_all:
            aliases.add(short)
    return aliases


def _vm_cluster_name(vm):
    cl = getattr(vm, "cluster", None)
    if cl is None:
        return ""
    return str(getattr(cl, "name", None) or cl or "").strip()


def _sweep_deleted_vms(data, failed_vcenters=()):
    """Delete vCenter-managed NetBox VMs absent from a clean vCenter collection.

    Powered-off VMs still returned by vCenter remain with status='offline'.
    VMs belonging to failed/empty vCenter collections or manually created VMs
    (no vc_vcenter custom field) are never deleted.
    """
    all_vc_names = set(data.keys())
    alias_to_vc = {}
    for vc, vms in data.items():
        if vc in failed_vcenters or not vms:
            continue
        for alias in _vcenter_aliases(vc, all_vc_names):
            alias_to_vc[alias.lower()] = vc
    if not alias_to_vc:
        return {}

    live_uuids = {
        str(v.get("uuid") or "").strip()
        for vms in data.values()
        for v in vms
        if v.get("uuid")
    }
    live_cluster_names = {
        (str(v.get("cluster") or v.get("datacenter") or "").strip().lower(), str(v.get("name") or "").strip())
        for vms in data.values()
        for v in vms
        if v.get("name")
    }

    deleted_by_vc = {}
    api = get_netbox()
    for vm in list(api.virtualization.virtual_machines.all()):
        cf = getattr(vm, "custom_fields", None) or getattr(vm, "custom_field_data", None) or {}
        vm_vc = str(cf.get("vc_vcenter") or "").strip()
        if not vm_vc:
            continue
        owner_vc = alias_to_vc.get(vm_vc.lower())
        if not owner_vc:
            continue
        vm_uuid = str(cf.get("vc_uuid") or "").strip()
        if vm_uuid and vm_uuid in live_uuids:
            continue
        if not vm_uuid and (_vm_cluster_name(vm).lower(), str(getattr(vm, "name", "") or "").strip()) in live_cluster_names:
            continue
        try:
            vm.delete()
            deleted_by_vc[owner_vc] = deleted_by_vc.get(owner_vc, 0) + 1
            log("INFO", f"  vCenter {owner_vc}: deleted removed VM {vm.name} (vc_vcenter={vm_vc})")
        except Exception as e:
            log("WARN", f"  vCenter {owner_vc}: delete removed VM {vm.name} failed: {e}")
    return deleted_by_vc


# ── orchestration ─────────────────────────────────────────────────────────────
def sync_vcenter_all():
    """Collect from all configured vCenters and write to NetBox. Returns a summary."""
    if not VCENTER_SYNC_ENABLED:
        log("DEBUG", "vCenter sync disabled")
        return {}
    from netbox_sync.collectors import vcenter as vc_collector

    ensure_custom_fields()
    data = vc_collector.collect_all()
    failed = set(getattr(vc_collector, "LAST_COLLECT_ERRORS", ()) or ())
    summary = {}
    for vc, vms in data.items():
        created = updated = 0
        for v in vms:
            try:
                out = sync_vm(v)
                created += 1 if out["created"] else 0
                updated += 0 if out["created"] else 1
            except Exception as e:
                log("WARN", f"  vCenter {vc}: VM {v.get('name')} sync failed: {e}")
        summary[vc] = {"vms": len(vms), "created": created, "updated": updated, "deleted": 0}
        log("INFO", f"  vCenter {vc}: {len(vms)} VMs (created={created}, updated={updated})")

    deleted_by_vc = _sweep_deleted_vms(data, failed_vcenters=failed)
    for vc, count in deleted_by_vc.items():
        if vc in summary:
            summary[vc]["deleted"] = count
            log("INFO", f"  vCenter {vc}: deleted {count} removed VM(s)")
    return summary
