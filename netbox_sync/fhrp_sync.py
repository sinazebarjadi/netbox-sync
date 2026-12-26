"""NetBox IPAM FHRPGroup & FHRPGroupAssignment writer for HA clusters, HSRP, and VRRP.

Models redundant gateway VIPs and HA pairs (FortiGate FGCP/VRRP, Cisco
HSRP/VRRP, FortiWeb HA, Ruckus ZD HA) natively in NetBox `ipam.fhrp_groups`
and `ipam.fhrp_group_assignments`.
"""
import ipaddress
import re

from netbox_sync.config import log
from netbox_sync.netbox import get_netbox

_VALID_PROTOCOLS = {"vrrp2", "vrrp3", "carp", "clusterxl", "hsrp", "glbp", "other"}
_IP_ROLE_BY_PROTO = {
    "vrrp2": "vrrp",
    "vrrp3": "vrrp",
    "hsrp": "hsrp",
    "glbp": "glbp",
    "carp": "carp",
}

_FHRP_CACHE = {}


def reset_fhrp_caches():
    """Clear per-run FHRP lookup caches."""
    _FHRP_CACHE.clear()


def _cache(api, bucket):
    return _FHRP_CACHE.setdefault((id(api), bucket), {})


def _obj_id(val):
    if val is None or isinstance(val, int):
        return val
    return getattr(val, "id", None)


def _expand_ios_iface_aliases(name):
    """Return likely NetBox interface name candidates for Cisco/generic shorthand."""
    raw = (name or "").strip()
    if not raw:
        return []
    out = [raw]
    rules = (
        (r"^Vl(\d+)$", "Vlan{}"),
        (r"^Vlan(\d+)$", "Vl{}"),
        (r"^Po(\d+)$", "Port-channel{}"),
        (r"^Lo(\d+)$", "Loopback{}"),
        (r"^Gi([\d/.]+)$", "GigabitEthernet{}"),
        (r"^Te([\d/.]+)$", "TenGigabitEthernet{}"),
        (r"^Twe([\d/.]+)$", "TwentyFiveGigE{}"),
        (r"^Fo([\d/.]+)$", "FortyGigabitEthernet{}"),
        (r"^Hu([\d/.]+)$", "HundredGigE{}"),
        (r"^Eth([\d/.]+)$", "Ethernet{}"),
    )
    for pat, tmpl in rules:
        m = re.match(pat, raw, re.IGNORECASE)
        if m:
            out.append(tmpl.format(m.group(1)))
    return out


def _resolve_device_id(api, device_id=None, serial=None, device_name=None):
    if device_id:
        return int(device_id)
    cache = _cache(api, "dev_by_key")
    dev_ep = api.dcim.devices
    if serial:
        skey = ("serial", str(serial).strip().lower())
        if skey in cache:
            return cache[skey]
        rec = dev_ep.get(serial=str(serial).strip())
        if rec:
            cache[skey] = rec.id
            return rec.id
    if device_name:
        nkey = ("name", str(device_name).strip().lower())
        if nkey in cache:
            return cache[nkey]
        rec = dev_ep.get(name=str(device_name).strip())
        did = rec.id if rec else None
        cache[nkey] = did
        return did
    return None


def _resolve_iface_id(api, dev_id, iface_name=None):
    if not dev_id:
        return None
    cache = _cache(api, "ifaces_by_dev")
    by_lower = cache.get(int(dev_id))
    if by_lower is None:
        ifaces = list(api.dcim.interfaces.filter(device_id=dev_id))
        by_lower = {}
        first_id = None
        mgmt_id = None
        for iface in ifaces:
            iname = str(getattr(iface, "name", "") or "").strip()
            if not iname:
                continue
            by_lower[iname.lower()] = iface.id
            if first_id is None:
                first_id = iface.id
            if getattr(iface, "mgmt_only", False) or iname.lower() in ("mgmt", "management", "port1"):
                mgmt_id = mgmt_id or iface.id
        by_lower["__first__"] = first_id
        by_lower["__mgmt__"] = mgmt_id
        cache[int(dev_id)] = by_lower

    if iface_name:
        for cand in _expand_ios_iface_aliases(iface_name):
            hit = by_lower.get(cand.lower())
            if hit:
                return hit

    # Fallback: device's primary IP interface, then mgmt, then first interface
    try:
        dev = api.dcim.devices.get(id=dev_id)
        p4 = getattr(dev, "primary_ip4", None)
        if p4 is not None and not isinstance(p4, int):
            p4 = _obj_id(p4)
        if p4:
            ip_rec = api.ipam.ip_addresses.get(id=p4)
            if ip_rec and getattr(ip_rec, "assigned_object_type", None) == "dcim.interface":
                aid = getattr(ip_rec, "assigned_object_id", None)
                if aid:
                    return aid
    except Exception:
        pass
    return by_lower.get("__mgmt__") or by_lower.get("__first__")


def _prefix_mask_for_ip(api, ip_str):
    ipam = getattr(api, "ipam", None)
    pfx_ep = getattr(ipam, "prefixes", None) if ipam else None
    if pfx_ep is None:
        return 32
    key = (id(api), "prefixes")
    nets = _FHRP_CACHE.get(key)
    if nets is None:
        nets = []
        try:
            for p in list(pfx_ep.filter()):
                try:
                    n = ipaddress.ip_network(str(getattr(p, "prefix", "")), strict=False)
                    if n.version == 4:
                        nets.append(n)
                except ValueError:
                    continue
        except Exception:
            nets = []
        _FHRP_CACHE[key] = nets
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return 32
    matches = [n.prefixlen for n in nets if addr in n]
    return max(matches) if matches else 32


def _attach_fhrp_vips(api, grp_id, grp_name, protocol, vips):
    """Link unassigned or new virtual IP addresses to the FHRPGroup.

    Never steals an IP currently assigned to a dcim.interface (such as an active
    HA firewall's primary_ip4).
    """
    ip_ep = getattr(getattr(api, "ipam", None), "ip_addresses", None)
    if ip_ep is None or not vips:
        return
    ip_role = _IP_ROLE_BY_PROTO.get(protocol, "vip")
    for raw in vips:
        host_ip = str(raw or "").split("/", 1)[0].strip()
        if not host_ip or host_ip in ("0.0.0.0", "::"):
            continue
        try:
            ipaddress.ip_address(host_ip)
        except ValueError:
            continue
        existing = list(ip_ep.filter(address=host_ip))
        # Check if already linked to this FHRPGroup
        already = any(
            getattr(r, "assigned_object_type", None) == "ipam.fhrpgroup"
            and getattr(r, "assigned_object_id", None) == grp_id
            for r in existing
        )
        if already:
            continue
        # Only take an unassigned IP, or create a new FHRP VIP record if absent
        free = [r for r in existing if not getattr(r, "assigned_object_id", None) and not _obj_id(getattr(r, "vrf", None))]
        if free:
            try:
                ip_ep.update([{
                    "id": free[0].id,
                    "role": ip_role,
                    "assigned_object_type": "ipam.fhrpgroup",
                    "assigned_object_id": grp_id,
                    "description": f"netbox-sync: {grp_name}"[:200],
                }])
            except Exception as exc:
                log("DEBUG", f"  FHRP VIP attach skipped for {host_ip}: {exc}")
            continue
        if not existing:
            mask = _prefix_mask_for_ip(api, host_ip)
            try:
                ip_ep.create({
                    "address": f"{host_ip}/{mask}",
                    "status": "active",
                    "role": ip_role,
                    "assigned_object_type": "ipam.fhrpgroup",
                    "assigned_object_id": grp_id,
                    "description": f"netbox-sync: {grp_name}"[:200],
                })
            except Exception as exc:
                log("DEBUG", f"  FHRP VIP create skipped for {host_ip}: {exc}")


def _sync_assignments(api, grp_id, assignments, *, prune_missing=False):
    ep = api.ipam.fhrp_group_assignments
    existing = list(ep.filter(group_id=grp_id))
    by_iface = {
        (getattr(r, "interface_type", None), getattr(r, "interface_id", None)): r
        for r in existing
    }

    desired = {}
    for item in (assignments or ()):
        dev_id = _resolve_device_id(
            api,
            device_id=item.get("device_id"),
            serial=item.get("serial"),
            device_name=item.get("device_name"),
        )
        if not dev_id:
            continue
        iface_id = _resolve_iface_id(api, dev_id, item.get("interface"))
        if not iface_id:
            continue
        prio = item.get("priority")
        if prio is not None:
            try:
                prio = max(0, min(255, int(prio)))
            except (TypeError, ValueError):
                prio = None
        key = ("dcim.interface", int(iface_id))
        if key not in desired or (prio is not None and (desired[key] is None or prio > desired[key])):
            desired[key] = prio

    count = 0
    for key, prio in desired.items():
        cur = by_iface.get(key)
        if cur:
            cur_prio = getattr(cur, "priority", None)
            if cur_prio != prio and prio is not None:
                ep.update([{"id": cur.id, "priority": prio}])
            count += 1
        else:
            payload = {"group": grp_id, "interface_type": key[0], "interface_id": key[1]}
            if prio is not None:
                payload["priority"] = prio
            try:
                ep.create(payload)
                count += 1
            except Exception as exc:
                log("DEBUG", f"  FHRPGroupAssignment create skipped ({key}): {exc}")

    if prune_missing:
        for key, rec in by_iface.items():
            if key not in desired:
                try:
                    rec.delete()
                except Exception:
                    pass
    return count


def sync_fhrp_groups(groups, api=None):
    """Idempotently sync normalized FHRP/HA group records to NetBox.

    Returns {"groups": n_groups, "assignments": n_assignments}. No-op when
    `api.ipam.fhrp_groups` is unavailable (legacy mock APIs).
    """
    if not groups:
        return {"groups": 0, "assignments": 0}
    api = api or get_netbox()
    ipam = getattr(api, "ipam", None)
    grp_ep = getattr(ipam, "fhrp_groups", None) if ipam else None
    asg_ep = getattr(ipam, "fhrp_group_assignments", None) if ipam else None
    if grp_ep is None or asg_ep is None:
        return {"groups": 0, "assignments": 0}

    n_groups = 0
    n_assignments = 0
    for g in groups:
        name = str(g.get("name") or "").strip()[:100]
        if not name:
            continue
        proto = str(g.get("protocol") or "other").strip().lower()
        if proto not in _VALID_PROTOCOLS:
            proto = "other"
        try:
            gid = max(0, min(65535, int(g.get("group_id") or 0)))
        except (TypeError, ValueError):
            gid = 0

        payload = {
            "name": name,
            "protocol": proto,
            "group_id": gid,
            "description": str(g.get("description") or "")[:200],
            "comments": str(g.get("comments") or ""),
        }
        existing = grp_ep.get(name=name)
        if existing:
            payload["id"] = existing.id
            grp_ep.update([payload])
            rec_id = existing.id
        else:
            rec_id = grp_ep.create(payload).id
        n_groups += 1

        _attach_fhrp_vips(api, rec_id, name, proto, g.get("vips") or ())
        n_assignments += _sync_assignments(
            api, rec_id, g.get("assignments") or (),
            prune_missing=bool(g.get("prune_missing")),
        )

    return {"groups": n_groups, "assignments": n_assignments}
