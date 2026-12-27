"""IPAM helpers: prefix derivation and prefix/IP-address reconciliation.

Markers: prefixes carry `netbox-sync: last seen <hostname>` in their
description; host addresses carry `netbox-sync: if <hostname> <iface>`.
Only marked objects are ever refreshed or deleted."""
import ipaddress
import re

from netbox_sync import netbox
from netbox_sync.config import log, SITE_IP_MAP

IPAM_PREFIX_MARKER = "netbox-sync: last seen "
IPAM_HOST_MARKER = "netbox-sync: if "
NAT_MARKER = "netbox-sync: nat "
SVC_MARKER = "netbox-sync: svc "


def _nat_desc(entry):
    parts = [f"{NAT_MARKER}{entry.get('name')}"]
    if entry.get("protocol"):
        parts.append(str(entry["protocol"]).upper())
    if entry.get("extport") is not None:
        parts.append(f"port {entry['extport']}")
    if entry.get("mappedport") is not None \
            and entry.get("mappedport") != entry.get("extport"):
        parts.append(f"-> {entry['mappedport']}")
    if entry.get("status"):
        parts.append(str(entry["status"]))
    return " ".join(parts)[:200]


def build_ip_bare_index(api=None):
    """Fetch all IPAM addresses once and index by bare IP (no mask)."""
    api = api or netbox.get_netbox()
    index = {}
    for r in api.ipam.ip_addresses.filter():
        bare = str(r.address).split("/")[0]
        index.setdefault(bare, r)
    return index


def _find_ip_by_bare(api, bare, ip_index=None):
    """Find an IPAM address by its bare IP (no mask) — client-side match so
    it behaves identically on any NetBox address-filter semantics."""
    if ip_index is not None:
        return ip_index.get(bare)
    for r in api.ipam.ip_addresses.filter():
        if str(r.address).split("/")[0] == bare:
            return r
    return None


def _ensure_ipam_address(address, description, ip_index=None):
    """Get-or-create a plain IPAM address (any-mask reuse); refresh the
    description only on marked records when it actually changed."""
    api = netbox.get_netbox()
    bare = address.split("/")[0]
    existing = _find_ip_by_bare(api, bare, ip_index=ip_index)
    if existing:
        cur_desc = getattr(existing, "description", None) or ""
        if cur_desc.startswith("netbox-sync:") and cur_desc != description:
            api.ipam.ip_addresses.update([{"id": existing.id,
                                           "description": description}])
            existing.description = description
        return existing
    created = api.ipam.ip_addresses.create({
        "address": address, "status": "active", "description": description})
    if ip_index is not None:
        ip_index[bare] = created
    return created


def _nat_inside_id(rec):
    val = getattr(rec, "nat_inside", None)
    if val is None or isinstance(val, int):
        return val
    return getattr(val, "id", None)


def sync_nat_ips(vips, pools, ip_index=None):
    """Model FortiGate NAT in IPAM: external VIP addresses with nat_inside
    pointing at their mapped (inside) addresses; SNAT pools as plain
    addresses. Returns the set of bare IPs seen (for sweeping)."""
    api = netbox.get_netbox()
    if ip_index is None and (vips or pools):
        ip_index = build_ip_bare_index(api)
    seen = set()
    for v in vips or []:
        ext_ip = (v.get("extip") or "").strip()
        if not ext_ip:
            continue
        seen.add(ext_ip)
        inside_id = None
        mapped = [str(m).strip() for m in (v.get("mappedip") or []) if str(m).strip()]
        if mapped:
            inside_ip = mapped[0]
            inside_id = _ensure_ipam_address(
                f"{inside_ip}/32",
                f"{NAT_MARKER}inside {v.get('name')}",
                ip_index=ip_index).id
            seen.add(inside_ip)
        ext_rec = _ensure_ipam_address(f"{ext_ip}/32", _nat_desc(v), ip_index=ip_index)
        if inside_id and _nat_inside_id(ext_rec) != inside_id:
            api.ipam.ip_addresses.update(
                [{"id": ext_rec.id, "nat_inside": inside_id}])
            ext_rec.nat_inside = inside_id
    for p in pools or []:
        sip = (p.get("startip") or "").strip()
        if not sip:
            continue
        seen.add(sip)
        _ensure_ipam_address(
            f"{sip}/32",
            f"{NAT_MARKER}{p.get('name')} (pool {p.get('type')}, "
            f"{sip}-{p.get('endip')})",
            ip_index=ip_index)
    return seen


def sweep_nat_ips(seen_bare_ips, ip_index=None):
    """Delete marker-owned NAT addresses not seen this run. Global scope —
    the caller passes the union of all FortiGates' seen IPs."""
    api = netbox.get_netbox()
    records = list(ip_index.values()) if ip_index is not None else list(api.ipam.ip_addresses.filter())
    for ip in records:
        desc = getattr(ip, "description", None) or ""
        if not desc.startswith(NAT_MARKER):
            continue
        bare = str(ip.address).split("/")[0]
        if bare not in seen_bare_ips:
            try:
                ip.delete()
                if ip_index is not None:
                    ip_index.pop(bare, None)
                log("INFO", f"  nat IP {ip.address} deleted — no longer seen")
            except Exception as exc:
                log("WARN", f"  could not delete nat IP {ip.address}: {exc}")


def _svc_ports(extport):
    """Parse a FortiGate extport (int, range string, or junk) into service
    port ints. Ranges expand (capped); unparseable -> []."""
    if extport is None:
        return []
    s = str(extport).strip()
    m = re.match(r'^(\d+)$', s)
    if m:
        return [int(m.group(1))]
    m = re.match(r'^(\d+)\s*-\s*(\d+)$', s)
    if m:
        lo, hi = int(m.group(1)), int(m.group(2))
        if hi >= lo and hi - lo <= 64:
            return list(range(lo, hi + 1))
    return []


def _create_service(api, payload):
    """Create a service across NetBox API variants: 4.x wants
    parent_object_type/parent_object_id; 3.x wants plain device FK."""
    try:
        return api.ipam.services.create(payload)
    except Exception as exc:
        if "parent_object" in str(exc):
            fallback = {k: v for k, v in payload.items()
                        if k not in ("parent_object_type", "parent_object_id")}
            fallback["device"] = payload["parent_object_id"]
            return api.ipam.services.create(fallback)
        raise


def sync_nat_services(dev_id, vips, ip_index=None):
    """Per-port NAT fidelity: one NetBox Service per VIP (name, protocol,
    port) linked to the external IP address, mapped backend in the
    description. Returns the set of service names seen (for sweeping)."""
    api = netbox.get_netbox()
    if ip_index is None and vips:
        ip_index = build_ip_bare_index(api)
    seen = set()
    for v in vips or []:
        name = (v.get("name") or "").strip()
        ext_ip = (v.get("extip") or "").strip()
        if not name or not ext_ip:
            continue
        seen.add(name)
        ports = _svc_ports(v.get("extport"))
        if not ports:
            # Static NAT without port mapping — the address-level nat_inside
            # (from sync_nat_ips) already models it; no Service needed.
            log("DEBUG", f"  nat service {name}: no ports — handled via nat_inside")
            continue
        mapped = [str(m).strip() for m in (v.get("mappedip") or []) if str(m).strip()]
        mappedport = v.get("mappedport") or v.get("extport")
        desc = (f"{NAT_MARKER}{name} -> "
                f"{mapped[0] if mapped else '?'}:{mappedport}"
                + (f" ({v.get('status')})" if v.get("status") else ""))[:200]
        payload = {
            "parent_object_type": "dcim.device",
            "parent_object_id": dev_id,
            "name": name,
            "protocol": (v.get("protocol") or "tcp").lower(),
            "ports": ports,
            "description": desc,
        }
        ext_rec = _find_ip_by_bare(api, ext_ip, ip_index=ip_index)
        if ext_rec:
            payload["ipaddresses"] = [ext_rec.id]
        existing = api.ipam.services.get(device_id=dev_id, name=name)
        if existing:
            cur_proto = getattr(existing, "protocol", None)
            cur_proto_val = getattr(cur_proto, "value", cur_proto)
            cur_ips = [
                x if isinstance(x, int) else getattr(x, "id", None)
                for x in (getattr(existing, "ipaddresses", None) or [])
            ]
            cur_ports = list(getattr(existing, "ports", None) or [])
            cur_desc = getattr(existing, "description", None) or ""
            want_ips = payload.get("ipaddresses", [])
            if (str(cur_proto_val or "").lower() != payload["protocol"]
                    or cur_ports != payload["ports"]
                    or cur_desc != payload["description"]
                    or sorted(i for i in cur_ips if i is not None) != sorted(want_ips)):
                update_payload = {k: v for k, v in payload.items()
                                  if k not in ("parent_object_type",
                                               "parent_object_id", "device")}
                api.ipam.services.update([{"id": existing.id, **update_payload}])
        else:
            try:
                _create_service(api, payload)
            except Exception as exc:
                log("WARN", f"  nat service {name}: create failed: {exc}")
    return seen


def sweep_nat_services(dev_id, seen_names):
    """Delete marker-owned NAT services on the device not seen this run."""
    api = netbox.get_netbox()
    for s in list(api.ipam.services.filter(device_id=dev_id)):
        if not (getattr(s, "description", None) or "").startswith(NAT_MARKER):
            continue
        if s.name not in seen_names:
            try:
                s.delete()
                log("INFO", f"  nat service {s.name} (device {dev_id}) deleted — no longer seen")
            except Exception as exc:
                log("WARN", f"  could not delete nat service {s.name}: {exc}")


_FAMILY_DEFAULT_SERVICES = {
    "server": [("HTTPS (Redfish / iLO)", "tcp", "https", 443)],
    "storage": [("HTTPS (MSA Web/API)", "tcp", "https", 443), ("SSH", "tcp", "ssh", 22)],
    "san": [("SSH (Fabric OS)", "tcp", "ssh", 22)],
    "cisco": [("SSH", "tcp", "ssh", 22)],
    "fortigate": [("HTTPS (FortiGate Admin)", "tcp", "https", 443), ("SSH", "tcp", "ssh", 22)],
    "fortiweb": [("HTTPS (FortiWeb Admin)", "tcp", "https", 8443), ("SSH", "tcp", "ssh", 22)],
    "ftd": [("SSH (FTD CLI)", "tcp", "ssh", 22)],
    "fmc": [("HTTPS (FMC Admin)", "tcp", "https", 443)],
    "mikrotik": [("SSH (RouterOS)", "tcp", "ssh", 22)],
    "ruckus": [("HTTPS (ZoneDirector UI)", "tcp", "https", 443)],
    "unifi": [("HTTPS (UniFi Console)", "tcp", "https", 443)],
    "hikvision": [("HTTP/ISAPI", "tcp", "http", 80), ("RTSP", "tcp", "rtsp", 554)],
    "dahua": [("HTTP", "tcp", "http", 80), ("RTSP", "tcp", "rtsp", 554)],
    "unv": [("HTTP/LAPI", "tcp", "http", 80), ("RTSP", "tcp", "rtsp", 554)],
}


def sync_device_services(dev_id, services, *, marker=SVC_MARKER, sweep=True, api=None):
    """Idempotently upsert NetBox `ipam.Service` records on `dev_id`."""
    if not dev_id:
        return set()
    api = api or netbox.get_netbox()
    ipam = getattr(api, "ipam", None)
    svc_ep = getattr(ipam, "services", None) if ipam else None
    if svc_ep is None:
        return set()

    dev_ip_ids = {}
    ip_ep = getattr(ipam, "ip_addresses", None)
    if ip_ep is not None:
        try:
            for r in list(ip_ep.filter(device_id=dev_id)):
                dev_ip_ids[str(r.address).split("/", 1)[0]] = r.id
        except Exception:
            pass

    seen = set()
    for svc in (services or ()):
        name = str(svc.get("name") or "").strip()[:100]
        ports = sorted({int(p) for p in (svc.get("ports") or ()) if isinstance(p, int) and 1 <= p <= 65535})
        if not name or not ports:
            continue
        proto = str(svc.get("protocol") or "tcp").strip().lower()
        if proto not in ("tcp", "udp", "sctp"):
            proto = "tcp"
        desc_body = str(svc.get("description") or name).strip()
        desc = (desc_body if desc_body.startswith(marker) else f"{marker}{desc_body}")[:200]
        payload = {
            "parent_object_type": "dcim.device",
            "parent_object_id": dev_id,
            "name": name,
            "protocol": proto,
            "ports": ports,
            "description": desc,
        }
        ip_bare = str(svc.get("ip") or "").split("/", 1)[0].strip()
        ip_id = dev_ip_ids.get(ip_bare) if ip_bare else None
        if not ip_id and ip_bare and ip_ep is not None:
            rec = _find_ip_by_bare(api, ip_bare)
            ip_id = rec.id if rec else None
        if not ip_id and dev_ip_ids:
            ip_id = next(iter(dev_ip_ids.values()))
        if ip_id:
            payload["ipaddresses"] = [ip_id]

        seen.add(name)
        existing = svc_ep.get(device_id=dev_id, name=name)
        if existing:
            upd = {k: v for k, v in payload.items()
                   if k not in ("parent_object_type", "parent_object_id", "device")}
            svc_ep.update([{"id": existing.id, **upd}])
        else:
            try:
                _create_service(api, payload)
            except Exception as exc:
                log("WARN", f"  service {name} (device {dev_id}): create failed: {exc}")

    if sweep:
        for s in list(svc_ep.filter(device_id=dev_id)):
            if not (getattr(s, "description", None) or "").startswith(marker):
                continue
            if s.name not in seen:
                try:
                    s.delete()
                except Exception as exc:
                    log("WARN", f"  could not delete service {s.name}: {exc}")
    return seen


def sync_appliance_management_services(
    dev_id, family, ip=None, *, extra_services=None, ports_override=None, api=None,
):
    """Discover & sync core appliance management services plus extra L4/L7 services."""
    if not dev_id:
        return set()
    from netbox_sync.config import resolve_collector_profile

    fam = (family or "").strip().lower()
    profile_family = {"server": "redfish", "san": "brocade"}.get(fam, fam)
    resolved_https = resolved_ssh = None
    if ip and fam not in ("ftd",):
        try:
            _, p_main, p_ssh, _ = resolve_collector_profile(profile_family, ip, ("", ""))
            resolved_https = p_main
            resolved_ssh = p_ssh
        except Exception:
            pass

    services = []
    for svc_name, proto, kind, default_port in _FAMILY_DEFAULT_SERVICES.get(fam, ()):
        port = (ports_override or {}).get(kind)
        if not port:
            if kind == "https" and resolved_https:
                port = resolved_https
            elif kind == "ssh" and resolved_ssh:
                port = resolved_ssh
            elif fam == "mikrotik" and resolved_https:
                port = resolved_https
            else:
                port = default_port
        services.append({
            "name": svc_name,
            "protocol": proto,
            "ports": [int(port)],
            "ip": ip,
            "description": f"{fam} management ({svc_name})",
        })
    for extra in (extra_services or ()):
        services.append(extra)
    return sync_device_services(dev_id, services, marker=SVC_MARKER, sweep=True, api=api)


def _prefix_from_ip(ip_field):
    """Derive the prefix string from a FortiGate-style "A.B.C.D M.M.M.M"
    field; None for empty/zero/invalid."""
    if not ip_field:
        return None
    parts = str(ip_field).split()
    if len(parts) < 2:
        return None
    addr, mask = parts[0], parts[1]
    if addr == "0.0.0.0":
        return None
    try:
        return ipaddress.ip_interface(f"{addr}/{mask}").network.with_prefixlen
    except ValueError:
        return None


def _iface_addr_with_prefixlen(ip_field):
    """"A.B.C.D M.M.M.M" -> ("A.B.C.D/len", "A.B.C.D"); (None, None) if
    empty/zero/invalid."""
    if not ip_field:
        return None, None
    parts = str(ip_field).split()
    if len(parts) < 2 or parts[0] == "0.0.0.0":
        return None, None
    try:
        iface = ipaddress.ip_interface(f"{parts[0]}/{parts[1]}")
    except ValueError:
        return None, None
    return iface.with_prefixlen, str(iface.ip)


def _prefix_masklen(prefix_str):
    return ipaddress.ip_network(prefix_str, strict=False).prefixlen


def _prefix_scope_kwargs(site_id):
    """NetBox 4.x prefixes scope generically (scope_type/scope_id); 3.x used
    a direct site FK (handled by the fallback paths below)."""
    return {"scope_type": "dcim.site", "scope_id": site_id}


def _prefix_site_id(p):
    """Site id of a prefix across API variants: scope_id (4.x) or site.id."""
    sid = getattr(p, "scope_id", None)
    if sid is not None:
        return sid
    site = getattr(p, "site", None)
    return getattr(site, "id", None) if site is not None else None


def ensure_prefix(prefix_str, site_id, vlan_id, hostname, iface_name,
                  status="active"):
    """Get-or-create a site-scoped prefix in IPAM. Marker-owned records at the
    same site (or legacy unscoped records) are refreshed; prefixes belonging to
    other sites are never overwritten or stolen."""
    api = netbox.get_netbox()
    payload = {"status": status,
               "description": f"{IPAM_PREFIX_MARKER}{hostname} {iface_name}",
               **_prefix_scope_kwargs(site_id)}
    if vlan_id:
        payload["vlan"] = vlan_id
    cands = list(api.ipam.prefixes.filter(prefix=prefix_str))
    existing = next((p for p in cands if _prefix_site_id(p) == site_id), None)
    if existing is None:
        existing = next((p for p in cands if _prefix_site_id(p) is None), None)
    if existing:
        if (getattr(existing, "description", None) or "").startswith("netbox-sync:"):
            try:
                api.ipam.prefixes.update([{"id": existing.id, **payload}])
            except Exception as exc:
                if "scope" in str(exc) or "site" in str(exc):
                    legacy = {k: v for k, v in payload.items()
                              if k not in ("scope_type", "scope_id")}
                    legacy["site"] = site_id
                    api.ipam.prefixes.update([{"id": existing.id, **legacy}])
                else:
                    raise
        return existing.id
    try:
        return api.ipam.prefixes.create({"prefix": prefix_str, **payload}).id
    except Exception as exc:
        msg = str(exc)
        if "Duplicate" in msg or "already exists" in msg:
            log("WARN", f"  prefix {prefix_str} (site {site_id}) skipped — {msg}")
            return None
        if "scope" in msg or "site" in msg:
            legacy = {k: v for k, v in payload.items()
                      if k not in ("scope_type", "scope_id")}
            legacy["site"] = site_id
            return api.ipam.prefixes.create({"prefix": prefix_str, **legacy}).id
        raise


def sync_parent_prefixes():
    """Create/update one 'container' prefix per SITE_IP_MAP entry (the
    parents that discovered prefixes nest under). Returns
    {site_id: {prefix_str}} for sweep-seen bookkeeping."""
    seen = {}
    for net, site_name in SITE_IP_MAP:
        site_id = netbox.get_or_create_site(site_name)
        ensure_prefix(str(net), site_id, None, "parent", site_name,
                      status="container")
        seen.setdefault(site_id, set()).add(str(net))
    return seen


def sweep_stale_parents():
    """Delete marker-owned parent (container) prefixes whose SITE_IP_MAP
    entry no longer exists."""
    api = netbox.get_netbox()
    valid = {str(n) for n, _ in SITE_IP_MAP}
    for p in list(api.ipam.prefixes.filter(status="container")):
        desc = getattr(p, "description", None) or ""
        if not desc.startswith(f"{IPAM_PREFIX_MARKER}parent"):
            continue
        if p.prefix not in valid:
            try:
                p.delete()
                log("INFO", f"  parent prefix {p.prefix} deleted — removed from SITE_IP_MAP")
            except Exception as exc:
                log("WARN", f"  could not delete parent prefix {p.prefix}: {exc}")


class PrefixLookup:
    """Lazy longest-prefix index for a single reconciliation pass."""

    def __init__(self):
        self.networks = None

    def __call__(self, ip):
        try:
            addr = ipaddress.ip_address(str(ip))
        except ValueError:
            return None
        if self.networks is None:
            networks = {}
            for record in netbox.get_netbox().ipam.prefixes.filter():
                try:
                    net = ipaddress.ip_network(record.prefix, strict=False)
                except (ValueError, TypeError):
                    continue
                networks.setdefault(net, record)
            self.networks = networks
        for length in range(addr.max_prefixlen, -1, -1):
            network = ipaddress.ip_network((addr, length), strict=False)
            if network in self.networks:
                return self.networks[network]
        return None


def _containing_prefix(ip):
    return PrefixLookup()(ip)


def _ip_device_id(ip_rec):
    ao = getattr(ip_rec, "assigned_object", None)
    if ao is not None:
        dev = getattr(ao, "device", None)
        if dev is not None:
            return getattr(dev, "id", dev)
        return getattr(ao, "device_id", None)
    return None


def ensure_host_ip(dev_id, address, iface_name, hostname, iface_label):
    """Create/update a host address and assign it to the named interface
    (NetBox requires assignment for primary IPs; description only touches
    marked-or-created records — manual IPs keep theirs). Never steals an IP
    already assigned to a different device."""
    api = netbox.get_netbox()
    bare = address.split("/")[0]
    iface = api.dcim.interfaces.get(device_id=dev_id, name=iface_name)
    if iface is None:
        log("WARN", f"  host IP {address}: interface {iface_name} not found "
                    f"on device id={dev_id} — skipped")
        return None
    desc = f"{IPAM_HOST_MARKER}{hostname} {iface_label}"
    cands = list(api.ipam.ip_addresses.filter(address=bare))
    target = next((c for c in cands if getattr(c, "assigned_object_id", None) == iface.id), None)
    if target is None:
        target = next((c for c in cands if _ip_device_id(c) == dev_id
                       or (_ip_device_id(c) is None and getattr(c, "assigned_object_id", None) is None)), None)
    if target is not None:
        ip_id = target.id
        upd = {"id": ip_id,
               "assigned_object_type": "dcim.interface",
               "assigned_object_id": iface.id}
        if (getattr(target, "description", None) or "").startswith("netbox-sync:"):
            upd["description"] = desc
        api.ipam.ip_addresses.update([upd])
        return ip_id
    try:
        return api.ipam.ip_addresses.create({
            "address": address, "status": "active", "description": desc,
            "assigned_object_type": "dcim.interface",
            "assigned_object_id": iface.id}).id
    except Exception as exc:
        if "Duplicate" in str(exc) or "already exists" in str(exc):
            log("WARN", f"  host IP {address} (device {dev_id}) skipped — {exc}")
            return None
        raise


def sweep_stale_prefixes(site_id, seen_prefixes):
    """Sweep a complete, explicitly supplied single-site snapshot."""
    sweep_collected_prefixes({site_id: seen_prefixes}, {site_id: None})


def sweep_collected_prefixes(seen_by_site, owners_by_site):
    """Read once, deleting only prefixes from successfully reconciled sources."""
    sites = {site for site in owners_by_site if seen_by_site.get(site)}
    if not sites:
        return
    # Materialize before deletion so pagination cannot skip rows.
    for p in list(netbox.get_netbox().ipam.prefixes.filter()):
        site_id = _prefix_site_id(p)
        if site_id not in sites or p.prefix in seen_by_site[site_id]:
            continue
        description = getattr(p, "description", None) or ""
        if not description.startswith(IPAM_PREFIX_MARKER):
            continue
        owner = description[len(IPAM_PREFIX_MARKER):].partition(" ")[0]
        owners = owners_by_site[site_id]
        if not owner or owner == "parent" or (owners is not None and owner not in owners):
            continue
        try:
            p.delete()
            log("INFO", f"  prefix {p.prefix} (site {site_id}) deleted — no longer seen")
        except Exception as exc:
            log("WARN", f"  could not delete prefix {p.prefix}: {exc}")


def sweep_stale_host_ips(dev_id, seen_addresses):
    """Delete marker-owned host addresses ('netbox-sync: if ') on the
    device not seen this run. 'netbox-sync: mgmt' addresses and manual
    ones are never touched."""
    api = netbox.get_netbox()
    for ip in list(api.ipam.ip_addresses.filter(device_id=dev_id)):
        desc = getattr(ip, "description", None) or ""
        if not desc.startswith(IPAM_HOST_MARKER):
            continue
        if str(ip.address).split("/")[0] not in seen_addresses:
            try:
                ip.delete()
                log("INFO", f"  host IP {ip.address} (device {dev_id}) deleted — no longer seen")
            except Exception as exc:
                log("WARN", f"  could not delete host IP {ip.address}: {exc}")


_RFC1918_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
_RFC6598_NET = ipaddress.ip_network("100.64.0.0/10")
_AGGREGATE_MARKER = "netbox-sync: aggregate "


def _ensure_rir(api, name, slug, *, is_private):
    rirs_ep = api.ipam.rirs
    existing = rirs_ep.get(name=name) or rirs_ep.get(slug=slug)
    if existing:
        return existing.id
    return rirs_ep.create({
        "name": name,
        "slug": slug,
        "is_private": bool(is_private),
        "description": "netbox-sync: automated IPAM RIR",
    }).id


def sync_rir_aggregates(api=None):
    """Idempotently ensure IPAM RIRs and supernet Aggregates covering all NetBox Prefixes.

    - Creates RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) and
      RFC 6598 (`100.64.0.0/10`) private Aggregates when NetBox holds prefixes in them.
    - Collapses global/public IPv4 prefixes into disjoint non-overlapping Aggregates
      under `Public IPv4` (never overlapping or modifying manual Aggregates).
    - Sweeps stale marker-owned Aggregates that no longer cover any NetBox Prefix.
    """
    api = api or netbox.get_netbox()
    ipam = getattr(api, "ipam", None)
    rirs_ep = getattr(ipam, "rirs", None) if ipam else None
    aggs_ep = getattr(ipam, "aggregates", None) if ipam else None
    pfxs_ep = getattr(ipam, "prefixes", None) if ipam else None
    if rirs_ep is None or aggs_ep is None or pfxs_ep is None:
        return {"rirs": 0, "aggregates": 0, "deleted": 0}

    nets = []
    for p in list(pfxs_ep.filter()):
        try:
            net = ipaddress.ip_network(str(getattr(p, "prefix", "")), strict=False)
        except ValueError:
            continue
        if net.version != 4 or net.prefixlen == 0:
            continue
        if net.is_loopback or net.is_link_local or net.is_multicast:
            continue
        nets.append(net)

    desired = {}  # net_str -> (IPv4Network, rir_spec, desc)
    for supernet in _RFC1918_NETS:
        if any(n.subnet_of(supernet) or n == supernet for n in nets):
            desired[str(supernet)] = (
                supernet,
                ("RFC 1918", "rfc-1918", True),
                f"{_AGGREGATE_MARKER}(RFC 1918 private space)",
            )
    if any(n.subnet_of(_RFC6598_NET) or n == _RFC6598_NET for n in nets):
        desired[str(_RFC6598_NET)] = (
            _RFC6598_NET,
            ("RFC 6598", "rfc-6598", True),
            f"{_AGGREGATE_MARKER}(RFC 6598 CGNAT space)",
        )

    public_raw = [
        n for n in nets
        if n.is_global
        and not any(n.subnet_of(s) or n == s for s in (*_RFC1918_NETS, _RFC6598_NET))
    ]
    for pub_net in ipaddress.collapse_addresses(public_raw):
        desired[str(pub_net)] = (
            pub_net,
            ("Public IPv4", "public-ipv4", False),
            f"{_AGGREGATE_MARKER}(discovered public block)",
        )

    existing_aggs = list(aggs_ep.filter())
    existing_by_prefix = {}
    existing_nets = []
    for agg in existing_aggs:
        pstr = str(getattr(agg, "prefix", "") or "")
        try:
            anet = ipaddress.ip_network(pstr, strict=False)
        except ValueError:
            continue
        existing_by_prefix[str(anet)] = agg
        existing_nets.append((anet, agg))

    rir_ids = {}
    created_or_kept = 0
    for pstr, (dnet, (r_name, r_slug, r_priv), desc) in desired.items():
        if r_name not in rir_ids:
            rir_ids[r_name] = _ensure_rir(api, r_name, r_slug, is_private=r_priv)
        rir_id = rir_ids[r_name]

        cur = existing_by_prefix.get(pstr)
        if cur is not None:
            if str(getattr(cur, "description", "") or "").startswith("netbox-sync:"):
                cur_rir = getattr(getattr(cur, "rir", None), "id", None) or getattr(cur, "rir", None)
                if cur_rir != rir_id or getattr(cur, "description", "") != desc:
                    aggs_ep.update([{"id": cur.id, "rir": rir_id, "description": desc[:200]}])
            created_or_kept += 1
            continue

        # Never create an aggregate overlapping any existing manual/unmanaged aggregate
        if any(dnet.overlaps(enet) for enet, _ in existing_nets):
            continue
        try:
            rec = aggs_ep.create({"prefix": pstr, "rir": rir_id, "description": desc[:200]})
            existing_by_prefix[pstr] = rec
            existing_nets.append((dnet, rec))
            created_or_kept += 1
        except Exception as exc:
            log("WARN", f"  Aggregate {pstr} create skipped: {exc}")

    deleted = 0
    for pstr, agg in existing_by_prefix.items():
        desc = str(getattr(agg, "description", "") or "")
        if not desc.startswith(_AGGREGATE_MARKER):
            continue
        if pstr not in desired:
            try:
                agg_net = ipaddress.ip_network(pstr, strict=False)
                still_used = any(n.subnet_of(agg_net) or n == agg_net for n in nets)
                if not still_used:
                    agg.delete()
                    deleted += 1
            except Exception as exc:
                log("WARN", f"  could not delete stale aggregate {pstr}: {exc}")

    return {"rirs": len(rir_ids), "aggregates": created_or_kept, "deleted": deleted}
