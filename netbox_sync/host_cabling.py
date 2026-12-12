"""Cable physical hosts to their ToR switch (Ethernet) and SAN switch (FC).

vCenter supplies each ESXi host's physical NICs (vmnic, MAC) and FC HBAs
(vmhba, port-WWN). Ethernet cables are reconciled against the in-memory Cisco
MAC map (access ports only, built by build_mac_map); FC cables against the WWN
already written into SAN-switch FC interface descriptions (sync_san_interfaces).

Both cable kinds are marker-scoped and keep-on-absence: only cables carrying
our marker are created/moved, manual cables are never touched, and a cable is
never deleted just because a MAC/WWN was absent from this run's evidence.
"""
from netbox_sync import netbox
from netbox_sync.config import log
from netbox_sync.netbox import get_netbox

ETH_CABLE_MARKER = "netbox-sync: mac-table host"
FC_CABLE_MARKER = "netbox-sync: fc host"

# interface type codes by link speed (Mb) — best-effort mapping
_ETH_TYPES = [(100000, "100gbase-x-qsfp28"), (40000, "40gbase-x-qsfpp"),
              (25000, "25gbase-x-sfp28"), (10000, "10gbase-x-sfpp"),
              (1000, "1000base-t")]
_FC_TYPES = [(128, "128gfc-sfp28"), (64, "64gfc-sfp28"), (32, "32gfc-sfp28"),
             (16, "16gfc-sfp"), (8, "8gfc-sfp"), (4, "4gfc-sfp")]


def _eth_type(speed_mb):
    for floor, code in _ETH_TYPES:
        if speed_mb and speed_mb >= floor:
            return code
    return "1000base-t"


def _fc_type(speed_g):
    for floor, code in _FC_TYPES:
        if speed_g and speed_g >= floor:
            return code
    return "8gfc-sfp"


def _norm_mac(mac):
    return (mac or "").lower() or None


def _norm_wwn(wwn):
    """Normalize a WWN to colon-separated lowercase (any input form)."""
    if not wwn:
        return None
    s = "".join(c for c in str(wwn) if c in "0123456789abcdefABCDEF").lower()
    if len(s) != 16:
        return None
    return ":".join(s[i:i + 2] for i in range(0, 16, 2))


def _cable_iface_ids(cable):
    for t in (getattr(cable, "a_terminations", None) or []) + \
             (getattr(cable, "b_terminations", None) or []):
        oid = t.get("object_id") if isinstance(t, dict) \
              else getattr(t, "object_id", None)
        if oid is not None:
            yield oid


# ── host -> device resolution ────────────────────────────────────────────────

def _resolve_host_device(api, host_name):
    """Match a vCenter host (fqdn or short) to a NetBox device by name."""
    dev_by_name = {}
    for d in api.dcim.devices.filter():
        dev_by_name.setdefault((getattr(d, "name", "") or "").lower(), d)
    return _resolve_host_device_cached(dev_by_name, host_name)


def _resolve_host_device_cached(dev_by_name, host_name):
    """As _resolve_host_device but against a prefetched name->device map."""
    if not host_name:
        return None
    short = host_name.split(".")[0].lower()
    devs = list(dev_by_name.values())
    # exact (fqdn or short) case-insensitive first
    for dev in devs:
        dn = (getattr(dev, "name", "") or "").lower()
        if dn == host_name.lower() or dn == short:
            return dev
    # last resort: case-insensitive substring on the short name
    for dev in devs:
        if short in (getattr(dev, "name", "") or "").lower():
            return dev
    return None


# ── interface ensure ─────────────────────────────────────────────────────────

def _ensure_host_interface(api, dev_id, name, mac=None, wwn=None,
                           kind="eth", speed_mb=None):
    """Create/update one host interface (vmnic or vmhba). Returns iface id."""
    existing = api.dcim.interfaces.get(device_id=dev_id, name=name)
    desc_parts = []
    if kind == "fc":
        if wwn:
            desc_parts.append(f"WWN={_norm_wwn(wwn)}")
        itype = _fc_type(speed_mb)
    else:
        if speed_mb:
            desc_parts.append(f"speed={speed_mb}Mb")
        itype = _eth_type(speed_mb)
    payload = {"device": dev_id, "name": name, "type": itype,
               "enabled": True, "description": " ".join(desc_parts)[:200],
               "mgmt_only": False}
    if kind == "eth" and mac:
        payload["mac_address"] = _norm_mac(mac)
    if existing:
        api.dcim.interfaces.update([{"id": existing.id, **payload}])
        return existing.id
    return api.dcim.interfaces.create(payload).id


# ── cable reconciliation (marker-scoped, keep-on-absence) ───────────────────

def _reconcile_cable(api, host_dev, host_iface_id, peer_iface_id, marker, label):
    """Create/move one marked cable between host iface and a peer iface.
    Leaves manual cables and absent-evidence cables untouched. Returns bool."""
    desc = f"{marker} {label}"
    term_a = [{"object_type": "dcim.interface", "object_id": host_iface_id}]
    term_b = [{"object_type": "dcim.interface", "object_id": peer_iface_id}]

    cables = list(api.dcim.cables.filter(device_id=host_dev.id))
    marked = [c for c in cables if (getattr(c, "description", "") or "").startswith(marker)]
    unmarked = [c for c in cables if not (getattr(c, "description", "") or "").startswith(marker)]
    mine = next((c for c in marked if host_iface_id in set(_cable_iface_ids(c))), None)

    if mine:
        if set(_cable_iface_ids(mine)) == {host_iface_id, peer_iface_id}:
            api.dcim.cables.update([{"id": mine.id, "description": desc}])
            return True
        if any(host_iface_id in set(_cable_iface_ids(c))
               or peer_iface_id in set(_cable_iface_ids(c)) for c in unmarked):
            log("DEBUG", f"  host {host_dev.name}: manual cable blocks {label}")
            return False
        api.dcim.cables.update([{"id": mine.id, "a_terminations": term_a,
                                 "b_terminations": term_b, "description": desc}])
        return True

    if any(host_iface_id in set(_cable_iface_ids(c))
           or peer_iface_id in set(_cable_iface_ids(c)) for c in unmarked):
        log("DEBUG", f"  host {host_dev.name}: manual cable present, skip {label}")
        return False
    api.dcim.cables.create({"a_terminations": term_a, "b_terminations": term_b,
                            "description": desc})
    return True


def _sync_eth_cable(api, host_dev, host_iface_id, mac, mac_map, switch_by_ip):
    """Cable host NIC -> ToR switch access port, via the Cisco MAC map."""
    mac = _norm_mac(mac)
    if not mac or not mac_map:
        return False
    hit = mac_map.get(mac)
    if not hit:
        log("DEBUG", f"  host {host_dev.name}: mac {mac} not in any switch table")
        return False
    sw_ip, port, _vid = hit
    sw = (switch_by_ip or {}).get(sw_ip)
    if not sw:
        log("WARN", f"  host {host_dev.name}: switch {sw_ip} has no device")
        return False
    sw_iface = api.dcim.interfaces.get(device_id=sw["dev_id"], name=port)
    if not sw_iface:
        log("WARN", f"  host {host_dev.name}: iface {port} not on {sw['name']}")
        return False
    label = f"vmnic <-> {sw['name']} {port}"
    return _reconcile_cable(api, host_dev, host_iface_id, sw_iface.id,
                            ETH_CABLE_MARKER, label)


def _build_wwn_index(api):
    """Build {wwn_nocolons_lower: iface} from SAN-switch interface descriptions.

    Descriptions look like '... F-Port 50:01:43:80:23:1e:12:7c' or carry
    'WWNs=a,b'. Built once per run so FC matching is O(1) per HBA."""
    import re
    idx = {}
    for iface in api.dcim.interfaces.filter():
        desc = (getattr(iface, "description", "") or "")
        for m in re.findall(r"(?:[0-9a-fA-F]{2}[:-]){7}[0-9a-fA-F]{2}", desc):
            idx[m.replace(":", "").replace("-", "").lower()] = iface
        # also catch continuous 16-hex runs
        for m in re.findall(r"\b[0-9a-fA-F]{16}\b", desc):
            idx[m.lower()] = iface
    return idx


def _find_san_iface_by_wwn(api, wwn):
    """Return the SAN-switch interface whose description carries this WWN."""
    target = _norm_wwn(wwn)
    if not target:
        return None
    idx = _build_wwn_index(api)
    return idx.get(target.replace(":", ""))


def _sync_fc_cable(api, host_dev, host_iface_id, wwn):
    """Cable host HBA -> SAN switch FC port, via WWN-in-description."""
    wwn = _norm_wwn(wwn)
    if not wwn:
        return False
    idx = _build_wwn_index(api)
    return _sync_fc_cable_cached(api, host_dev, host_iface_id, wwn, idx)


def _sync_fc_cable_cached(api, host_dev, host_iface_id, wwn, wwn_to_iface):
    """Cable host HBA -> SAN switch FC port using a prefetched WWN index."""
    wwn = _norm_wwn(wwn)
    if not wwn:
        return False
    san_iface = (wwn_to_iface or {}).get(wwn.replace(":", ""))
    if not san_iface:
        log("DEBUG", f"  host {host_dev.name}: WWN {wwn} not on any SAN interface")
        return False
    label = f"vmhba <-> SAN {getattr(san_iface, 'name', '?')}"
    return _reconcile_cable(api, host_dev, host_iface_id, san_iface.id,
                            FC_CABLE_MARKER, label)


# ── orchestration ────────────────────────────────────────────────────────────

def sync_host_cabling(host_adapters, mac_map=None, switch_by_ip=None):
    """Ensure host interfaces + cables for all collected vCenter hosts.

    host_adapters: [extract_host_adapters(...) dicts]
    mac_map: Cisco build_mac_map output {mac: (switch_ip, port, vid)}
    switch_by_ip: {switch_ip: {dev_id, name}}
    Returns a summary dict.
    """
    api = get_netbox()
    summary = {"hosts": 0, "eth_cables": 0, "fc_cables": 0, "skipped": 0}

    # Cache lookups once per run: name->device, wwn->SAN interface. Without
    # these, each host/HBA triggers a full device/interface scan (very slow).
    dev_by_name = {}
    for d in api.dcim.devices.filter():
        dev_by_name.setdefault((getattr(d, "name", "") or "").lower(), d)
    wwn_to_iface = _build_wwn_index(api)

    for ha in host_adapters or []:
        host_name = ha.get("host_name")
        dev = _resolve_host_device_cached(dev_by_name, host_name)
        if not dev:
            log("WARN", f"  host cabling: no NetBox device for {host_name} — skip")
            summary["skipped"] += 1
            continue
        summary["hosts"] += 1

        # Ethernet NICs
        for nic in ha.get("nics", []):
            try:
                iid = _ensure_host_interface(api, dev.id, nic["name"],
                                             mac=nic.get("mac"), kind="eth",
                                             speed_mb=nic.get("speed_mb"))
                if _sync_eth_cable(api, dev, iid, nic.get("mac"),
                                   mac_map, switch_by_ip):
                    summary["eth_cables"] += 1
            except Exception as e:
                log("WARN", f"  host {dev.name} {nic.get('name')} eth cabling failed: {e}")

        # FC HBAs
        for hba in ha.get("fc_hbas", []):
            try:
                iid = _ensure_host_interface(api, dev.id, hba["name"],
                                             wwn=hba.get("port_wwn"), kind="fc",
                                             speed_mb=hba.get("speed"))
                if _sync_fc_cable_cached(api, dev, iid, hba.get("port_wwn"),
                                         wwn_to_iface):
                    summary["fc_cables"] += 1
            except Exception as e:
                log("WARN", f"  host {dev.name} {hba.get('name')} fc cabling failed: {e}")

    log("INFO", f"  host cabling: {summary['hosts']} hosts, "
                f"{summary['eth_cables']} eth + {summary['fc_cables']} fc cables, "
                f"{summary['skipped']} skipped")
    return summary
