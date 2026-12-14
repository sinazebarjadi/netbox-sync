"""Cable physical hosts to their ToR switch (Ethernet) and SAN switch (FC).

vCenter supplies each ESXi host's physical NICs (vmnic, MAC) and FC HBAs
(vmhba, port-WWN). Ethernet cables are reconciled against the in-memory Cisco
MAC map (access ports only, built by build_mac_map); when a MAC is not in the
map, we fall back to vCenter CDP info (host_port_map) which tells us exactly
which switch port the vmnic is connected to. FC cables against the WWN
already written into SAN-switch FC interface descriptions (sync_san_interfaces).

Both cable kinds are marker-scoped and keep-on-absence: only cables carrying
our marker are created/moved, manual cables are never touched, and a cable is
never deleted just because a MAC/WWN was absent from this run's evidence.
"""
from netbox_sync import netbox
from netbox_sync.config import log
from netbox_sync.netbox import get_netbox
from netbox_sync.collectors.cisco import _short_intf

ETH_CABLE_MARKER = "netbox-sync: mac-table host"
FC_CABLE_MARKER = "netbox-sync: fc host"
HOST_ETH_MARKER = "netbox-sync: host data"
HOST_MGMT_MARKER = "netbox-sync: host mgmt"

# interface type slugs by link speed — must match NetBox choices exactly.
_ETH_TYPES = [(100000, "100gbase-x-qsfp28"), (40000, "40gbase-x-qsfpp"),
              (25000, "25gbase-x-sfp28"), (10000, "10gbase-x-sfpp"),
              (1000, "1000base-t")]
# FC slugs: 8/16G use SFP+ ("-sfpp"); 32/128 use SFP28; 64 uses SFP-DD.
_FC_TYPES = [(128, "128gfc-qsfp28"), (64, "64gfc-sfpdd"), (32, "32gfc-sfp28"),
             (16, "16gfc-sfpp"), (8, "8gfc-sfpp"), (4, "4gfc-sfp"),
             (2, "2gfc-sfp"), (1, "1gfc-sfp")]


def _eth_type(speed_mb):
    for floor, code in _ETH_TYPES:
        if speed_mb and speed_mb >= floor:
            return code
    return "1000base-t"


def _fc_type(speed_g):
    for floor, code in _FC_TYPES:
        if speed_g and speed_g >= floor:
            return code
    return "8gfc-sfpp"


def _get_switch_type(switch_info):
    """Classify a switch as 'data' (ToR/Core) or 'mgmt' (OOB).

    OOB is detected from the switch name (contains 'oob' or 'oob-sw').
    """
    name = (switch_info.get("name") or "").lower()
    if "oob" in name or "oob-sw" in name:
        return "mgmt"
    return "data"


def _rename_host_interface(api, dev_id, old_name, new_base_name):
    """Rename a host interface (e.g. vmnic6 -> iLO, iLO-2, ...).

    Finds the interface, picks a unique name starting from new_base_name,
    updates it, and returns the new name.
    """
    existing = api.dcim.interfaces.get(device_id=dev_id, name=old_name)
    if not existing:
        return None
    if old_name == new_base_name:
        return new_base_name
    # ensure unique name
    candidate = new_base_name
    n = 2
    while api.dcim.interfaces.get(device_id=dev_id, name=candidate):
        candidate = f"{new_base_name}-{n}"
        n += 1
    api.dcim.interfaces.update([{"id": existing.id, "name": candidate}])
    return candidate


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
    """Create/update one host interface (vmnic or vmhba). Returns iface id.

    NetBox does not persist mac_address on dcim.interface (only on
    virtualization.vminterface), so we store the MAC in the description
    instead: 'MAC=xx:xx:xx:xx:xx:xx'."""
    existing = api.dcim.interfaces.get(device_id=dev_id, name=name)
    desc_parts = []
    if kind == "fc":
        if wwn:
            desc_parts.append(f"WWN={_norm_wwn(wwn)}")
        itype = _fc_type(speed_mb)
    else:
        if speed_mb:
            desc_parts.append(f"speed={speed_mb}Mb")
        if mac:
            desc_parts.append(f"MAC={_norm_mac(mac)}")
        itype = _eth_type(speed_mb)
    payload = {"device": dev_id, "name": name, "type": itype,
               "enabled": True, "description": " ".join(desc_parts)[:200],
               "mgmt_only": False}
    if existing:
        api.dcim.interfaces.update([{"id": existing.id, **payload}])
        return existing.id
    return api.dcim.interfaces.create(payload).id


# ── cable reconciliation (marker-scoped, keep-on-absence) ───────────────────

def _reconcile_cable(api, host_dev, host_iface_id, peer_iface_id, marker, label):
    """Create/move one marked cable between host iface and a peer iface.

    Marker-scoped, keep-on-absence, manual-cable-safe. A cable touching either
    endpoint is respected: a marked peer cable is moved; a manual (unmarked)
    cable on either endpoint blocks us. Returns bool."""
    desc = f"{marker} {label}"
    term_a = [{"object_type": "dcim.interface", "object_id": host_iface_id}]
    term_b = [{"object_type": "dcim.interface", "object_id": peer_iface_id}]

    # Gather cables touching either endpoint (host device + the peer iface).
    cables = list(api.dcim.cables.filter(device_id=host_dev.id))
    try:
        peer_cables = list(api.dcim.cables.filter(interface_id=peer_iface_id))
    except Exception:
        peer_cables = []
    by_id = {c.id: c for c in cables + peer_cables}
    cables = list(by_id.values())

    marked = [c for c in cables if (getattr(c, "description", "") or "").startswith(marker)]
    unmarked = [c for c in cables if not (getattr(c, "description", "") or "").startswith(marker)]

    def touches(c, *ids):
        return any(i in set(_cable_iface_ids(c)) for i in ids)

    mine = next((c for c in marked if host_iface_id in set(_cable_iface_ids(c))), None)
    if mine:
        if set(_cable_iface_ids(mine)) == {host_iface_id, peer_iface_id}:
            api.dcim.cables.update([{"id": mine.id, "description": desc}])
            return True
        if any(touches(c, host_iface_id, peer_iface_id) for c in unmarked):
            log("DEBUG", f"  host {host_dev.name}: manual cable blocks {label}")
            return False
        api.dcim.cables.update([{"id": mine.id, "a_terminations": term_a,
                                 "b_terminations": term_b, "description": desc}])
        return True

    # No marked cable on the host iface yet. A marked cable already sitting on
    # the peer (FC port reused across runs/hosts) must be moved, not duplicated.
    peer_marked = next((c for c in marked if peer_iface_id in set(_cable_iface_ids(c))), None)
    if peer_marked:
        if any(touches(c, host_iface_id, peer_iface_id) for c in unmarked):
            log("DEBUG", f"  host {host_dev.name}: manual cable blocks {label}")
            return False
        api.dcim.cables.update([{"id": peer_marked.id, "a_terminations": term_a,
                                 "b_terminations": term_b, "description": desc}])
        return True

    if any(touches(c, host_iface_id, peer_iface_id) for c in unmarked):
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
                            HOST_ETH_MARKER, label)


def _build_wwn_index(api):
    """Build {wwn_nocolons_lower: iface} from SAN-switch interface descriptions.

    Descriptions look like '... F-Port 50:01:43:80:23:1e:12:7c' or carry
    'WWNs=a,b'. Only FC-typed interfaces are scanned (a full interface scan
    times out on a large NetBox). Built once per run so FC matching is O(1)."""
    import re
    idx = {}
    # Scope to interfaces on SAN-switch devices only: a full interface scan
    # times out on a large NetBox (cameras + switches). Find SAN-switch device
    # ids by role, then pull only their interfaces.
    san_dev_ids = set()
    for d in api.dcim.devices.filter():
        role = getattr(getattr(d, "role", None), "name", "") or getattr(d, "device_role", None)
        rname = getattr(role, "name", role) or ""
        if "san" in str(rname).lower() and "switch" in str(rname).lower():
            san_dev_ids.add(d.id)
    if san_dev_ids:
        ifaces = []
        for did in san_dev_ids:
            try:
                ifaces.extend(api.dcim.interfaces.filter(device_id=did))
            except Exception:
                pass
    else:
        # no SAN-switch role found (small env / tests): scan all interfaces
        try:
            ifaces = list(api.dcim.interfaces.filter())
        except Exception:
            ifaces = []
    for iface in ifaces:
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

        # FC HBAs. Some drivers expose the same physical HBA under two names
        # (e.g. vmhba1 and vmhba64) with the identical port-WWN — cabling both
        # to the same SAN port collides with 'Duplicate termination'. Track the
        # WWNs already cabled for this host and skip the alias (still ensure
        # its interface exists, for inventory).
        seen_fc_wwn = set()
        for hba in ha.get("fc_hbas", []):
            try:
                iid = _ensure_host_interface(api, dev.id, hba["name"],
                                             wwn=hba.get("port_wwn"), kind="fc",
                                             speed_mb=hba.get("speed"))
                w = _norm_wwn(hba.get("port_wwn"))
                if w and w in seen_fc_wwn:
                    log("DEBUG", f"  host {dev.name} {hba.get('name')}: "
                                 f"alias of an already-cabled HBA (wwn {w}) — skip cable")
                    continue
                if _sync_fc_cable_cached(api, dev, iid, hba.get("port_wwn"),
                                         wwn_to_iface):
                    summary["fc_cables"] += 1
                    if w:
                        seen_fc_wwn.add(w)
            except Exception as e:
                log("WARN", f"  host {dev.name} {hba.get('name')} fc cabling failed: {e}")

    log("INFO", f"  host cabling: {summary['hosts']} hosts, "
                f"{summary['eth_cables']} eth + {summary['fc_cables']} fc cables, "
                f"{summary['skipped']} skipped")
    return summary


# ── host ethernet cabling (vmnic -> ToR/Core/OOB Po) ────────────────────────

def _sync_eth_cable_to_po(api, host_dev, host_iface_id, mac, mac_map, switch_by_ip, label_name=None):
    """Cable host vmnic -> switch port-channel, via the Cisco MAC map.

    Returns (cabled: bool, kind: 'data' | 'mgmt' | None).
    """
    mac = _norm_mac(mac)
    if not mac or not mac_map:
        return False, None
    hit = mac_map.get(mac)
    if not hit:
        log("DEBUG", f"  host {host_dev.name}: mac {mac} not in any switch table")
        return False, None
    sw_ip, port, _vid = hit
    sw = (switch_by_ip or {}).get(sw_ip)
    if not sw:
        log("WARN", f"  host {host_dev.name}: switch {sw_ip} has no device")
        return False, None
    sw_iface = api.dcim.interfaces.get(device_id=sw["dev_id"], name=port)
    if not sw_iface:
        log("WARN", f"  host {host_dev.name}: iface {port} not on {sw['name']}")
        return False, None
    kind = _get_switch_type(sw)
    marker = HOST_MGMT_MARKER if kind == "mgmt" else HOST_ETH_MARKER
    if label_name:
        label = f"{label_name} <-> {sw['name']} {port}"
    else:
        label = f"vmnic <-> {sw['name']} {port}"
    return _reconcile_cable(api, host_dev, host_iface_id, sw_iface.id,
                            marker, label), kind


def sync_host_ethernet(host_adapters, mac_map=None, switch_by_ip=None,
                       host_port_map=None):
    """Ensure host ethernet interfaces + cables for all collected vCenter hosts.

    host_adapters: [extract_host_adapters(...) dicts]
    mac_map: Cisco build_mac_map output {mac: (switch_ip, port, vid)}
    switch_by_ip: {switch_ip: {dev_id, name}}
    host_port_map: {(host_name, vmnic_name): (switch_name, switch_ip, port_id)}
                   from vCenter CDP info — used when mac_map has no entry.
    Returns a summary dict.
    """
    api = get_netbox()
    summary = {"hosts": 0, "data_cables": 0, "mgmt_cables": 0, "skipped": 0}

    dev_by_name = {}
    for d in api.dcim.devices.filter():
        dev_by_name.setdefault((getattr(d, "name", "") or "").lower(), d)

    for ha in host_adapters or []:
        host_name = ha.get("host_name")
        dev = _resolve_host_device_cached(dev_by_name, host_name)
        if not dev:
            log("WARN", f"  host ethernet: no NetBox device for {host_name} — skip")
            summary["skipped"] += 1
            continue
        summary["hosts"] += 1

        seen_macs = set()
        for nic in ha.get("nics", []):
            try:
                mac = _norm_mac(nic.get("mac"))
                if not mac or mac in seen_macs:
                    continue
                speed_mb = nic.get("speed_mb")
                if not speed_mb:
                    continue  # offline, no evidence

                # Create/update interface (keep vmnic name unless OOB renames it)
                iid = _ensure_host_interface(api, dev.id, nic["name"],
                                             mac=mac, kind="eth",
                                             speed_mb=speed_mb)

                # Determine switch type first (mgmt/data) without creating cable
                hit = mac_map.get(mac)
                kind = None
                sw_ip = None
                port = None
                if hit:
                    sw_ip, port, _vid = hit
                    sw = (switch_by_ip or {}).get(sw_ip)
                    if sw:
                        kind = _get_switch_type(sw)
                else:
                    # fallback: use vCenter CDP info
                    cdp_hit = (host_port_map or {}).get((host_name, nic["name"]))
                    if cdp_hit:
                        sw_name, sw_ip, port = cdp_hit
                        sw = (switch_by_ip or {}).get(sw_ip)
                        if sw:
                            kind = _get_switch_type(sw)
                            log("DEBUG", f"  host {host_name} {nic['name']}: "
                                         f"mac not in mac_map, using CDP -> {sw_ip} {port}")

                # OOB link -> rename interface to iLO/iLO-2 BEFORE cabling
                final_name = nic["name"]
                if kind == "mgmt":
                    new_name = _rename_host_interface(api, dev.id, nic["name"], "iLO")
                    if new_name:
                        final_name = new_name
                        summary["mgmt_cables"] += 1
                    else:
                        summary["data_cables"] += 1
                elif kind == "data":
                    summary["data_cables"] += 1
                else:
                    continue  # no switch found, skip

                # Now reconcile cable with the final name
                if hit:
                    cabled, _ = _sync_eth_cable_to_po(api, dev, iid, mac,
                                                      mac_map, switch_by_ip,
                                                      label_name=final_name)
                else:
                    # cable directly to the physical port from CDP
                    sw = (switch_by_ip or {}).get(sw_ip)
                    if not sw:
                        log("WARN", f"  host {dev.name}: switch {sw_ip} has no device")
                        continue
                    # normalize port name: GigabitEthernet1/0/1 -> Gi1/0/1,
                    # TenGigabitEthernet1/0/1 -> Te1/0/1
                    port_short = _short_intf(port)
                    sw_iface = api.dcim.interfaces.get(device_id=sw["dev_id"], name=port_short)
                    if not sw_iface:
                        log("WARN", f"  host {dev.name}: iface {port_short} not on {sw['name']}")
                        continue
                    marker = HOST_MGMT_MARKER if kind == "mgmt" else HOST_ETH_MARKER
                    label = f"{final_name} <-> {sw['name']} {port_short}"
                    cabled = _reconcile_cable(api, dev, iid, sw_iface.id, marker, label)
                if cabled:
                    seen_macs.add(mac)
            except Exception as e:
                log("WARN", f"  host {dev.name} {nic.get('name')} eth cabling failed: {e}")

    log("INFO", f"  host ethernet: {summary['hosts']} hosts, "
                f"{summary['data_cables']} data + {summary['mgmt_cables']} mgmt cables, "
                f"{summary['skipped']} skipped")
    return summary


# ── iLO cabling (OOB switch) ──────────────────────────────────────────────────

def _ensure_ilo_interface(api, dev_id, name="iLO", mac=None):
    """Create/update the iLO interface on a host device. Returns iface id."""
    existing = api.dcim.interfaces.get(device_id=dev_id, name=name)
    desc = f"MAC={_norm_mac(mac)}" if mac else ""
    payload = {"device": dev_id, "name": name, "type": "1000base-t",
               "enabled": True, "description": desc[:200], "mgmt_only": True}
    if existing:
        api.dcim.interfaces.update([{"id": existing.id, **payload}])
        return existing.id
    return api.dcim.interfaces.create(payload).id


def sync_ilo_cabling(host_adapters, mac_map=None, switch_by_ip=None,
                     host_port_map=None):
    """Ensure iLO interfaces + cables for all collected vCenter hosts.

    iLO is the management port (Dedicated Network Port) on the host. Its MAC
    is collected from the vmnic that maps to an OOB switch (via host_port_map
    or mac_map). Returns a summary dict.
    """
    api = get_netbox()
    summary = {"hosts": 0, "ilo_cables": 0, "skipped": 0}

    dev_by_name = {}
    for d in api.dcim.devices.filter():
        dev_by_name.setdefault((getattr(d, "name", "") or "").lower(), d)

    for ha in host_adapters or []:
        host_name = ha.get("host_name")
        dev = _resolve_host_device_cached(dev_by_name, host_name)
        if not dev:
            log("WARN", f"  host ilo: no NetBox device for {host_name} — skip")
            summary["skipped"] += 1
            continue
        summary["hosts"] += 1

        # find the iLO MAC: look for a vmnic that maps to an OOB switch
        ilo_mac = None
        ilo_sw_ip = None
        ilo_port = None
        for nic in ha.get("nics", []):
            mac = _norm_mac(nic.get("mac"))
            if not mac:
                continue
            # try host_port_map (CDP) first — it gives the physical port
            cdp_hit = (host_port_map or {}).get((host_name, nic["name"]))
            if cdp_hit:
                sw_name, sw_ip, port = cdp_hit
                sw = (switch_by_ip or {}).get(sw_ip)
                if sw and _get_switch_type(sw) == "mgmt":
                    ilo_mac = mac
                    ilo_sw_ip = sw_ip
                    ilo_port = port
                    break
            # fallback: try mac_map
            hit = (mac_map or {}).get(mac)
            if hit:
                sw_ip, port, _vid = hit
                sw = (switch_by_ip or {}).get(sw_ip)
                if sw and _get_switch_type(sw) == "mgmt":
                    ilo_mac = mac
                    ilo_sw_ip = sw_ip
                    ilo_port = port
                    break

        if not ilo_mac:
            log("DEBUG", f"  host {host_name}: no iLO MAC in OOB mac_map")
            continue

        # ensure iLO interface
        iid = _ensure_ilo_interface(api, dev.id, name="iLO", mac=ilo_mac)

        # cable iLO -> OOB switch
        sw = (switch_by_ip or {}).get(ilo_sw_ip)
        if not sw:
            log("WARN", f"  host {dev.name}: switch {ilo_sw_ip} has no device")
            continue
        port_short = _short_intf(ilo_port)
        sw_iface = api.dcim.interfaces.get(device_id=sw["dev_id"], name=port_short)
        if not sw_iface:
            log("WARN", f"  host {dev.name}: iface {port_short} not on {sw['name']}")
            continue
        label = f"iLO <-> {sw['name']} {port_short}"
        cabled = _reconcile_cable(api, dev, iid, sw_iface.id, HOST_MGMT_MARKER, label)
        if cabled:
            summary["ilo_cables"] += 1

    log("INFO", f"  host ilo: {summary['hosts']} hosts, "
                f"{summary['ilo_cables']} ilo cables, "
                f"{summary['skipped']} skipped")
    return summary
