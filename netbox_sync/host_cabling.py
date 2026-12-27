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
from netbox_sync import change_log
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


def _is_port_channel(port):
    """True for switch port-channel names (uplinks, never host access ports)."""
    p = (port or "").strip().lower()
    return p.startswith("po") or p.startswith("port-channel")


def _cdp_lookup(host_port_map, host_name, nic_name):
    """Find the CDP port-map entry for a host NIC (fqdn or short name)."""
    if not host_port_map or not host_name:
        return None
    short = host_name.split(".")[0].lower()
    for key in ((host_name, nic_name), (short, nic_name)):
        if key in host_port_map:
            return host_port_map[key]
    for (hn, vm), val in host_port_map.items():
        if vm == nic_name and (hn or "").split(".")[0].lower() == short:
            return val
    return None


def _unique_iface_name(api, dev_id, base_name):
    """Return base_name, base_name-2, ... — the first not present on the device."""
    candidate = base_name
    n = 2
    while api.dcim.interfaces.get(device_id=dev_id, name=candidate):
        candidate = f"{base_name}-{n}"
        n += 1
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
    """As _resolve_host_device but against a prefetched name->device map.

    Only exact (fqdn or short) case-insensitive matches are accepted. A
    substring fallback is unsafe: a host named by IP (e.g. a vCenter host whose
    name is its management address) would match any device whose name contains
    part of that address.
    """
    if not host_name:
        return None
    short = host_name.split(".")[0].lower()
    return dev_by_name.get(host_name.lower()) or dev_by_name.get(short)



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
        prev = mine.description or ""
        api.dcim.cables.update([{"id": mine.id, "a_terminations": term_a,
                                 "b_terminations": term_b, "description": desc}])
        _record_cable_change(host_dev, label, "moved", before=prev, after=desc,
                             cable_id=mine.id, marker=marker)
        return True

    # No marked cable on the host iface yet. A marked cable already sitting on
    # the peer (FC port reused across runs/hosts) must be moved, not duplicated.
    peer_marked = next((c for c in marked if peer_iface_id in set(_cable_iface_ids(c))), None)
    if peer_marked:
        if any(touches(c, host_iface_id, peer_iface_id) for c in unmarked):
            log("DEBUG", f"  host {host_dev.name}: manual cable blocks {label}")
            return False
        prev = peer_marked.description or ""
        api.dcim.cables.update([{"id": peer_marked.id, "a_terminations": term_a,
                                 "b_terminations": term_b, "description": desc}])
        _record_cable_change(host_dev, label, "moved", before=prev, after=desc,
                             cable_id=peer_marked.id, marker=marker)
        return True

    if any(touches(c, host_iface_id, peer_iface_id) for c in unmarked):
        log("DEBUG", f"  host {host_dev.name}: manual cable present, skip {label}")
        return False
    cable = api.dcim.cables.create({"a_terminations": term_a, "b_terminations": term_b,
                                    "description": desc})
    _record_cable_change(host_dev, label, "created", after=desc,
                         cable_id=getattr(cable, "id", None), marker=marker)
    return True


_COVERAGE_BY_MARKER = {
    "netbox-sync: host data": "host data", "netbox-sync: host mgmt": "iLO",
    "netbox-sync: fc host": "FC",
}


def _record_cable_change(host_dev, label, action, *, before="", after="",
                         cable_id=None, marker=""):
    """Write one change-log row for a cable this module created or moved."""
    peer = ""
    if "<->" in label:
        peer = label.split("<->", 1)[1].strip().split(" ")[0]
    change_log.record("cable", action, getattr(host_dev, "name", "?"),
                      device_id=getattr(host_dev, "id", None),
                      peer_device=peer or None, object_desc=label,
                      before=before, after=after,
                      details={"cable_id": cable_id, "marker": marker,
                               "kind": _COVERAGE_BY_MARKER.get(marker, "cable")})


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

    Descriptions look like '... F-Port 50:00:00:00:00:00:00:01' or carry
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


# ── host ethernet cabling (vmnic -> ToR/Core physical access port) ──────────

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
    dev_by_serial = {}
    for d in api.dcim.devices.filter():
        nm = (getattr(d, "name", "") or "").lower()
        if nm:
            dev_by_name.setdefault(nm, d)
        # Fallback identity for vCenters that name a host by its IP: match the
        # hardware serial instead. Only server-role devices qualify, and an
        # ambiguous serial is ignored.
        sn = (getattr(d, "serial", "") or "").strip().lower()
        slug = getattr(getattr(d, "role", None), "slug", None)
        if sn and (not slug or slug == "server"):
            dev_by_serial.setdefault(sn, []).append(d)

    for ha in host_adapters or []:
        host_name = ha.get("host_name")
        dev = _resolve_host_device_cached(dev_by_name, host_name)
        if not dev:
            sn = (ha.get("host_serial") or "").strip().lower()
            cands = dev_by_serial.get(sn) or []
            if len(cands) == 1:
                dev = cands[0]
                log("INFO", f"  host ethernet: {host_name} matched by serial "
                            f"{sn} -> {dev.name}")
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

                # A vmnic is a data NIC by definition — never rename it to iLO.
                iid = _ensure_host_interface(api, dev.id, nic["name"],
                                             mac=mac, kind="eth",
                                             speed_mb=speed_mb)

                # Evidence for the physical access port. vCenter CDP is
                # authoritative; the switch MAC table is only a fallback and
                # must be a physical port on a data switch (a host MAC seen on
                # an OOB port-channel is flooding noise, not a host link).
                sw_ip = port = None
                cdp_hit = _cdp_lookup(host_port_map, host_name, nic["name"])
                if cdp_hit:
                    _sw_name, sw_ip, port = cdp_hit
                else:
                    hit = (mac_map or {}).get(mac)
                    if hit:
                        hit_ip, hit_port, _vid = hit
                        sw = (switch_by_ip or {}).get(hit_ip)
                        if _is_port_channel(hit_port):
                            log("DEBUG", f"  host {dev.name} {nic['name']}: "
                                         f"mac {mac} seen on uplink {hit_port} — ignore")
                        elif not sw:
                            log("DEBUG", f"  host {dev.name} {nic['name']}: "
                                          f"switch {hit_ip} has no device")
                        elif _get_switch_type(sw) == "mgmt":
                            log("DEBUG", f"  host {dev.name} {nic['name']}: "
                                         f"mac {mac} seen on OOB {sw['name']} "
                                         f"{hit_port} — ignore")
                        else:
                            sw_ip, port = hit_ip, hit_port

                if not sw_ip:
                    continue

                sw = (switch_by_ip or {}).get(sw_ip)
                if not sw:
                    log("WARN", f"  host {dev.name}: switch {sw_ip} has no device")
                    continue
                port_short = _short_intf(port)
                sw_iface = api.dcim.interfaces.get(device_id=sw["dev_id"],
                                                   name=port_short)
                if not sw_iface:
                    log("WARN", f"  host {dev.name}: iface {port_short} "
                                f"not on {sw['name']}")
                    continue
                label = f"{nic['name']} <-> {sw['name']} {port_short}"
                if _reconcile_cable(api, dev, iid, sw_iface.id,
                                    HOST_ETH_MARKER, label):
                    summary["data_cables"] += 1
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
    from netbox_sync.netbox import ensure_interface_mac
    existing = api.dcim.interfaces.get(device_id=dev_id, name=name)
    desc = f"MAC={_norm_mac(mac)}" if mac else ""
    payload = {"device": dev_id, "name": name, "type": "1000base-t",
               "enabled": True, "description": desc[:200], "mgmt_only": True}
    if existing:
        api.dcim.interfaces.update([{"id": existing.id, **payload}])
        iface_id = existing.id
    else:
        existing = api.dcim.interfaces.create(payload)
        iface_id = existing.id
    if mac and iface_id:
        try:
            ensure_interface_mac("dcim.interface", iface_id, mac,
                                 description="netbox-sync: iLO BMC",
                                 iface_obj=existing, api=api)
        except Exception:
            pass
    return iface_id


def sync_ilo_cabling(ilo_records, mac_map=None, switch_by_ip=None,
                     vmnic_macs=None):
    """Ensure iLO/BMC interfaces + cables from real BMC evidence.

    iLO is a dedicated management port with its *own* MAC — never a vmnic MAC.
    ``ilo_records`` is a list of Redfish probe dicts:
        [{"hostname": "esxi-09", "ilo_mac": "02:00:...", "ip": "198.51.100.46"}]
    The BMC MAC is located on a physical switch port via the switch MAC table;
    the iLO interface is created even when no port is found (inventory only).

    A record whose MAC is also a host vmnic MAC (HPE shared/flexible-LOM NIC)
    is ignored: cabling it would duplicate the host data link. Port-channels
    and uplinks are never host links either.

    Returns a summary dict.
    """
    api = get_netbox()
    summary = {"hosts": 0, "ilo_ifaces": 0, "ilo_cables": 0, "skipped": 0,
               "no_port": 0, "shared": 0}
    vmnic_macs = {m.lower() for m in (vmnic_macs or ())}

    # BMCs report a short HostName ("esxi-09") while a NetBox device may be
    # named with the fqdn ("esxi-07.example.com"), so index both forms.
    dev_by_name = {}
    dev_by_short = {}
    for d in api.dcim.devices.filter():
        nm = (getattr(d, "name", "") or "").lower()
        if not nm:
            continue
        dev_by_name.setdefault(nm, d)
        dev_by_short.setdefault(nm.split(".")[0], d)

    for rec in ilo_records or []:
        host_name = rec.get("hostname") or rec.get("host_name")
        dev = (_resolve_host_device_cached(dev_by_name, host_name)
               or dev_by_short.get((host_name or "").split(".")[0].lower()))
        if not dev:
            log("DEBUG", f"  host ilo: no NetBox device for {host_name} — skip")
            summary["skipped"] += 1
            continue
        summary["hosts"] += 1

        ilo_mac = _norm_mac(rec.get("ilo_mac"))
        if not ilo_mac:
            log("DEBUG", f"  host {dev.name}: BMC exposes no iLO MAC — skip")
            summary["skipped"] += 1
            continue
        if ilo_mac in vmnic_macs:
            # Shared/flexible-LOM: the BMC uses a host NIC's MAC, so this is
            # not a dedicated management port (the data pass already cables it).
            log("INFO", f"  host {dev.name}: BMC MAC {ilo_mac} is a host vmnic "
                        f"MAC (shared port) — no iLO cable")
            summary["shared"] += 1
            continue

        # Reuse the existing iLO interface whose description carries this MAC,
        # otherwise allocate the next free name (iLO, iLO-2, ...).
        name = None
        for iface in api.dcim.interfaces.filter(device_id=dev.id):
            desc = (getattr(iface, "description", "") or "")
            if desc.startswith("MAC=") and ilo_mac in desc.lower():
                name = iface.name
                break
        if not name:
            name = _unique_iface_name(api, dev.id, "iLO")
        iid = _ensure_ilo_interface(api, dev.id, name=name, mac=ilo_mac)
        summary["ilo_ifaces"] += 1

        hit = (mac_map or {}).get(ilo_mac)
        if not hit:
            log("DEBUG", f"  host {dev.name}: iLO mac {ilo_mac} not on any switch port")
            summary["no_port"] += 1
            continue
        sw_ip, port, _vid = hit
        if _is_port_channel(port):
            log("DEBUG", f"  host {dev.name}: iLO mac {ilo_mac} seen on uplink "
                         f"{port} — ignore")
            summary["no_port"] += 1
            continue

        sw = (switch_by_ip or {}).get(sw_ip)
        if not sw:
            log("WARN", f"  host {dev.name}: switch {sw_ip} has no device")
            summary["no_port"] += 1
            continue
        if _get_switch_type(sw) != "mgmt":
            # Sites without a dedicated OOB box terminate iLO on the mgmt VLAN
            # of the site switch; the dedicated BMC MAC and the access-port
            # evidence are what matter here, not the switch's name.
            log("INFO", f"  host {dev.name}: iLO mac {ilo_mac} on site switch "
                        f"{sw['name']} {port} (management VLAN)")
        port_short = _short_intf(port)
        sw_iface = api.dcim.interfaces.get(device_id=sw["dev_id"], name=port_short)
        if not sw_iface:
            log("WARN", f"  host {dev.name}: iface {port_short} not on {sw['name']}")
            summary["no_port"] += 1
            continue

        label = f"{name} <-> {sw['name']} {port_short}"
        if _reconcile_cable(api, dev, iid, sw_iface.id, HOST_MGMT_MARKER, label):
            summary["ilo_cables"] += 1

    log("INFO", f"  host ilo: {summary['hosts']} hosts, {summary['ilo_ifaces']} iLO "
                f"interfaces, {summary['ilo_cables']} cables, "
                f"{summary['no_port']} without switch port, "
                f"{summary['shared']} shared-NIC, {summary['skipped']} skipped")
    return summary
