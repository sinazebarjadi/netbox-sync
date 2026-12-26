"""FortiGate firewalls: REST API session (identity/interfaces/VLANs) plus
SSH extras (LLDP neighbors, SFP transceivers)."""
import re
import time

import requests
from netmiko import ConnectHandler

from netbox_sync import netbox
from netbox_sync.config import (FORTIGATE_USER, FORTIGATE_PASS, FORTIGATE_PORT,
                                FORTIGATE_SSH_PORT, resolve_collector_profile, log)
from netbox_sync.models import FORTIGATE_MODEL_MAP
from netbox_sync.utils import (normalize_model, _invalid_serial,
                                _make_add_item, is_port_open, mount_mss_adapter)
from netbox_sync.report import classify_error, record_probe_failure

class FortiGateAuthError(RuntimeError):
    """Session login rejected / not honored — credentials wrong."""

# ── REST API session + mappers ───────────────────────────────────────────────

class FortiGateSession:
    """FortiOS session-based auth: POST /logincheck with admin username and
    secretkey to obtain session cookies (the documented username/password
    alternative to api-user tokens). Re-logs in on 401 (expired session)."""

    def __init__(self, ip, port, timeout=30, credentials=None):
        creds, resolved_port, _, _ = resolve_collector_profile(
            "fortigate", ip, (FORTIGATE_USER, FORTIGATE_PASS), FORTIGATE_PORT, FORTIGATE_SSH_PORT)
        effective_port = resolved_port if port in (None, FORTIGATE_PORT) else port
        self.base = f"https://{ip}:{effective_port}"
        self.s = requests.Session()
        self.s.verify = False
        mount_mss_adapter(self.s)
        self.timeout = timeout
        self.username, self.password = credentials or creds
        try:
            self._login()
        except Exception:
            self.s.close()
            raise

    def _login(self):
        r = self.s.post(f"{self.base}/logincheck",
                        data={"username": getattr(self, "username", FORTIGATE_USER),
                              "secretkey": getattr(self, "password", FORTIGATE_PASS)},
                        timeout=self.timeout)
        # post-login-banner flow (if enabled) requires a disclaimer confirm
        if "logindisclaimer" in r.text:
            self.s.post(f"{self.base}/logindisclaimer",
                        data={"confirm": 1}, timeout=self.timeout)

    def get(self, path):
        r = self.s.get(f"{self.base}{path}", timeout=self.timeout)
        if r.status_code == 401:
            self._login()
            r = self.s.get(f"{self.base}{path}", timeout=self.timeout)
            if r.status_code == 401:
                raise FortiGateAuthError(
                    "FortiGate auth rejected — check FORTIGATE_USER/FORTIGATE_PASS")
        r.raise_for_status()
        return r.json()

    def get_text(self, path):
        r = self.s.get(f"{self.base}{path}", timeout=self.timeout)
        if r.status_code == 401:
            self._login()
            r = self.s.get(f"{self.base}{path}", timeout=self.timeout)
        r.raise_for_status()
        return r.text

    def close(self):
        self.s.close()

def _fg_status(data):
    """Map /monitor/system/status JSON to identity fields. FortiOS puts the
    serial at TOP level and splits the model into model_name/model_number
    (7.2.x); older builds nest serial_number inside results."""
    results = data.get("results") or data
    model_name   = (results.get("model_name") or "").strip()
    model_number = (results.get("model_number") or "").strip()
    if model_name and model_number:
        model = f"{model_name} {model_number}"       # "FortiGate 1800F"
    else:
        model = (results.get("model") or model_number or model_name or None)
    return {
        "hostname": results.get("hostname"),
        "serial":   data.get("serial") or results.get("serial_number"),
        "model":    model,
        "version":  data.get("version") or results.get("version"),
    }

def _fg_speed(m):
    s = str(m.get("speed") or "")
    digits = re.match(r'^(\d+)', s)
    return int(digits.group(1)) if digits else None

def _fg_interfaces(monitor_data, cmdb_data):
    """Merge /monitor/system/interface (link/speed) with /cmdb config.
    Monitor only reports base interfaces (no VLAN subinterfaces on FortiOS
    7.x), so cmdb vlan rows absent from monitor are unioned in."""
    mon = monitor_data.get("results") or {}
    cfg = cmdb_data.get("results") or []
    cfg_by_name = {c.get("name"): c for c in cfg if isinstance(c, dict)}
    ports = []
    for name, m in mon.items():
        if not isinstance(m, dict): continue
        c = cfg_by_name.get(name, {})
        ports.append({
            "name": name,
            "link": bool(m.get("link")),
            "speed_mbps": _fg_speed(m),
            "mac": (m.get("mac") or m.get("macaddr") or m.get("hwaddr")
                    or c.get("macaddr") or "").strip(),
            "type": c.get("type") or "",
            "ip": c.get("ip") or "",
            "vlanid": c.get("vlanid"),
            "parent": c.get("interface") or "",
            "alias": c.get("alias") or "",
            "members": [],
        })
    for c in cfg:
        if not isinstance(c, dict): continue
        if c.get("type") != "vlan" or c.get("name") in mon:
            continue
        ports.append({
            "name": c.get("name"),
            "link": True,   # configured subinterface; monitor has no stats
            "speed_mbps": None,
            "type": "vlan",
            "ip": c.get("ip") or "",
            "vlanid": c.get("vlanid"),
            "parent": c.get("interface") or "",
            "alias": c.get("alias") or "",
            "members": [],
        })
    # Aggregates are not reported by monitor either — add them from cmdb so
    # subinterfaces/members have parents to link to.
    for c in cfg:
        if not isinstance(c, dict): continue
        if c.get("type") != "aggregate" or c.get("name") in mon:
            continue
        ports.append({
            "name": c.get("name"),
            "link": True,
            "speed_mbps": None,
            "type": "lag",
            "ip": c.get("ip") or "",
            "vlanid": None,
            "parent": "",
            "alias": c.get("alias") or "",
            "members": [m.get("interface-name") for m in (c.get("member") or [])
                        if m.get("interface-name")],
        })
    return ports

def _fg_vlans(cmdb_data):
    out = []
    for c in (cmdb_data.get("results") or []):
        if not isinstance(c, dict): continue
        if c.get("type") == "vlan" and c.get("vlanid") is not None:
            out.append({"vid": int(c["vlanid"]),
                        "name": c.get("name") or f"VLAN{int(c['vlanid']):04d}",
                        "status": "active"})
    return out

def _fg_interface_type(speed_mbps):
    return {100: "100base-tx", 1000: "1000base-t",
            10000: "10gbase-t", 25000: "25gbase-x-sfp28",
            40000: "40gbase-x-qsfpp"}.get(speed_mbps, "other")


# ── firewall NAT mappers (VIPs + IP pools) ───────────────────────────────────

def _names(objs):
    return [o.get("name") for o in (objs or []) if isinstance(o, dict) and o.get("name")]

def _fg_firewall_vips(data):
    out = []
    for v in (data.get("results") or []):
        mapped = [m.get("range") for m in (v.get("mappedip") or [])
                  if isinstance(m, dict)]
        out.append({
            "kind": "vip", "name": v.get("name"),
            "extip": v.get("extip"), "extport": v.get("extport"),
            "mappedip": mapped, "mappedport": v.get("mappedport"),
            "protocol": v.get("protocol"),
            "portforward": v.get("portforward"), "status": v.get("status"),
        })
    return out

def _fg_firewall_ippools(data):
    return [{"kind": "pool", "name": p.get("name"), "type": p.get("type"),
             "startip": p.get("startip"), "endip": p.get("endip")}
            for p in (data.get("results") or [])]


def _pick_fg_proposal(proposal_str):
    """Pick first NetBox-supported (enc, auth) tuple from a FortiGate proposal string."""
    from netbox_sync.vpn_sync import parse_proposal_token
    for tok in re.split(r"[\s,;]+", str(proposal_str or "").strip()):
        if not tok:
            continue
        enc, auth = parse_proposal_token(tok)
        if enc and (auth or enc.endswith("-gcm")):
            return enc, auth
    return None, None


def _fg_ipsec_tunnels(phase1_data, phase2_data, monitor_data, *, ports=None, cmdb_iface_data=None):
    """Normalize FortiOS IPsec phase1/phase2/monitor results into vpn_sync tunnel dicts."""
    from netbox_sync.vpn_sync import norm_dh

    p2_by_p1 = {}
    for p2 in ((phase2_data or {}).get("results") or []):
        if isinstance(p2, dict) and p2.get("phase1name"):
            p2_by_p1.setdefault(p2["phase1name"], []).append(p2)

    mon_by_name = {}
    for m in ((monitor_data or {}).get("results") or []):
        if isinstance(m, dict) and m.get("name"):
            mon_by_name[m["name"]] = m

    iface_status = {}
    for c in ((cmdb_iface_data or {}).get("results") or []):
        if isinstance(c, dict) and c.get("name"):
            iface_status[c["name"]] = str(c.get("status") or "").strip().lower()

    port_ips = {}
    for p in (ports or ()):
        ip_raw = str(p.get("ip") or "").split(" ", 1)[0].strip()
        if ip_raw and ip_raw != "0.0.0.0" and p.get("name"):
            port_ips[p["name"]] = ip_raw

    tunnels = []
    for p1 in ((phase1_data or {}).get("results") or []):
        if not isinstance(p1, dict):
            continue
        name = (p1.get("name") or "").strip()
        if not name:
            continue
        p1_type = str(p1.get("type") or "static").strip().lower()
        remote_gw = str(p1.get("remote-gw") or "").strip()
        remote_fqdn = str(p1.get("remotegw-fqdn") or "").strip()
        if p1_type == "dynamic" and (not remote_gw or remote_gw == "0.0.0.0") and not remote_fqdn:
            continue

        local_iface = (p1.get("interface") or "").strip()
        local_gw = str(p1.get("local-gw") or "").strip()
        if not local_gw or local_gw == "0.0.0.0":
            local_gw = port_ips.get(local_iface, "")

        ike_enc, ike_auth = _pick_fg_proposal(p1.get("proposal"))
        ike_dh = norm_dh(p1.get("dhgrp"))
        ike_ver = 2 if str(p1.get("ike-version") or "1").strip() == "2" else 1
        ike_mode = str(p1.get("mode") or "main").strip().lower()
        auth_raw = str(p1.get("authmethod") or p1.get("peertype") or "").lower()
        auth_method = "certificates" if "signature" in auth_raw else "preshared-keys"

        ike = None
        if ike_enc and ike_dh:
            ike = {
                "version": ike_ver,
                "mode": ike_mode,
                "auth_method": auth_method,
                "encryption": ike_enc,
                "authentication": ike_auth,
                "dh_group": ike_dh,
                "lifetime": p1.get("keylife"),
            }

        p2_list = p2_by_p1.get(name, [])
        ipsec = None
        selectors = []
        for p2 in p2_list:
            src_sub = str(p2.get("src-subnet") or "").strip()
            dst_sub = str(p2.get("dst-subnet") or "").strip()
            if src_sub or dst_sub:
                selectors.append(f"{src_sub or 'any'} -> {dst_sub or 'any'}")
            if ipsec is None:
                p2_enc, p2_auth = _pick_fg_proposal(p2.get("proposal"))
                if p2_enc:
                    pfs_enabled = str(p2.get("pfs") or "enable").strip().lower() != "disable"
                    ipsec = {
                        "mode": "esp",
                        "encryption": p2_enc,
                        "authentication": p2_auth,
                        "pfs_group": norm_dh(p2.get("dhgrp")) if pfs_enabled else None,
                        "lifetime_seconds": p2.get("keylifeseconds"),
                    }

        mon = mon_by_name.get(name) or {}
        proxies = mon.get("proxyid") or []
        sa_up = any(str(pr.get("status") or "").lower() == "up" for pr in proxies if isinstance(pr, dict))
        sa_state = "up" if sa_up else ("down" if mon or proxies else "idle")
        admin_down = iface_status.get(name) == "down"

        terms = [{
            "is_local": True,
            "interface": local_iface,
            "virtual_interface": name,
            "enabled": not admin_down,
            "outside_ip": local_gw,
            "role": "peer",
        }]
        if remote_gw and remote_gw != "0.0.0.0":
            terms.append({"outside_ip": remote_gw, "role": "peer"})

        peer_label = remote_gw or remote_fqdn or p1_type
        comment_lines = [f"SA state: {sa_state}"]
        if p1.get("comments"):
            comment_lines.append(f"Comments: {p1['comments']}")
        if selectors:
            comment_lines.append("Phase2 selectors: " + "; ".join(selectors[:10]))

        tunnels.append({
            "name": name,
            "group": "FortiGate IPsec",
            "encapsulation": "ipsec-tunnel",
            "status": "disabled" if admin_down else "active",
            "description": f"peer={peer_label} iface={local_iface or '-'} sa={sa_state}",
            "comments": "\n".join(comment_lines),
            "ike": ike,
            "ipsec": ipsec,
            "terminations": terms,
        })
    return tunnels


def _fg_ha(stats_data, checksums_data, ha_cfg_data):
    """Build the HA picture from /monitor/system/ha-statistics (units),
    /monitor/system/ha-checksums (roles) and /cmdb/system/ha (group/mode)."""
    cfg = ha_cfg_data.get("results") or {}
    primary_serials = {r.get("serial_no")
                       for r in (checksums_data.get("results") or [])
                       if r.get("is_manage_primary") or r.get("is_root_primary")}
    units = []
    primary_hostname = None
    for r in (stats_data.get("results") or []):
        serial = r.get("serial_no")
        is_primary = serial in primary_serials
        units.append({"hostname": r.get("hostname"), "serial": serial,
                      "is_primary": is_primary})
        if is_primary and not primary_hostname:
            primary_hostname = r.get("hostname")
    primary_serial = next(iter(primary_serials), None)
    if primary_serial is None and units:
        primary_serial = units[0]["serial"]
    return {
        "clustered": len(units) > 1,
        "group_name": cfg.get("group-name") or "",
        "group_id": cfg.get("group-id"),
        "mode": cfg.get("mode") or "",
        "primary_serial": primary_serial,
        "primary_hostname": primary_hostname or (units[0]["hostname"] if units else None),
        "units": units,
    }


def _fg_fhrp_groups(ha, cmdb_iface_data, ports, mgmt_ip, *, hostname=None):
    """Build FHRPGroup payloads for FortiGate FGCP HA clusters and interface VRRP."""
    groups = []
    if ha and ha.get("clustered") and len(ha.get("units") or []) >= 2:
        carrier = None
        for p in (ports or ()):
            if (p.get("ip") or "").split(" ", 1)[0] == mgmt_ip:
                carrier = p.get("name")
                break
        cluster_label = (ha.get("group_name") or ha.get("primary_hostname") or hostname or mgmt_ip or "").strip()
        try:
            gid = max(0, min(65535, int(ha.get("group_id") or 0)))
        except (TypeError, ValueError):
            gid = 0
        assignments = []
        for idx, u in enumerate(ha["units"]):
            is_pri = bool(u.get("is_primary"))
            assignments.append({
                "device_name": u.get("hostname"),
                "serial": u.get("serial"),
                "interface": carrier if is_pri else "mgmt",
                "priority": 200 if is_pri else max(10, 100 - idx * 10),
            })
        groups.append({
            "name": f"HA: {cluster_label}",
            "protocol": "other",
            "group_id": gid,
            "description": f"FortiGate FGCP HA ({ha.get('mode') or 'a-p'}) VIP {mgmt_ip}",
            "vips": [mgmt_ip] if mgmt_ip else [],
            "assignments": assignments,
            "prune_missing": True,
        })

    for c in ((cmdb_iface_data or {}).get("results") or []):
        if not isinstance(c, dict):
            continue
        iface_name = (c.get("name") or "").strip()
        if not iface_name:
            continue
        for vr in (c.get("vrrp") or []):
            if not isinstance(vr, dict):
                continue
            if str(vr.get("status") or "enable").strip().lower() == "disable":
                continue
            vrip = str(vr.get("vrip") or "").split("/", 1)[0].strip()
            if not vrip or vrip == "0.0.0.0":
                continue
            try:
                vrid = int(vr.get("vrid") or 0)
            except (TypeError, ValueError):
                continue
            if not (1 <= vrid <= 255):
                continue
            ver = "vrrp3" if str(vr.get("version") or "2").strip() == "3" else "vrrp2"
            prio = vr.get("priority")
            groups.append({
                "name": f"VRRP grp-{vrid} ({vrip})",
                "protocol": ver,
                "group_id": vrid,
                "description": f"FortiGate VRRP {vrip} on {iface_name}",
                "vips": [vrip],
                "assignments": [{
                    "device_name": hostname or (ha or {}).get("primary_hostname"),
                    "interface": iface_name,
                    "priority": prio if prio is not None else 100,
                }],
            })
    return groups

# ── SSH extras (LLDP + transceivers) ─────────────────────────────────────────

# FortiOS prints command failures INLINE (netmiko sees no exception) —
# detect them instead of silently parsing an error page to zero rows.
_FG_CMD_FAIL = re.compile(r'(Unknown action|Command fail|command parse error)',
                          re.IGNORECASE)

def _ssh_run_or_none(sess, command, label):
    """Run a FortiOS command; return None (with an informative WARN) when the
    command errors or is rejected/unsupported on this device."""
    try:
        out = sess.run(command)
    except Exception as exc:
        log("WARN", f"  {label} failed: {exc}")
        return None
    if _FG_CMD_FAIL.search(out or ""):
        log("WARN", f"  {label} not available on this device (command rejected)")
        return None
    return out

class FortiGateSSHSession:
    def __init__(self, ip, timeout=20):
        self.ip = ip
        self.timeout = timeout
        self.conn = None

    def login(self):
        creds, _, ssh_port, _ = resolve_collector_profile(
            "fortigate", self.ip, (FORTIGATE_USER, FORTIGATE_PASS), FORTIGATE_PORT, FORTIGATE_SSH_PORT)
        self.conn = ConnectHandler(
            device_type="fortinet", host=self.ip, port=ssh_port or FORTIGATE_SSH_PORT,
            username=creds[0], password=creds[1],
            conn_timeout=self.timeout, auth_timeout=self.timeout,
            banner_timeout=self.timeout)

    def run(self, command):
        if not self.conn:
            raise RuntimeError("SSH session not open")
        return self.conn.send_command(command, read_timeout=self.timeout)

    def logout(self):
        try:
            if self.conn:
                self.conn.disconnect()
        except Exception: pass
        self.conn = None

def _parse_lldp_summary(text):
    """Parse `diagnose lldp neighbor-summary` into CDP-shaped neighbors."""
    entries = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("-") or re.match(r'^Port\s', s):
            continue
        m = re.match(r'^(\S+)\s+([0-9a-fA-F:]{17})\s+(.+?)\s+([A-Z,]+)\s+(\d+)\s+(\S+)$', s)
        if not m: continue
        entries.append({"device_id": m.group(3), "platform": "",
                        "local_intf": m.group(1), "remote_intf": m.group(6),
                        "ip": None})
    return entries

def _parse_ifconfig_a(text):
    """Parse `fnsysctl ifconfig -a` blocks: interface name -> MAC
    (lowercase colon form)."""
    out = {}
    for line in text.splitlines():
        m = re.match(r'^(.+?)\tLink encap:Ethernet\s+HWaddr\s+([0-9A-Fa-f:]{17})', line)
        if m:
            out[m.group(1).strip()] = m.group(2).lower()
    return out

def _parse_transceivers(text):
    """Parse `diagnose sys transceiver list`: per-port vendor/part/serial."""
    rows = []
    cur = None
    for line in text.splitlines():
        s = line.strip()
        m = re.match(r'^Port\s+(\d+)\s*:', s)
        if m:
            if cur: rows.append(cur)
            cur = {"port": int(m.group(1))}
            continue
        if cur is None: continue
        m = re.match(r'^(Vendor|Part Number|Serial Number)\s*:\s*(.+)$', s)
        if m:
            key = m.group(1).lower().replace(" ", "_")
            cur[key] = m.group(2).strip()
    if cur: rows.append(cur)
    return rows

# ── probe + collect ──────────────────────────────────────────────────────────

def probe_fortigate(ip, retries=2, retry_delay=3):
    creds, port, _, _ = resolve_collector_profile(
        "fortigate", ip, (FORTIGATE_USER, FORTIGATE_PASS), FORTIGATE_PORT, FORTIGATE_SSH_PORT)
    if not (creds[0] and creds[1]):
        log("DEBUG", f"  no FortiGate basic-auth creds configured — skipping {ip}")
        return None
    for attempt in range(1, retries + 1):
        # One quick port check is enough for dead IPs (same reasoning as Cisco)
        if not is_port_open(ip, port, timeout=3, retries=1):
            if attempt < retries: time.sleep(retry_delay); continue
            record_probe_failure("FortiGate", ip, "unreachable",
                                 f"port {port} closed or timed out")
            return None
        try:
            status = _fg_status(
                FortiGateSession(ip, port).get("/api/v2/monitor/system/status"))
            if not (status.get("serial") or status.get("model")):
                raise RuntimeError("status yielded no serial/model")
            return {
                "ip": ip, "host": f"{ip}:{port}",
                "serial": status.get("serial"),
                "model": (normalize_model(status.get("model"), FORTIGATE_MODEL_MAP)
                          or status.get("model")),
                "hostname": (status.get("hostname")
                             or f"fortigate-{ip.replace('.', '-')}"),
                "manufacturer": "Fortinet",
                "firmware": status.get("version"),
            }
        except FortiGateAuthError:
            log("WARN", f"  FortiGate {ip}: auth rejected — skipping")
            record_probe_failure("FortiGate", ip, "no data", "authentication failure")
            return None
        except Exception as exc:
            if attempt < retries: time.sleep(retry_delay); continue
            record_probe_failure("FortiGate", ip, "no data", classify_error(exc))
            return None
    return None

def fortigate_collect(ip):
    creds, port, _, _ = resolve_collector_profile(
        "fortigate", ip, (FORTIGATE_USER, FORTIGATE_PASS), FORTIGATE_PORT, FORTIGATE_SSH_PORT)
    if not (creds[0] and creds[1]):
        raise RuntimeError(f"no FortiGate basic-auth creds configured")
    fg = FortiGateSession(ip, port, credentials=creds)
    status = _fg_status(fg.get("/api/v2/monitor/system/status"))
    mon = fg.get("/api/v2/monitor/system/interface")
    cmdb = fg.get("/api/v2/cmdb/system/interface?vdom=root")
    ports = _fg_interfaces(mon, cmdb)
    vlans = _fg_vlans(cmdb)
    log("INFO", f"  fortigate api: {len(ports)} interfaces, {len(vlans)} vlans")

    try:
        ha = _fg_ha(fg.get("/api/v2/monitor/system/ha-statistics"),
                    fg.get("/api/v2/monitor/system/ha-checksums"),
                    fg.get("/api/v2/cmdb/system/ha"))
        if ha["clustered"]:
            log("INFO", f"  ha cluster: {ha['group_name']} ({ha['mode']}), "
                        f"primary={ha['primary_hostname']}")
    except Exception as exc:
        ha = {"clustered": False, "group_name": "", "mode": "",
              "primary_serial": None, "primary_hostname": None, "units": []}
        log("WARN", f"  ha status collection failed: {exc}")

    firewall = {"vips": [], "ippools": []}
    for path, key, mapper in (
            ("/api/v2/cmdb/firewall/vip", "vips", _fg_firewall_vips),
            ("/api/v2/cmdb/firewall/ippool", "ippools", _fg_firewall_ippools)):
        try:
            firewall[key] = mapper(fg.get(f"{path}?vdom=root"))
        except Exception as exc:
            log("WARN", f"  firewall {key} collection failed: {exc}")
    log("INFO", f"  firewall: {len(firewall['vips'])} vips, "
                f"{len(firewall['ippools'])} pools")

    tunnels = []
    try:
        p1 = fg.get("/api/v2/cmdb/vpn.ipsec/phase1-interface?vdom=root")
        p2 = fg.get("/api/v2/cmdb/vpn.ipsec/phase2-interface?vdom=root")
        mon = fg.get("/api/v2/monitor/vpn/ipsec?vdom=root")
        tunnels = _fg_ipsec_tunnels(p1, p2, mon, ports=ports, cmdb_iface_data=cmdb)
        log("INFO", f"  vpn tunnels: {len(tunnels)} site-to-site IPsec tunnels")
    except Exception as exc:
        log("WARN", f"  vpn tunnel collection failed: {exc}")

    config_text = None
    try:
        raw_cfg = fg.get_text("/api/v2/monitor/system/config/backup?scope=global")
        if raw_cfg and ("#config-version=" in raw_cfg[:200] or "config system " in raw_cfg):
            config_text = raw_cfg
    except Exception as exc:
        log("DEBUG", f"  fortigate config backup skipped (using API state hash): {exc}")

    neighbors = []
    inventory = {}
    sess = FortiGateSSHSession(ip)
    try:
        sess.login()
        lldp_out = _ssh_run_or_none(sess, "diagnose lldp neighbor-summary", "lldp")
        if lldp_out is not None:
            neighbors = _parse_lldp_summary(lldp_out)
            log("INFO", f"  lldp neighbors: {len(neighbors)}")
        sfp_out = _ssh_run_or_none(sess, "diagnose sys transceiver list", "transceivers")
        if sfp_out is not None:
            add = _make_add_item(inventory)
            for row in _parse_transceivers(sfp_out):
                serial = row.get("serial_number")
                if _invalid_serial(serial): continue
                add(name=f"SFP Port {row.get('port')}",
                    manufacturer=row.get("vendor") or "Unknown",
                    part_number=row.get("part_number"), serial=serial,
                    description=f"Port={row.get('port')}",
                    role_id=netbox.get_or_create_inventory_role("SFP", "4caf50"))
            log("INFO", f"  transceivers: {len(inventory)}")
    except Exception as exc:
        log("WARN", f"  fortigate ssh failed for {ip}: {exc}")
    finally:
        try: sess.logout()
        except Exception: pass

    summary = {
        "serial": status.get("serial"),
        "model": (normalize_model(status.get("model"), FORTIGATE_MODEL_MAP)
                  or status.get("model")),
        "firmware": status.get("version"),
        "hostname": (status.get("hostname") or "").strip(),
        "port_count": len(ports),
    }
    fhrp_groups = _fg_fhrp_groups(
        ha, cmdb, ports, ip, hostname=summary["hostname"] or (ha or {}).get("primary_hostname"))
    config_payload = config_text if config_text is not None else {
        "prefix_inventory_complete": bool(cmdb.get("results") and mon.get("results"))
            and all(not response.get("limit_reached") and response.get("status", "success") == "success"
                    for response in (cmdb, mon)),
        "ports": ports, "vlans": vlans, "firewall": firewall,
        "tunnels": tunnels, "fhrp": fhrp_groups,
    }
    return {"summary": summary, "ports": ports, "vlans": vlans,
            "neighbors": neighbors, "inventory": inventory, "ha": ha,
            "firewall": firewall, "tunnels": tunnels,
            "fhrp_groups": fhrp_groups, "config_payload": config_payload}

def _fortigate_iface_mac(ip, iface_name):
    """Fetch ONE interface's MAC via fnsysctl ifconfig "<name>".
    Deliberately per-interface: `ifconfig -a` pages long output in the
    fnsysctl context and hangs netmiko — the single-interface form is
    short and reliable. Only called during overlap disambiguation."""
    sess = FortiGateSSHSession(ip)
    try:
        sess.login()
        out = _ssh_run_or_none(sess, f'fnsysctl ifconfig "{iface_name}"',
                                 "ifconfig")
        if out is None:
            return None
        macs = _parse_ifconfig_a(out)
        return next(iter(macs.values()), None)
    finally:
        sess.logout()

# ── VLAN resolution (match against switch VLANs) ─────────────────────────────

def resolve_fortigate_vlans(site_vlan_index, vlans, get_mac, mac_lookup):
    """Match FortiGate VLANs to existing switch VLANs.
    unique -> reuse; none -> missing (create per-device); overlap ->
    get_mac(vid) lazily (single-interface ifconfig), then
    mac_lookup(vid, mac) -> group_id (else missing)."""
    vid_map, missing = {}, []
    for v in vlans:
        vid = v["vid"]
        matches = site_vlan_index.get(vid, [])
        if len(matches) == 1:
            vid_map[vid] = matches[0][1]
        elif not matches:
            missing.append(v)
        else:
            mac = get_mac(vid) if get_mac else None
            gid = mac_lookup(vid, mac) if mac else None
            if gid:
                vid_map[vid] = next(vlan_id for g, vlan_id in matches if g == gid)
            else:
                missing.append(v)
    return vid_map, missing


def resolve_fortigate_port_vlans(site_vlan_index, vlans, get_mac, mac_lookup,
                                 *, preferred_group_ids=None,
                                 secondary_group_ids=None):
    """Resolve each FortiGate VLAN subinterface by interface name so subinterfaces
    reusing the same 802.1Q VID on different physical parent trunks never collapse
    into one NetBox VLAN.

    `preferred_group_ids` restricts multi-group matches to active switch groups at
    the site when present; if no active switch group carries that VID,
    `secondary_group_ids` prefers offline switch groups over WLC/stale fallback
    groups. `get_mac` accepts the subinterface name (e.g. 'FingerPrint').
    """
    from collections import Counter
    vid_counts = Counter(v["vid"] for v in vlans)
    iface_vid_map = {}
    missing = []
    for v in vlans:
        vid = v["vid"]
        iface_name = v.get("name") or f"VLAN{vid:04d}"
        matches = list(site_vlan_index.get(vid, []))
        if preferred_group_ids:
            pref = [m for m in matches if m[0] in preferred_group_ids]
            if pref:
                matches = pref
            elif secondary_group_ids:
                sec = [m for m in matches if m[0] in secondary_group_ids]
                if sec:
                    matches = sec
        elif secondary_group_ids:
            sec = [m for m in matches if m[0] in secondary_group_ids]
            if sec:
                matches = sec
        if vid_counts[vid] == 1 and len(matches) == 1:
            iface_vid_map[iface_name] = matches[0][1]
        elif not matches:
            missing.append(v)
        else:
            mac = get_mac(iface_name) if get_mac else None
            gid = mac_lookup(vid, mac) if mac else None
            if gid and any(g == gid for g, _ in matches):
                iface_vid_map[iface_name] = next(vlan_id for g, vlan_id in matches if g == gid)
            else:
                missing.append(v)
    return iface_vid_map, missing


# ── interfaces ───────────────────────────────────────────────────────────────

def sync_fortigate_interfaces(dev_id, ports, vid_map, *, port_vid_map=None):
    """Two-pass bulk sync: LAG interfaces first (children must exist before
    they are referenced), then physical ports (with `lag` links) and VLAN
    subinterfaces (with `parent` links)."""
    api = netbox.get_netbox()
    existing = {str(i.name): i
                for i in api.dcim.interfaces.filter(device_id=dev_id)}
    seen = set()

    # Pass 1: LAG interfaces
    lag_updates, lag_creates = [], []
    for p in ports:
        if p.get("type") != "lag":
            continue
        name = p["name"]
        seen.add(name)
        payload = {"device": dev_id, "name": name, "type": "lag",
                   "enabled": p.get("link", False),
                   "description": f"type=aggregate ip={p.get('ip')}"[:200],
                   "mgmt_only": False}
        if p.get("alias"):
            payload["label"] = str(p["alias"])[:64]
        if name in existing:
            lag_updates.append({"id": existing[name].id, **payload})
        else:
            lag_creates.append(payload)
    if lag_updates:
        api.dcim.interfaces.update(lag_updates)
    name_to_id = {name: iface.id for name, iface in existing.items()}
    if lag_creates:
        try:
            recs = api.dcim.interfaces.create(lag_creates)
            if hasattr(recs, "id"):      # single Record -> wrap
                recs = [recs]
            for r in recs:
                name_to_id[str(r.name)] = r.id
        except Exception as e:
            log("WARN", f"  Could not create LAG interfaces: {e}")

    # Pass 2: physical ports (lag membership) + VLAN subinterfaces (parent)
    lag_of_member = {}
    for p in ports:
        if p.get("type") == "lag":
            for m in p.get("members", []):
                lag_of_member[m] = p["name"]
    updates, creates = [], []
    for p in ports:
        if p.get("type") == "lag":
            continue
        name = p["name"]
        seen.add(name)
        if p.get("type") == "vlan" and p.get("vlanid") is not None:
            payload = {"device": dev_id, "name": name, "type": "virtual",
                       "enabled": p.get("link", False),
                       "description": f"vlanid={p['vlanid']} ip={p.get('ip')}"[:200],
                       "mgmt_only": False}
            parent_id = name_to_id.get(p.get("parent") or "")
            if parent_id:
                payload["parent"] = parent_id
            resolved_vid = (port_vid_map or {}).get(name) or vid_map.get(p["vlanid"])
            if resolved_vid:
                payload["mode"] = "tagged"
                payload["untagged_vlan"] = resolved_vid
        else:
            payload = {"device": dev_id, "name": name,
                       "type": _fg_interface_type(p.get("speed_mbps")),
                       "enabled": bool(p.get("link")),
                       "description": f"type={p.get('type')} ip={p.get('ip')}"[:200],
                       "mgmt_only": False}
            lag_name = lag_of_member.get(name)
            if lag_name and name_to_id.get(lag_name):
                payload["lag"] = name_to_id[lag_name]
        if p.get("alias"):
            payload["label"] = str(p["alias"])[:64]
        if name in existing:
            updates.append({"id": existing[name].id, **payload})
        else:
            creates.append(payload)
    if updates:
        api.dcim.interfaces.update(updates)
    if creates:
        try:
            recs = api.dcim.interfaces.create(creates)
            if hasattr(recs, "id"):
                recs = [recs]
            for r in (recs or ()):
                name_to_id[str(r.name)] = r.id
                existing[str(r.name)] = r
        except Exception as e:
            log("WARN", f"  Could not create interfaces: {e}")
    for p in ports:
        if p.get("mac") and name_to_id.get(p["name"]):
            try:
                netbox.ensure_interface_mac(
                    "dcim.interface", name_to_id[p["name"]], p["mac"],
                    description=f"netbox-sync: FortiGate {p['name']}",
                    iface_obj=existing.get(p["name"]), api=api)
            except Exception as exc:
                log("DEBUG", f"  FortiGate MAC sync skipped for {p['name']}: {exc}")
    for name, iface in existing.items():
        if name not in seen:
            if getattr(iface, "mgmt_only", False) or str(getattr(iface, "description", "") or "").startswith("netbox-sync: vpn"):
                continue   # never delete management or VPN virtual interfaces
            try: iface.delete()
            except Exception: pass
