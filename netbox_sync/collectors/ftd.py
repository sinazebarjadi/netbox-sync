"""Cisco FTD (Firepower Threat Defense) via the FMC (Firepower Management
Center) REST API: token-auth session, device-record enumeration, probe and
collection.

The FMC is only the management plane — the FTD devices are the inventory
targets. Auth is token-based: POST /api/fmc_platform/v1/auth/generatetoken
with HTTP Basic auth -> X-auth-access-token header, used for all later calls.
Verified live against FMC 7.x with a readonly admin account.
"""
import json
import time

import requests
import urllib3

from netbox_sync.config import (FMC_USER, FMC_PASS, FMC_PORT,
                                resolve_collector_profile, log)
from netbox_sync.utils import is_port_open, mount_mss_adapter

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class FMCAuthError(RuntimeError):
    """FMC token generation rejected — credentials wrong."""


class FMCSession:
    """FMC REST client. Generates an access token on init (Basic auth ->
    X-auth-access-token), re-generates on 401. get(path) returns parsed JSON;
    get_items(path) follows 'items' paging and returns the full list."""

    def __init__(self, ip, port=None, timeout=25, credentials=None):
        creds, resolved_port, _, _ = resolve_collector_profile(
            "fmc", ip, (FMC_USER, FMC_PASS), FMC_PORT)
        effective_port = port or resolved_port
        self.base = f"https://{ip}:{effective_port}"
        self.timeout = timeout
        self.s = requests.Session()
        self.s.verify = False
        mount_mss_adapter(self.s)
        self.domain_uuid = None
        self.domain_name = None
        self.username, self.password = credentials or creds
        try:
            self._login()
        except Exception:
            self.s.close()
            raise

    def close(self):
        self.s.close()

    def _login(self):
        r = self.s.post(f"{self.base}/api/fmc_platform/v1/auth/generatetoken",
                        auth=(self.username, self.password), timeout=self.timeout)
        if r.status_code in (401, 403):
            raise FMCAuthError(
                f"FMC auth rejected ({r.status_code}) — check FMC_USER/FMC_PASS")
        r.raise_for_status()
        token = r.headers.get("X-auth-access-token")
        if not token:
            raise FMCAuthError("FMC did not return X-auth-access-token")
        self.s.headers.update({"X-auth-access-token": token})
        try:
            domains = json.loads(r.headers.get("DOMAINS") or "[]")
            if domains:
                self.domain_uuid = domains[0].get("uuid")
                self.domain_name = domains[0].get("name")
        except (ValueError, IndexError):
            pass

    def get(self, path):
        r = self.s.get(f"{self.base}{path}", timeout=self.timeout)
        if r.status_code == 401:
            self._login()
            r = self.s.get(f"{self.base}{path}", timeout=self.timeout)
            if r.status_code == 401:
                raise FMCAuthError("FMC token rejected — check FMC_USER/FMC_PASS")
        r.raise_for_status()
        return r.json()

    def get_items(self, path, limit=100):
        """Follow FMC 'items' paging -> full list."""
        items, offset = [], 0
        sep = "&" if "?" in path else "?"
        while True:
            body = self.get(f"{path}{sep}limit={limit}&offset={offset}")
            batch = body.get("items") or []
            items.extend(batch)
            paging = body.get("paging") or {}
            if len(items) >= paging.get("count", len(items)) or not batch:
                break
            offset += len(batch)
        return items

# ── parsers ──────────────────────────────────────────────────────────────────

def _parse_device_detail(rec):
    """A devicerecords detail record -> FTD dict. The chassis serial lives in
    metadata.deviceSerialNumber; hostName is the FTD's management IP."""
    md = rec.get("metadata") or {}
    grp = rec.get("deviceGroup") or {}
    return {
        "name":      (rec.get("name") or "").strip() or None,
        "model":     (rec.get("model") or "").strip() or None,
        "serial":    (md.get("deviceSerialNumber") or "").strip() or None,
        "mgmt_ip":   (rec.get("hostName") or "").strip() or None,
        "sw_version": (rec.get("sw_version") or "").strip() or None,
        "health":    (rec.get("healthStatus") or "").strip() or None,
        "mode":      (rec.get("ftdMode") or "").strip() or None,
        "group":     (grp.get("name") or "").strip() or None,
        "connected": bool(rec.get("isConnected", True)),
    }

# ── probe & collect ──────────────────────────────────────────────────────────

def probe_ftd(ip, retries=2, retry_delay=3):
    """Identify a reachable FMC (token generation succeeds + domain uuid).
    The FMC itself is NOT a device target — this only gates FTD enumeration."""
    _, port, _, _ = resolve_collector_profile(
        "fmc", ip, (FMC_USER, FMC_PASS), FMC_PORT)
    for attempt in range(1, retries + 1):
        if not is_port_open(ip, port, timeout=3, retries=1):
            if attempt < retries: time.sleep(retry_delay); continue
            return None
        try:
            sess = FMCSession(ip, port=port)
            if not sess.domain_uuid:
                raise RuntimeError("no domain uuid from FMC")
            return {
                "ip": ip,
                "host": f"{ip}:{FMC_PORT}",
                "serial": None,
                "model": "Cisco FMC",
                "hostname": f"fmc-{ip.replace('.', '-')}",
                "reported_ip": ip,
                "mac": None,
                "manufacturer": "Cisco",
                "firmware": None,
                "_is_fmc": True,
            }
        except Exception:
            if attempt < retries: time.sleep(retry_delay); continue
            return None
    return None


def _parse_fmc_version(payload):
    """Extract FMC software version and optional hostname from /info/serverversion."""
    if not isinstance(payload, dict):
        return None, None
    items = payload.get("items") or []
    rec = items[0] if items and isinstance(items[0], dict) else payload
    version = (rec.get("serverVersion") or rec.get("version") or "").strip() or None
    hostname = (rec.get("hostname") or "").strip() or None
    return version, hostname


def _collect_fmc_info(sess, ip):
    """Best-effort fetch of FMC appliance metadata/version for vulnerability tracking."""
    version, hostname = None, None
    try:
        sv = sess.get("/api/fmc_platform/v1/info/serverversion")
        version, hostname = _parse_fmc_version(sv)
    except Exception as e:
        log("WARN", f"  fmc {ip}: serverversion failed: {e}")
    return {
        "ip": ip,
        "version": version,
        "hostname": hostname,
        "domain": sess.domain_name,
    }


def ftd_collect(ip):
    """Enumerate all FTD device records managed by the FMC at `ip`.
    Returns {"ftds": [...], "fmc_domain": name, "fmc_ip": ip, "fmc": {...}}."""
    sess = FMCSession(ip)
    try:
        if not sess.domain_uuid:
            raise RuntimeError("FMC returned no domain uuid")
        fmc_info = _collect_fmc_info(sess, ip)
        base = f"/api/fmc_config/v1/domain/{sess.domain_uuid}/devices/devicerecords"
        ftds = []
        complete = True
        for rec in sess.get_items(base):
            did = rec.get("id")
            if not did:
                complete = False
                continue
            try:
                detail = sess.get(f"{base}/{did}")
                ftd = _parse_device_detail(detail)
                if ftd["name"] or ftd["serial"]:
                    ftds.append(ftd)
                else:
                    complete = False
            except Exception as e:
                complete = False
                log("WARN", f"  ftd {ip}: device {did} detail failed: {e}")
        log("INFO", f"  ftd {ip}: {len(ftds)} FTDs via FMC ({sess.domain_name})")
        tunnels = _collect_ftd_s2s_tunnels(sess, ip)
        return {"ftds": ftds, "inventory_complete": complete, "fmc_domain": sess.domain_name, "fmc_ip": ip, "fmc": fmc_info, "tunnels": tunnels}
    finally:
        sess.close()


def _parse_ftd_s2s_tunnel(det, endpoints, ike_det=None, ipsec_det=None):
    """Normalize one FMC FTDS2SVpnTopology record + endpoints + crypto into vpn_sync format."""
    from netbox_sync.vpn_sync import norm_dh, norm_enc, norm_auth

    name = (det or {}).get("name")
    if not name:
        return None
    ike = None
    if isinstance(ike_det, dict):
        v2 = ike_det.get("ikeV2Settings")
        v1 = ike_det.get("ikeV1Settings")
        src = v2 or v1
        ver = 2 if v2 else (1 if v1 else None)
        if isinstance(src, dict) and ver:
            pols = src.get("policies") or [src]
            first = pols[0] if isinstance(pols, list) and pols and isinstance(pols[0], dict) else src
            enc = norm_enc(first.get("encryption"))
            auth = norm_auth(first.get("hash") or first.get("integrity"))
            dh = norm_dh(first.get("diffieHellmanGroup"))
            if enc and dh:
                auth_raw = str(src.get("authenticationType") or first.get("authenticationType") or "").lower()
                ike = {
                    "version": ver,
                    "mode": "aggressive" if "aggr" in str(src.get("mode") or "").lower() else "main",
                    "auth_method": "certificates" if "cert" in auth_raw else "preshared-keys",
                    "encryption": enc,
                    "authentication": auth,
                    "dh_group": dh,
                    "lifetime": first.get("lifetimeInSeconds"),
                }

    ipsec = None
    if isinstance(ipsec_det, dict):
        props = ipsec_det.get("ikeV2IpsecProposal") or ipsec_det.get("ikeV1IpsecProposal") or []
        first_p = props[0] if isinstance(props, list) and props and isinstance(props[0], dict) else (props if isinstance(props, dict) else None)
        if isinstance(first_p, dict):
            enc = norm_enc(first_p.get("encryption"))
            auth = norm_auth(first_p.get("hash") or first_p.get("integrity"))
            pfs_cfg = ipsec_det.get("perfectForwardSecrecy")
            pfs_dh = norm_dh(pfs_cfg.get("modulusGroup") if isinstance(pfs_cfg, dict) else pfs_cfg)
            if enc:
                ipsec = {
                    "mode": "esp",
                    "encryption": enc,
                    "authentication": auth,
                    "pfs_group": pfs_dh,
                    "lifetime_seconds": ipsec_det.get("lifetimeSeconds"),
                }

    terms = []
    peers = []
    for ep in (endpoints or []):
        if not isinstance(ep, dict):
            continue
        conn = str(ep.get("connectionType") or "PEER").strip().lower()
        role = conn if conn in ("hub", "spoke", "peer") else "peer"
        if ep.get("extranet"):
            ext_ip = str(ep.get("extranetIpAddress") or ep.get("ipAddress") or "").strip()
            if ext_ip:
                terms.append({"outside_ip": ext_ip, "role": role})
                peers.append(ext_ip)
        else:
            dev_name = ((ep.get("device") or {}).get("name") or "").strip()
            iface_name = ((ep.get("interface") or {}).get("name") or "").strip()
            ip_addr = str(ep.get("ipAddress") or "").strip()
            terms.append({
                "device_name": dev_name,
                "interface": iface_name,
                "outside_ip": ip_addr,
                "role": role,
            })
            if dev_name:
                peers.append(f"{dev_name}:{ip_addr or iface_name}")

    topo = str((det or {}).get("topologyType") or "POINT_TO_POINT")
    return {
        "name": f"FTD: {name}",
        "group": "Cisco FTD IPsec",
        "encapsulation": "ipsec-tunnel",
        "status": "active",
        "description": f"topology={topo} endpoints={', '.join(peers[:4])}",
        "comments": f"FMC S2S topology ({topo})",
        "ike": ike,
        "ipsec": ipsec,
        "terminations": terms,
    }


def _collect_ftd_s2s_tunnels(sess, fmc_ip):
    """Best-effort fetch of FMC S2S IPsec VPN topologies."""
    tunnels = []
    base = f"/api/fmc_config/v1/domain/{sess.domain_uuid}/policy/ftds2svpns"
    try:
        items = sess.get_items(base)
    except Exception as exc:
        log("DEBUG", f"  fmc {fmc_ip}: s2svpn list skipped: {exc}")
        return tunnels

    for item in items:
        tid = item.get("id")
        if not tid:
            continue
        try:
            det = sess.get(f"{base}/{tid}")
            eps = sess.get_items(f"{base}/{tid}/endpoints")
            ike_det = None
            ipsec_det = None
            ike_id = (det.get("ikeSettings") or {}).get("id")
            if ike_id:
                try:
                    ike_det = sess.get(f"{base}/{tid}/ikesettings/{ike_id}")
                except Exception:
                    pass
            ipsec_id = (det.get("ipsecSettings") or {}).get("id")
            if ipsec_id:
                try:
                    ipsec_det = sess.get(f"{base}/{tid}/ipsecsettings/{ipsec_id}")
                except Exception:
                    pass
            parsed = _parse_ftd_s2s_tunnel(det, eps, ike_det, ipsec_det)
            if parsed:
                tunnels.append(parsed)
        except Exception as exc:
            log("WARN", f"  fmc {fmc_ip}: s2svpn {item.get('name') or tid} failed: {exc}")
    if tunnels:
        log("INFO", f"  ftd {fmc_ip}: {len(tunnels)} S2S VPN topologies")
    return tunnels
