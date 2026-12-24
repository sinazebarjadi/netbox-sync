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
        for rec in sess.get_items(base):
            did = rec.get("id")
            if not did:
                continue
            try:
                detail = sess.get(f"{base}/{did}")
                ftd = _parse_device_detail(detail)
                if ftd["name"] or ftd["serial"]:
                    ftds.append(ftd)
            except Exception as e:
                log("WARN", f"  ftd {ip}: device {did} detail failed: {e}")
        log("INFO", f"  ftd {ip}: {len(ftds)} FTDs via FMC ({sess.domain_name})")
        return {"ftds": ftds, "fmc_domain": sess.domain_name, "fmc_ip": ip, "fmc": fmc_info}
    finally:
        sess.close()
