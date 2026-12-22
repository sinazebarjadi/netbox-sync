"""Configuration: .env loading, credentials, scan ranges, logging, validation.

Everything in this module is read from the environment at import time, right
after load_dotenv() runs, so importing any netbox_sync module picks up the
user's .env exactly like the old monolith did.
"""
import ipaddress
import json
import os
from datetime import datetime

import urllib3
from dotenv import load_dotenv

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
load_dotenv()
# Cron-safe fallback: dotenv's upward search normally finds the repo .env
# from any cwd, but make it explicit if NETBOX_URL is still missing.
if not os.getenv("NETBOX_URL"):
    load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".env"))

# ── credentials ──────────────────────────────────────────────────────────────
NETBOX_URL   = os.getenv("NETBOX_URL")
NETBOX_TOKEN = os.getenv("NETBOX_TOKEN")
REDFISH_USER = os.getenv("REDFISH_USER")
REDFISH_PASS = os.getenv("REDFISH_PASS")

STORAGE_USER = os.getenv("STORAGE_USER")
STORAGE_PASS = os.getenv("STORAGE_PASS")

SWITCH_USER = os.getenv("SWITCH_USER")
SWITCH_PASS = os.getenv("SWITCH_PASS")

CISCO_USER = os.getenv("CISCO_USER")
CISCO_PASS = os.getenv("CISCO_PASS")

FORTIGATE_USER = os.getenv("FORTIGATE_USER")
FORTIGATE_PASS = os.getenv("FORTIGATE_PASS")

RUCKUS_USER = os.getenv("RUCKUS_USER")
RUCKUS_PASS = os.getenv("RUCKUS_PASS")

UNIFI_USER = os.getenv("UNIFI_USER")
UNIFI_PASS = os.getenv("UNIFI_PASS")

HIKVISION_USER = os.getenv("HIKVISION_USER")
HIKVISION_PASS = os.getenv("HIKVISION_PASS")

DAHUA_USER = os.getenv("DAHUA_USER")
DAHUA_PASS = os.getenv("DAHUA_PASS")

UNV_USER = os.getenv("UNV_USER")
UNV_PASS = os.getenv("UNV_PASS")

# FortiWeb shares the Fortinet readonly admin account by default (same
# FORTIGATE_USER/PASS) unless explicitly overridden.
FORTIWEB_USER = os.getenv("FORTIWEB_USER") or os.getenv("FORTIGATE_USER")
FORTIWEB_PASS = os.getenv("FORTIWEB_PASS") or os.getenv("FORTIGATE_PASS")

FMC_USER = os.getenv("FMC_USER")
FMC_PASS = os.getenv("FMC_PASS")

MIKROTIK_USER = os.getenv("MIKROTIK_USER")
MIKROTIK_PASS = os.getenv("MIKROTIK_PASS")

# ManageEngine AssetExplorer (offline/inventory asset source, opt-in)
AE_URL     = os.getenv("AE_URL")        # e.g. https://ae.example.local
AE_API_KEY = os.getenv("AE_API_KEY")    # technician API key

REQUIRED_ENV_VARS = ("NETBOX_URL", "NETBOX_TOKEN")

# Each family's credentials are required only when that family has a range.
# A disabled family (empty range) needs no credentials at all.
RANGE_CREDENTIALS = (
    ("BMC_RANGES", ("REDFISH_USER", "REDFISH_PASS")),
    ("STORAGE_RANGES", ("STORAGE_USER", "STORAGE_PASS")),
    ("SAN_RANGES", ("SWITCH_USER", "SWITCH_PASS")),
    ("CISCO_RANGES", ("CISCO_USER", "CISCO_PASS")),
    ("FORTIGATE_RANGES", ("FORTIGATE_USER", "FORTIGATE_PASS")),
    ("RUCKUS_RANGES", ("RUCKUS_USER", "RUCKUS_PASS")),
    ("UNIFI_RANGES", ("UNIFI_USER", "UNIFI_PASS")),
    ("HIKVISION_RANGES", ("HIKVISION_USER", "HIKVISION_PASS")),
    ("DAHUA_RANGES", ("DAHUA_USER", "DAHUA_PASS")),
    ("UNV_RANGES", ("UNV_USER", "UNV_PASS")),
    ("FMC_RANGES", ("FMC_USER", "FMC_PASS")),
    ("MIKROTIK_RANGES", ("MIKROTIK_USER", "MIKROTIK_PASS")),
)

RANGE_ENV_VARS = ("BMC_RANGES", "STORAGE_RANGES", "SAN_RANGES",
                  "CISCO_RANGES", "FORTIGATE_RANGES", "FORTIWEB_RANGES",
                  "FMC_RANGES", "RUCKUS_RANGES", "UNIFI_RANGES",
                  "HIKVISION_RANGES", "DAHUA_RANGES", "UNV_RANGES",
                  "MIKROTIK_RANGES")

_SECRET_ENV_SUFFIXES = ("_PASS", "_PASSWORD", "_TOKEN", "_API_KEY",
                        "_SECRET", "_KEY")
_SECRET_PLACEHOLDERS = {"dummy-token", "unit-test-token", "changeme",
                        "test-only-not-a-credential", "fixture-user"}


def secret_values():
    """Every non-placeholder secret currently in the process environment.

    Redaction uses this list instead of a fixed token list, so a device
    password in a collector error cannot reach logs or run history.
    """
    values = set()
    for name, value in os.environ.items():
        if not value or len(value) < 8:
            continue
        if name.upper().endswith(_SECRET_ENV_SUFFIXES) \
                and value not in _SECRET_PLACEHOLDERS:
            values.add(value)
    return values


def configured_ranges():
    """Non-empty scan ranges per family, read from the environment now."""
    return {name: [item for item in (os.getenv(name) or "").split(",") if item.strip()]
            for name in RANGE_ENV_VARS}


def _validate_config(mode="pipeline"):
    """Fail fast at startup if required configuration variables are missing.
    Kept out of module scope so the modules stay importable for tests."""
    ranges = configured_ranges()
    missing = [v for v in REQUIRED_ENV_VARS if not os.getenv(v)]
    if mode == "assetexplorer":
        if not (os.getenv("AE_URL") and os.getenv("AE_API_KEY")):
            missing.append("AE_URL and AE_API_KEY (required for AssetExplorer sync)")
        if missing:
            raise RuntimeError(f"Missing required configuration variables: {', '.join(missing)}")
        return
    if mode == "vcenter":
        if not VCENTERS:
            missing.append("VCENTERS (required for vCenter sync)")
        if not (os.getenv("VCENTER_USER") and os.getenv("VCENTER_PASS")):
            missing.append("VCENTER_USER and VCENTER_PASS (required for vCenter sync)")
        if missing:
            raise RuntimeError(f"Missing required configuration variables: {', '.join(missing)}")
        return
    if mode == "single_device":
        if missing:
            raise RuntimeError(f"Missing required configuration variables: {', '.join(missing)}")
        return
    for range_name, names in RANGE_CREDENTIALS:
        if any(ranges[range_name]) and not all(os.getenv(name) for name in names):
            missing.append("/".join(names) +
                           f" (required when {range_name} is set)")
    # FortiWeb falls back to FORTIGATE_USER/PASS, so it fails only when both
    # pairs are unset.
    if any(ranges["FORTIWEB_RANGES"]) and not (FORTIWEB_USER and FORTIWEB_PASS):
        missing.append("FORTIWEB_USER/FORTIWEB_PASS (or FORTIGATE_USER/FORTIGATE_PASS) "
                       "(required when FORTIWEB_RANGES is set)")
    # AssetExplorer sync is opt-in; both settings required together.
    if bool(os.getenv("AE_URL")) != bool(os.getenv("AE_API_KEY")):
        missing.append("AE_URL and AE_API_KEY must be set together")
    # No range at all means the run would discover nothing. That is almost
    # always a missing .env line, not an intended empty deployment. The
    # disposable acceptance stack replaces collectors with fixtures.
    if not os.getenv("NETBOX_SYNC_ACCEPTANCE_FIXTURES") \
            and not any(ranges.values()):
        missing.append("at least one *_RANGES scan range (all are empty)")
    if missing:
        raise RuntimeError(f"Missing required .env variables: {', '.join(missing)}")
    # A malformed CIDR would otherwise fail deep inside a scan with no clue
    # about which .env line is wrong.
    invalid = []
    for name in RANGE_ENV_VARS:
        for cidr in ranges[name]:
            try:
                ipaddress.ip_network(cidr, strict=False)
            except ValueError as exc:
                invalid.append(f"{name}: {cidr!r} ({exc})")
    if invalid:
        raise RuntimeError("Invalid .env scan ranges: " + "; ".join(invalid))

def _env_bool(name, default=False):
    return os.getenv(name, str(default)).strip().lower() in ("1", "true", "yes", "on")

# ── config – ranges ──────────────────────────────────────────────────────────
def _parse_ranges(env_name, default):
    """Range semantics: unset env var -> default; set-but-empty -> family
    disabled ([]); set -> comma-separated CIDR list."""
    val = os.getenv(env_name)
    if val is None:
        return list(default)
    return [r.strip() for r in val.split(",") if r.strip()]

BMC_RANGES = _parse_ranges("BMC_RANGES", [])

STORAGE_RANGES = _parse_ranges("STORAGE_RANGES", [])

SAN_RANGES = _parse_ranges("SAN_RANGES", [])

# Cisco family is opt-in: empty default means "disabled".
CISCO_RANGES = _parse_ranges("CISCO_RANGES", [])

# FortiGate family is opt-in: empty default means "disabled".
FORTIGATE_RANGES = _parse_ranges("FORTIGATE_RANGES", [])

# Ruckus family is opt-in: empty default means "disabled".
RUCKUS_RANGES = _parse_ranges("RUCKUS_RANGES", [])
RUCKUS_HA_MAP = os.getenv("RUCKUS_HA_MAP", "")

# Hikvision family is opt-in: empty default means "disabled".
HIKVISION_RANGES = _parse_ranges("HIKVISION_RANGES", [])

# Dahua family is opt-in: empty default means "disabled".
DAHUA_RANGES = _parse_ranges("DAHUA_RANGES", [])

# Uniview family is opt-in: empty default means "disabled".
UNV_RANGES = _parse_ranges("UNV_RANGES", [])

# FortiWeb family is opt-in: empty default means "disabled".
FORTIWEB_RANGES = _parse_ranges("FORTIWEB_RANGES", [])

# FTD family (via FMC) is opt-in: empty default means "disabled". Each range
# holds FMC appliance IPs whose managed FTDs are imported.
FMC_RANGES = _parse_ranges("FMC_RANGES", [])

# UniFi family is opt-in: empty default means "disabled". Each range holds
# UniFi OS console IPs (multi-site consoles are queried per site).
UNIFI_RANGES = _parse_ranges("UNIFI_RANGES", [])

FORTIGATE_PORT     = int(os.getenv("FORTIGATE_PORT", "443"))
FORTIGATE_SSH_PORT = int(os.getenv("FORTIGATE_SSH_PORT", "22"))
FORTIGATE_ROLE     = os.getenv("DEFAULT_FORTIGATE_ROLE", "Firewall")
RUCKUS_PORT        = int(os.getenv("RUCKUS_PORT", "22"))
RUCKUS_ROLE        = os.getenv("DEFAULT_RUCKUS_ROLE", "Wireless Controller")
UNIFI_PORT         = int(os.getenv("UNIFI_PORT", "8443"))
UNIFI_ROLE         = os.getenv("DEFAULT_UNIFI_ROLE", "Wireless Controller")
AP_ROLE            = os.getenv("DEFAULT_AP_ROLE", "Access Point")
HIKVISION_PORT     = int(os.getenv("HIKVISION_PORT", "80"))
HIKVISION_ROLE     = os.getenv("DEFAULT_HIKVISION_ROLE", "NVR")
HIKVISION_CAMERA_ROLE = os.getenv("DEFAULT_HIKVISION_CAMERA_ROLE", "Camera")
DAHUA_PORT         = int(os.getenv("DAHUA_PORT", "80"))
DAHUA_ROLE         = os.getenv("DEFAULT_DAHUA_ROLE", "NVR")
UNV_PORT           = int(os.getenv("UNV_PORT", "80"))
UNV_ROLE           = os.getenv("DEFAULT_UNV_ROLE", "NVR")
FORTIWEB_PORT      = int(os.getenv("FORTIWEB_PORT", "58291"))
FORTIWEB_ROLE      = os.getenv("DEFAULT_FORTIWEB_ROLE", "WAF")
FMC_PORT           = int(os.getenv("FMC_PORT", "443"))
FTD_ROLE           = os.getenv("DEFAULT_FTD_ROLE", "FTD")
MIKROTIK_RANGES    = _parse_ranges("MIKROTIK_RANGES", [])
MIKROTIK_PORT      = int(os.getenv("MIKROTIK_PORT", "22"))
MIKROTIK_ROLE      = os.getenv("DEFAULT_MIKROTIK_ROLE", "Router")

REDFISH_PORT  = int(os.getenv("REDFISH_PORT", "443"))
STORAGE_PORT  = int(os.getenv("STORAGE_PORT", "443"))
SWITCH_PORT   = int(os.getenv("SWITCH_PORT", "22"))
STORAGE_AUTH_HASH = os.getenv("STORAGE_AUTH_HASH", "sha256").lower()
SCAN_WORKERS  = int(os.getenv("SCAN_WORKERS", "20"))
SERVER_ROLE   = os.getenv("DEFAULT_ROLE_NAME", "Server")
STORAGE_ROLE  = os.getenv("DEFAULT_STORAGE_ROLE", "Storage")
SWITCH_ROLE   = os.getenv("DEFAULT_SWITCH_ROLE", "SAN Switch")
CISCO_PORT    = int(os.getenv("CISCO_PORT", "22"))
CISCO_ROLE    = os.getenv("DEFAULT_CISCO_ROLE", "Switch")
DEFAULT_MFR   = "HPE"
DEFAULT_SITE  = os.getenv("DEFAULT_SITE_NAME", "")
OFFLINE_THRESHOLD = int(os.getenv("OFFLINE_THRESHOLD", "2"))

# ── logging ──────────────────────────────────────────────────────────────────
NETBOX_VERIFY_TLS = _env_bool("NETBOX_VERIFY_TLS", False)
CHAT_RETENTION_DAYS = int(os.getenv("CHAT_RETENTION_DAYS", "30"))
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
_LOG_LEVELS = {"DEBUG": 10, "INFO": 20, "WARN": 30, "ERROR": 40}

def log(level, msg):
    if _LOG_LEVELS.get(level, 20) < _LOG_LEVELS.get(LOG_LEVEL, 20):
        return
    print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] [{level}] {msg}")


# ── power monitoring ─────────────────────────────────────────────────────────
# Master switch for per-device power collection + per-rack utilization sync.
POWER_SYNC_ENABLED = _env_bool("POWER_SYNC_ENABLED", True)
# Feed is left with max_utilization% headroom when computing capacity.
POWER_DEFAULT_FEED_MAX_UTIL = int(os.getenv("POWER_FEED_MAX_UTIL", "80"))
# Typical draw (watts) by device model keyword -> watts. Longest keyword match
# wins; fall through to POWER_DEFAULT_WATTS when nothing matches. Edit freely.
_default_watts = {
    "dl380 gen10": 600, "dl380 gen9": 500, "dl380": 500,
    "dl360 gen10": 450, "dl360 gen9": 400, "dl360": 400,
    "dl380p": 500, "dl380e": 450,
    "c9500": 650, "c9300x": 450, "c9300": 350, "c9200l": 130, "c9200": 130,
    "ws-c2960x-48": 90, "ws-c2960x-24": 70, "2960x": 90, "2960": 70,
    "c3850": 350, "c4500x": 500, "3560": 100, "3750": 130, "sf500": 40,
    "fortigate 1800f": 250, "fortigate 200g": 120, "fortigate 200f": 120,
    "fortigate 100f": 60, "fortigate 60f": 25, "fg-1800f": 250, "fg-200g": 120,
    "fg-100f": 60, "fg-60f": 25, "fortiweb": 150, "fwb-1000": 150,
    "msa 2050": 300, "msa 2052": 300, "msa 2040": 300, "msa 2042": 300,
    "msa 2060": 350, "msa": 300, "d2700": 250, "d3610": 300,
    "sn3000b": 120, "sn3600b": 120, "brocade": 120, "san switch": 120,
    "nvr": 60, "ds-96": 60, "ds-76": 40, "dhi-nvr": 60, "nvr608": 60,
    "ccr1016": 60, "mikrotik": 40, "zd1200": 50, "zonedirector": 50,
    "patch panel": 0, "blank": 0, "cable mgmt": 0, "cm021": 0,
    "camera": 10, "access point": 20, "uap": 20, "r550": 15,
}
def _parse_power_watts(env_value):
    """POWER_DEFAULT_WATTS_JSON overrides the built-in table (JSON object of
    model-keyword -> watts). Keys are lowercased for matching."""
    import json as _json
    if env_value:
        try:
            return {str(k).lower(): int(v) for k, v in _json.loads(env_value).items()}
        except Exception as e:
            log("WARN", f"POWER_DEFAULT_WATTS_JSON invalid JSON ({e}) — using built-ins")
    return dict(_default_watts)
POWER_WATTS = _parse_power_watts(os.getenv("POWER_DEFAULT_WATTS_JSON"))
POWER_DEFAULT_WATTS = int(os.getenv("POWER_DEFAULT_WATTS", "100"))

# ── vCenter (VMware virtualization → NetBox VirtualMachine sync) ─────────────
# Read-only. VCENTERS is a comma-separated list of "name=host" pairs, e.g.
#   VCENTERS="hq=vcenter-hq.example.com,afra=vcenter-afra.example.com"
# Leave VCENTERS unset/empty to disable vCenter sync entirely.
VCENTER_USER = os.getenv("VCENTER_USER")
VCENTER_PASS = os.getenv("VCENTER_PASS")

def _parse_vcenters(val):
    out = []
    for part in (val or "").split(","):
        part = part.strip()
        if not part or "=" not in part:
            continue
        name, host = part.split("=", 1)
        name, host = name.strip(), host.strip()
        if name and host:
            out.append((name, host))
    return out

VCENTERS = _parse_vcenters(os.getenv("VCENTERS"))
VCENTER_SYNC_ENABLED = _env_bool("VCENTER_SYNC_ENABLED", True) and bool(VCENTERS) and bool(VCENTER_USER)

# Optional: vCenter Datacenter name -> NetBox site name overrides, as
# "dc1:Site1,dc2:Site2". Keeps real site names out of the repository; the
# built-in map only knows the generic "hq" -> "HQ" case.
VCENTER_DC_SITE_MAP = os.getenv("VCENTER_DC_SITE_MAP", "")

# Cable physical hosts to their ToR switch (Ethernet, via MAC table) and SAN
# switch (FC, via port-WWN) using vCenter host adapter data. Runs only when
# vCenter sync is enabled. Set HOST_CABLING_ENABLED=false to opt out.
HOST_CABLING_ENABLED = _env_bool("HOST_CABLING_ENABLED", True) and VCENTER_SYNC_ENABLED

# Cable physical host ethernet (vmnic) to switch port-channels using vCenter
# MAC evidence and Cisco MAC tables. Runs only when vCenter sync is enabled.
# Set HOST_ETHERNET_ENABLED=false to opt out.
HOST_ETHERNET_ENABLED = _env_bool("HOST_ETHERNET_ENABLED", True) and VCENTER_SYNC_ENABLED

# Cable the dedicated iLO/BMC management port of each physical host to its
# out-of-band switch, using the BMC MAC from the Redfish probes of the same run.
# Independent of vCenter: the BMC inventory carries the host name. Set
# HOST_ILO_ENABLED=false to opt out.
HOST_ILO_ENABLED = _env_bool("HOST_ILO_ENABLED", True)

def power_watts_for_model(model):
    """Typical draw (watts) for a device model. Longest keyword match wins so
    'c9300x' beats 'c9300'; falls back to POWER_DEFAULT_WATTS."""
    m = (model or "").lower()
    best, best_len = None, 0
    for kw, watts in POWER_WATTS.items():
        if kw in m and len(kw) > best_len:
            best, best_len = watts, len(kw)
    return best if best is not None else POWER_DEFAULT_WATTS


# ── site keyword mapping ─────────────────────────────────────────────────────
# Example mapping — replace with your own site keywords, or set SITE_KEYWORD_MAP
# in your .env as "keyword1:Site1,keyword2:Site2"
SITE_KEYWORD_MAP = [
    tuple(part.strip() for part in pair.split(":", 1))
    for pair in (os.getenv("SITE_KEYWORD_MAP") or "").split(",")
    if ":" in pair and pair.split(":", 1)[0].strip()
]
SITE_UNKNOWN = DEFAULT_SITE or "Unknown"

# ── site assignment by IP range ──────────────────────────────────────────────
def _parse_site_ip_map(env_value):
    """Parse "cidr:Site,cidr:Site2" into [(IPv4Network, site)] sorted by
    prefix length descending (most specific first; stable on ties).
    Malformed entries are skipped with a WARN."""
    pairs = [p.strip() for p in (env_value or "").split(",") if p.strip()]
    out = []
    for pair in pairs:
        if ":" not in pair:
            log("WARN", f"SITE_IP_MAP entry {pair!r} is not 'cidr:Site' — skipped")
            continue
        cidr, site = pair.split(":", 1)
        try:
            out.append((ipaddress.ip_network(cidr.strip(), strict=False),
                        site.strip()))
        except ValueError as exc:
            log("WARN", f"SITE_IP_MAP entry {pair!r} has invalid CIDR ({exc}) — skipped")
    out.sort(key=lambda t: -t[0].prefixlen)
    return out

SITE_IP_MAP = _parse_site_ip_map(os.getenv("SITE_IP_MAP"))


_COLLECTOR_PROFILE_CACHE = {"raw": None, "parsed": {}}


def _compiled_collector_profiles():
    raw = os.getenv("NETBOX_SYNC_COLLECTOR_PROFILES_JSON") or ""
    if raw == _COLLECTOR_PROFILE_CACHE["raw"]:
        return _COLLECTOR_PROFILE_CACHE["parsed"]
    by_family = {}
    if raw:
        try:
            items = json.loads(raw)
        except Exception:
            items = []
        for item in items if isinstance(items, list) else []:
            if not isinstance(item, dict):
                continue
            family = str(item.get("family") or "").strip()
            if not family:
                continue
            nets = []
            for addr in item.get("addresses") or []:
                try:
                    nets.append(ipaddress.ip_network(str(addr).strip(), strict=False))
                except ValueError:
                    continue
            if not nets:
                continue
            by_family.setdefault(family, []).append({
                "networks": nets,
                "username": item.get("username") or "",
                "password": item.get("password") or "",
                "primary_port": int(item.get("primary_port") or 443),
                "additional_ports": dict(item.get("additional_ports") or {}),
                "options": dict(item.get("options") or {}),
            })
    _COLLECTOR_PROFILE_CACHE["raw"] = raw
    _COLLECTOR_PROFILE_CACHE["parsed"] = by_family
    return by_family


def resolve_collector_profile(family, host, default_credentials, default_port, default_ssh_port=None):
    """Resolve per-profile (credentials, primary_port, ssh_port, options) for a host/IP."""
    profiles = _compiled_collector_profiles().get(family)
    if not profiles:
        return default_credentials, default_port, default_ssh_port, {}
    ip_str = str(host or "").strip()
    if ":" in ip_str:
        ip_str = ip_str.split(":", 1)[0].strip()
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return default_credentials, default_port, default_ssh_port, {}
    for prof in profiles:
        if any(addr in net for net in prof["networks"]):
            creds = (
                (prof["username"], prof["password"])
                if prof["username"] and prof["password"]
                else default_credentials
            )
            port = prof["primary_port"] or default_port
            ssh_port = prof["additional_ports"].get("FORTIGATE_SSH_PORT", default_ssh_port)
            return creds, port, ssh_port, prof["options"]
    return default_credentials, default_port, default_ssh_port, {}
