"""Typed, dependency-free settings shared by native forms and worker adapters.

Canonical values contain public settings only. A missing range environment
variable selects its legacy default; an explicitly empty value selects ``[]``
and disables that family. Secrets are represented separately by logical name.
"""
from dataclasses import dataclass
from ipaddress import ip_network
import json
import re
from urllib.parse import urlsplit


SCHEMA_VERSION = 1
_UNSET = object()


@dataclass(frozen=True)
class SettingSpec:
    name: str
    category: str
    kind: str = "string"
    default: object = None
    required: bool = False
    minimum: int | None = None
    maximum: int | None = None
    choices: tuple[str, ...] = ()
    family: str | None = None
    help_text: str = ""


DEFAULT_SITE_KEYWORDS = [["site1", "Site1"], ["site2", "Site2"]]


def _spec(name, category, kind="string", default=None, **kwargs):
    return SettingSpec(name, category, kind, default, **kwargs)


def _build_specs():
    specs = [
        _spec("NETBOX_URL", "NetBox", "url", required=True),
        _spec("NETBOX_VERIFY_TLS", "NetBox", "bool", False,
              help_text="Verify TLS certificates when connecting to the NetBox API."),
        _spec("AE_URL", "AssetExplorer", "url"),
        _spec("schedule_enabled", "Scheduling", "bool", False, minimum=0),
        _spec("interval_minutes", "Scheduling", "int", 1440, minimum=1, maximum=525600),
        _spec("worker_timeout", "Execution", "int", 86400, minimum=60, maximum=604800),
        _spec("retention_runs", "History", "int", 90, minimum=1, maximum=100000),
        _spec("CHAT_RETENTION_DAYS", "History", "int", 30, minimum=1, maximum=3650,
              help_text="Delete AI chat messages older than this many days."),
        _spec("max_issues_per_run", "History", "int", 500, minimum=1, maximum=100000),
        _spec("issue_message_max_length", "History", "int", 500, minimum=1, maximum=10000),
        _spec("include_assetexplorer", "Execution", "bool", True),
        _spec("STORAGE_AUTH_HASH", "Storage", "choice", "sha256", choices=("md5", "sha256")),
        _spec("SCAN_WORKERS", "Execution", "int", 20, minimum=1, maximum=256),
        _spec("OFFLINE_THRESHOLD", "Execution", "int", 2, minimum=1, maximum=100),
        _spec("LOG_LEVEL", "Execution", "choice", "INFO", choices=("DEBUG", "INFO", "WARN", "ERROR")),
        _spec("SWITCH_STRICT_HOST_KEY", "SAN switch", "bool", False),
        _spec("DEFAULT_SITE_NAME", "Mappings"),
        _spec("DEFAULT_ROLE_NAME", "Mappings", default="Server", required=True),
        _spec("DEFAULT_STORAGE_ROLE", "Mappings", default="Storage", required=True),
        _spec("DEFAULT_SWITCH_ROLE", "Mappings", default="SAN Switch", required=True),
        _spec("DEFAULT_FORTIGATE_ROLE", "Mappings", default="Firewall", required=True),
        _spec("DEFAULT_RUCKUS_ROLE", "Mappings", default="Wireless Controller", required=True),
        _spec("DEFAULT_UNIFI_ROLE", "Mappings", default="Wireless Controller", required=True),
        _spec("DEFAULT_AP_ROLE", "Mappings", default="Access Point", required=True),
        _spec("DEFAULT_HIKVISION_ROLE", "Mappings", default="NVR", required=True),
        _spec("DEFAULT_HIKVISION_CAMERA_ROLE", "Mappings", default="Camera", required=True),
        _spec("DEFAULT_DAHUA_ROLE", "Mappings", default="NVR", required=True),
        _spec("DEFAULT_UNV_ROLE", "Mappings", default="NVR", required=True),
        _spec("DEFAULT_FORTIWEB_ROLE", "Mappings", default="WAF", required=True),
        _spec("DEFAULT_FTD_ROLE", "Mappings", default="FTD", required=True),
        _spec("DEFAULT_CISCO_ROLE", "Mappings", default="Switch", required=True),
        _spec("DEFAULT_MIKROTIK_ROLE", "Mappings", default="Router", required=True),
        _spec("RUCKUS_HA_MAP", "Mappings", "ha-map", []),
        _spec("SITE_KEYWORD_MAP", "Mappings", "site-map", DEFAULT_SITE_KEYWORDS),
        _spec("SITE_IP_MAP", "Mappings", "ip-map", []),
        _spec("POWER_SYNC_ENABLED", "Power", "bool", True),
        _spec("POWER_FEED_MAX_UTIL", "Power", "int", 80, minimum=1, maximum=100),
        _spec("POWER_DEFAULT_WATTS", "Power", "int", 100, minimum=0, maximum=100000),
        _spec("POWER_DEFAULT_WATTS_JSON", "Power", "power-map", None),
        _spec("VCENTERS", "Virtualization", "vcenter-map", [],
              help_text="Comma-separated name=host pairs (e.g. hq=vcenter-hq.example.com). Leave blank to disable vCenter sync."),
        _spec("VCENTER_DC_SITE_MAP", "Virtualization", "site-map", [],
              help_text="Optional comma-separated datacenter:SiteName overrides (e.g. dc1:Site1)."),
        _spec("VCENTER_SYNC_ENABLED", "Virtualization", "bool", True),
        _spec("HOST_CABLING_ENABLED", "Virtualization", "bool", True),
        _spec("HOST_ETHERNET_ENABLED", "Virtualization", "bool", True),
        _spec("HOST_ILO_ENABLED", "Virtualization", "bool", True),
    ]
    families = (
        ("redfish", "Redfish", "BMC_RANGES", ["192.0.2.0/27", "198.51.100.0/27"], "REDFISH", 443),
        ("storage", "Storage", "STORAGE_RANGES", ["192.0.2.16/32", "198.51.100.16/32"], "STORAGE", 443),
        ("san_switch", "SAN switch", "SAN_RANGES", ["192.0.2.32/29", "198.51.100.32/29"], "SWITCH", 22),
        ("cisco", "Cisco", "CISCO_RANGES", [], "CISCO", 22),
        ("fortigate", "FortiGate", "FORTIGATE_RANGES", [], "FORTIGATE", 443),
        ("ruckus", "Ruckus", "RUCKUS_RANGES", [], "RUCKUS", 22),
        ("hikvision", "Hikvision", "HIKVISION_RANGES", [], "HIKVISION", 80),
        ("dahua", "Dahua", "DAHUA_RANGES", [], "DAHUA", 80),
        ("unv", "Uniview", "UNV_RANGES", [], "UNV", 80),
        ("fortiweb", "FortiWeb", "FORTIWEB_RANGES", [], "FORTIWEB", 58291),
        ("fmc", "FMC", "FMC_RANGES", [], "FMC", 443),
        ("unifi", "UniFi", "UNIFI_RANGES", [], "UNIFI", 8443),
        ("mikrotik", "MikroTik", "MIKROTIK_RANGES", [], "MIKROTIK", 22),
    )
    for key, label, range_name, defaults, prefix, port in families:
        specs.append(_spec(range_name, label, "cidr-list", defaults, family=key))
        specs.append(_spec(f"{prefix}_USER", label, "secret", family=key))
        specs.append(_spec(f"{prefix}_PASS", label, "secret", family=key))
        specs.append(_spec(f"{prefix}_PORT", label, "port", port, family=key))
    specs.extend([
        _spec("FORTIGATE_SSH_PORT", "FortiGate", "port", 22, family="fortigate"),
        _spec("AE_API_KEY", "AssetExplorer", "secret"),
        _spec("NETBOX_TOKEN", "NetBox", "secret", required=True),
        _spec("VCENTER_USER", "Virtualization", "secret"),
        _spec("VCENTER_PASS", "Virtualization", "secret"),
    ])
    return {spec.name: spec for spec in specs}


SETTING_SPECS = _build_specs()
PUBLIC_SPECS = {name: spec for name, spec in SETTING_SPECS.items() if spec.kind != "secret"}
SECRET_SPECS = {name: spec for name, spec in SETTING_SPECS.items() if spec.kind == "secret"}
FAMILY_SPECS = {
    key: {
        "range": next(spec for spec in PUBLIC_SPECS.values() if spec.family == key and spec.kind == "cidr-list"),
        "credentials": tuple(spec for spec in SECRET_SPECS.values() if spec.family == key),
    }
    for key in dict.fromkeys(spec.family for spec in SETTING_SPECS.values() if spec.family)
}


def _boolean(value):
    if isinstance(value, bool):
        return value
    normalized = str(value).strip().lower()
    if normalized in ("1", "true", "yes", "on"):
        return True
    if normalized in ("0", "false", "no", "off"):
        return False
    raise ValueError("Enter a recognized boolean value.")


def _split(value):
    return [part.strip() for part in str(value or "").split(",") if part.strip()]


def _pairs(value, network=False):
    if isinstance(value, str):
        result = []
        for row in _split(value):
            if ":" not in row:
                raise ValueError("Each mapping row requires a key and site separated by ':'.")
            result.append([part.strip() for part in row.split(":", 1)])
        return result
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        raise ValueError("Mapping rows must be a list.")
    result = []
    for row in value:
        if not isinstance(row, (list, tuple)) or len(row) != 2:
            raise ValueError("Each mapping row requires exactly two values.")
        result.append([str(part).strip() for part in row])
    return result


def _ha_map(value):
    if isinstance(value, str):
        result = []
        for group in str(value or "").split(";"):
            if not group.strip():
                continue
            if ":" not in group:
                raise ValueError("Each HA group requires a VIP and unit addresses.")
            vip, units = group.split(":", 1)
            result.append([vip.strip(), *_split(units)])
        return result
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        raise ValueError("HA mappings must be a list.")
    return [[str(part).strip() for part in row] if isinstance(row, (list, tuple)) else [row]
            for row in value]


def _power_map(value):
    if value is None or value == "":
        return None
    data = json.loads(value) if isinstance(value, str) else value
    if not isinstance(data, dict):
        raise ValueError("Power overrides must be a JSON object.")
    return {str(key).strip().lower(): value for key, value in data.items()}


def _vcenter_map(value):
    if isinstance(value, str):
        result = []
        for row in _split(value):
            if "=" not in row:
                raise ValueError("Each vCenter entry requires name=host.")
            name, host = (part.strip() for part in row.split("=", 1))
            result.append([name, host])
        return result
    if value is None or value == "":
        return []
    if not isinstance(value, (list, tuple)):
        raise ValueError("vCenter entries must be a list.")
    result = []
    for row in value:
        if not isinstance(row, (list, tuple)) or len(row) != 2:
            raise ValueError("Each vCenter entry requires a name and host.")
        result.append([str(part).strip() for part in row])
    return result


def _from_environment(spec, environ):
    if spec.kind == "secret":
        return environ.get(spec.name)
    if spec.name not in environ:
        return spec.default
    raw = environ[spec.name]
    if spec.kind == "cidr-list":
        return _split(raw)
    if spec.kind == "bool":
        return _boolean(raw)
    if spec.kind in ("int", "port"):
        return int(str(raw).strip())
    if spec.kind == "site-map":
        return _pairs(raw) if raw else spec.default
    if spec.kind == "ip-map":
        return _pairs(raw, network=True)
    if spec.kind == "ha-map":
        return _ha_map(raw)
    if spec.kind == "power-map":
        return _power_map(raw)
    if spec.kind == "vcenter-map":
        return _vcenter_map(raw) if raw else []
    if spec.kind in ("url", "string"):
        return str(raw).strip()
    if spec.kind == "choice":
        return str(raw).strip().upper() if spec.name == "LOG_LEVEL" else str(raw).strip().lower()
    raise ValueError("Unsupported setting type.")


def from_environment(environ):
    """Read recognized synchronizer settings only, retaining safe invalid input
    for ``validate`` to report without echoing the submitted value."""
    values = {}
    for spec in SETTING_SPECS.values():
        try:
            value = _from_environment(spec, environ)
        except (TypeError, ValueError, json.JSONDecodeError):
            value = environ.get(spec.name)
        if value is not None and (spec.kind != "secret" or value != ""):
            values[spec.name] = value
    return values


def normalize(values):
    normalized = {}
    for name, spec in PUBLIC_SPECS.items():
        raw = values.get(name, _UNSET)
        if raw is _UNSET or raw is None and spec.kind != "power-map":
            normalized[name] = json.loads(json.dumps(spec.default))
            continue
        try:
            if spec.kind == "bool":
                normalized[name] = _boolean(raw)
            elif spec.kind in ("int", "port"):
                normalized[name] = int(raw)
            elif spec.kind == "cidr-list":
                normalized[name] = _split(raw) if isinstance(raw, str) else [str(v).strip() for v in raw]
            elif spec.kind == "site-map":
                normalized[name] = _pairs(raw) if raw or raw == "" else []
            elif spec.kind == "ip-map":
                normalized[name] = _pairs(raw, network=True)
            elif spec.kind == "ha-map":
                normalized[name] = _ha_map(raw)
            elif spec.kind == "power-map":
                normalized[name] = _power_map(raw)
            elif spec.kind == "vcenter-map":
                normalized[name] = _vcenter_map(raw)
            elif spec.kind == "choice":
                normalized[name] = str(raw).strip().upper() if name == "LOG_LEVEL" else str(raw).strip().lower()
            else:
                normalized[name] = str(raw).strip()
        except (TypeError, ValueError, json.JSONDecodeError):
            normalized[name] = raw
    return normalized


def _network(value):
    network = ip_network(str(value).strip(), strict=False)
    if network.version != 4:
        raise ValueError("Only IPv4 networks are supported.")
    return network


def _url(value):
    parsed = urlsplit(str(value))
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Use an HTTP(S) URL with a hostname.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Endpoint URLs cannot contain credentials.")
    if parsed.fragment or parsed.query:
        raise ValueError("Endpoint URLs cannot contain a fragment or query string.")
    try:
        parsed.port
    except ValueError:
        raise ValueError("Endpoint URL has an invalid port.") from None


def _validate_pairs(value, spec):
    errors = []
    pairs = _pairs(value, network=spec.kind == "ip-map")
    keywords = set()
    for pair in pairs:
        if not all(pair):
            raise ValueError("Mapping keys and values cannot be blank.")
        if ":" in pair[0] or any("," in part for part in pair):
            raise ValueError("Mapping delimiters are not supported in keys or values.")
        key = pair[0].lower()
        if key in keywords:
            raise ValueError("Duplicate mapping keys are not allowed.")
        keywords.add(key)
        if spec.kind == "ip-map":
            _network(pair[0])
    return pairs


def _validate_ha(value):
    rows = _ha_map(value)
    seen = set()
    for row in rows:
        if len(row) != 3:
            raise ValueError("Each HA group requires a VIP, primary and secondary address.")
        addresses = [_network(address).network_address for address in row]
        if len(set(addresses)) != 3:
            raise ValueError("HA VIP, primary and secondary addresses must be distinct.")
        if row[0].lower() in seen:
            raise ValueError("Duplicate HA VIP addresses are not allowed.")
        seen.add(row[0].lower())
    return rows


def _validate_power(value):
    data = _power_map(value)
    if data is None:
        return None
    result = {}
    for key, watts in data.items():
        if not key:
            raise ValueError("Power model keywords cannot be blank.")
        if isinstance(watts, bool) or int(watts) < 0 or int(watts) > 100000:
            raise ValueError("Power values must be integers between 0 and 100000 watts.")
        result[key] = int(watts)
    return result


def _validate_vcenters(value):
    rows = _vcenter_map(value)
    seen = set()
    for name, host in rows:
        if not name or not host:
            raise ValueError("vCenter name and host cannot be blank.")
        if any(ch in name or ch in host for ch in (",", "=")) or any(ch.isspace() for ch in host):
            raise ValueError("vCenter entries cannot contain spaces, commas, or extra '='.")
        if "://" in host or "@" in host or "/" in host or "?" in host or "#" in host:
            raise ValueError("vCenter host must be a bare hostname or IP address.")
        key = name.lower()
        if key in seen:
            raise ValueError("Duplicate vCenter names are not allowed.")
        seen.add(key)
    return rows


def _normalize_valid(spec, value):
    if spec.kind == "cidr-list":
        rows = [str(item).strip() for item in (_split(value) if isinstance(value, str) else value)]
        if len(set(rows)) != len(rows):
            raise ValueError("Duplicate ranges are not allowed.")
        for row in rows:
            _network(row)
        return rows
    if spec.kind in ("site-map", "ip-map"):
        return _validate_pairs(value, spec)
    if spec.kind == "ha-map":
        return _validate_ha(value)
    if spec.kind == "power-map":
        return _validate_power(value)
    if spec.kind == "vcenter-map":
        return _validate_vcenters(value)
    if spec.kind == "bool":
        return _boolean(value)
    if spec.kind in ("int", "port"):
        if isinstance(value, bool):
            raise ValueError("Enter an integer.")
        value = int(value)
        minimum = 1 if spec.kind == "port" else spec.minimum
        maximum = 65535 if spec.kind == "port" else spec.maximum
        if minimum is not None and value < minimum or maximum is not None and value > maximum:
            raise ValueError(f"Enter an integer between {minimum} and {maximum}.")
        return value
    if spec.kind == "url":
        if not value:
            if spec.required:
                raise ValueError("This endpoint is required.")
            return None
        _url(value)
        return str(value).strip().rstrip("/")
    if spec.kind == "choice":
        value = str(value).strip().upper() if spec.name == "LOG_LEVEL" else str(value).strip().lower()
        if value not in spec.choices:
            raise ValueError("Select a supported value.")
        return value
    value = str(value or "").strip()
    if spec.required and not value:
        raise ValueError("This setting is required.")
    if len(value) > 200:
        raise ValueError("This setting cannot exceed 200 characters.")
    return value


def validate(values, configured_secrets):
    """Return only field names and safe messages, never submitted values."""
    errors = {}
    normalized = {}
    supplied = set(configured_secrets or ())
    for name in values.keys() - SETTING_SPECS.keys():
        errors[name] = ["This setting is not supported by the configuration schema."]
    for name, spec in PUBLIC_SPECS.items():
        try:
            normalized[name] = _normalize_valid(spec, values.get(name, spec.default))
        except (TypeError, ValueError, json.JSONDecodeError):
            errors[name] = ["Enter a valid value for this setting."]
    for name, spec in SECRET_SPECS.items():
        if spec.required and name not in supplied:
            errors[name] = ["This credential is required."]
    for key, family in FAMILY_SPECS.items():
        if not normalized.get(family["range"].name):
            continue
        for credential in family["credentials"]:
            if credential.name in supplied:
                continue
            if key == "fortiweb" and {"FORTIGATE_USER", "FORTIGATE_PASS"}.issubset(supplied):
                continue
            errors[credential.name] = ["Configure this credential or disable the associated collector."]
    ae_url = normalized.get("AE_URL")
    if ae_url and "AE_API_KEY" not in supplied:
        errors["AE_API_KEY"] = ["AssetExplorer URL and API key must be configured together."]
    if "AE_API_KEY" in supplied and not ae_url:
        errors["AE_URL"] = ["Configure an AssetExplorer URL when its API key is present."]
    if normalized.get("VCENTERS") and normalized.get("VCENTER_SYNC_ENABLED", True):
        for name in ("VCENTER_USER", "VCENTER_PASS"):
            if name not in supplied:
                errors[name] = ["Configure vCenter credentials or disable vCenter sync."]
    return errors


def redacted(values):
    """Return public canonical values and explicit secret-presence metadata."""
    return {
        name: ({"configured": bool(values.get(name))} if name in SECRET_SPECS else value)
        for name, value in values.items() if name in SETTING_SPECS
    }


def to_environment(values, secrets):
    normalized = normalize(values)
    environment = {}
    for name, spec in PUBLIC_SPECS.items():
        value = normalized[name]
        if spec.kind == "power-map":
            if value is not None:
                environment[name] = json.dumps(value, separators=(",", ":"), sort_keys=True)
        elif spec.kind == "cidr-list":
            environment[name] = ",".join(value)
        elif spec.kind == "bool":
            environment[name] = "true" if value else "false"
        elif spec.kind in ("int", "port"):
            environment[name] = str(value)
        elif spec.kind in ("site-map", "ip-map"):
            environment[name] = ",".join(f"{key}:{site}" for key, site in value)
        elif spec.kind == "ha-map":
            environment[name] = ";".join(f"{vip}:{primary},{secondary}" for vip, primary, secondary in value)
        elif spec.kind == "vcenter-map":
            environment[name] = ",".join(f"{vname}={vhost}" for vname, vhost in value)
        else:
            environment[name] = str(value)
    secret_names = set()
    for name in SECRET_SPECS:
        if name in secrets and secrets[name] is not None:
            environment[name] = str(secrets[name])
            secret_names.add(name)
    for override, fallback in (("FORTIWEB_USER", "FORTIGATE_USER"), ("FORTIWEB_PASS", "FORTIGATE_PASS")):
        if override not in secret_names and fallback in secret_names:
            environment[override] = environment[fallback]
    return environment, secret_names
