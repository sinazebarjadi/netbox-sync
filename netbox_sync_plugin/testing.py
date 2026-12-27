"""Worker-only, read-only checks against explicitly selected saved endpoints."""
from dataclasses import dataclass
from importlib import import_module
from ipaddress import ip_address, ip_network
from typing import Mapping, Sequence

import requests

from netbox_sync.collectors.assetexplorer import ae_read_assets


@dataclass(frozen=True)
class TestOutcome:
    __test__ = False
    status: str
    message: str
    address: str = ""

    def __repr__(self):
        # An intentionally nonsecret value object: never retain raw responses.
        return f"TestOutcome(status={self.status!r}, message={self.message!r})"


@dataclass(frozen=True)
class ConnectionProbe:
    range_name: str = ""
    username_name: str = ""
    password_name: str = ""
    port_name: str = ""
    module_name: str = ""
    class_name: str = ""
    read_method: str = ""
    read_command: str = ""

    registry = {}


def _probe(family, prefix, module, class_name, method, command="", range_name=None):
    return ConnectionProbe(
        range_name or f"{family.upper()}_RANGES", f"{prefix}_USER", f"{prefix}_PASS",
        f"{prefix}_PORT", module, class_name, method, command)


ConnectionProbe.registry = {
    "netbox": ConnectionProbe(),
    "assetexplorer": ConnectionProbe(),
    "vcenter": ConnectionProbe(),
    "redfish": _probe("redfish", "REDFISH", "redfish", "RedfishSession", "get",
                      "/redfish/v1/", "BMC_RANGES"),
    "storage": _probe("storage", "STORAGE", "msa", "StorageSession", "show", "system"),
    "san_switch": _probe("san_switch", "SWITCH", "brocade", "BrocadeSwitchSession", "run",
                         "switchshow", "SAN_RANGES"),
    "cisco": _probe("cisco", "CISCO", "cisco", "CiscoSwitchSession", "run", "show version"),
    "fortigate": _probe("fortigate", "FORTIGATE", "fortigate", "FortiGateSession", "get",
                        "/api/v2/monitor/system/status"),
    "ruckus": _probe("ruckus", "RUCKUS", "ruckus", "RuckusSession", "run", "get version"),
    "hikvision": _probe("hikvision", "HIKVISION", "hikvision", "HikvisionSession", "get",
                        "/ISAPI/System/deviceInfo"),
    "dahua": _probe("dahua", "DAHUA", "dahua", "DahuaSession", "get",
                    "/cgi-bin/magicBox.cgi?action=getSystemInfo"),
    "unv": _probe("unv", "UNV", "unv", "UnvSession", "get", "/LAPI/V1.0/System/DeviceInfo"),
    "fortiweb": _probe("fortiweb", "FORTIWEB", "fortiweb", "FortiWebSession", "get",
                       "/api/v2.0/system/status.systemstatus"),
    "fmc": _probe("fmc", "FMC", "ftd", "FMCSession", "get", ""),
    "unifi": _probe("unifi", "UNIFI", "unifi", "UniFiSession", "get", "/api/self/sites"),
    "mikrotik": _probe("mikrotik", "MIKROTIK", "mikrotik", "MikroTikSession", "run",
                       "/system/resource/print"),
}


class UnsupportedCheck(ValueError):
    """A connection target or exactly-one saved selection is unavailable."""


def candidate_addresses(value, *, limit=5):
    """Preview at most five saved hosts; this never initiates network activity."""
    if not str(value or "").strip():
        return []
    result = []
    for item in str(value).replace(";", ",").split(","):
        item = item.strip()
        if not item:
            continue
        try:
            network = ip_network(item, strict=False)
        except ValueError:
            raise UnsupportedCheck("Connection check is not configured.") from None
        if network.version != 4:
            raise UnsupportedCheck("Connection check is not configured.") from None
        hosts = [network.network_address] if network.num_addresses == 1 else network.hosts()
        for host in hosts:
            address = str(host)
            if address not in result:
                result.append(address)
            if len(result) >= limit:
                return result
    return result


def _selected_address(probe, addresses, environ, *, require_credentials=True):
    if not isinstance(addresses, (list, tuple)) or len(addresses) != 1 or len(addresses) > 5:
        raise UnsupportedCheck
    try:
        address = ip_address(addresses[0])
        if address.version != 4:
            raise UnsupportedCheck
    except (ValueError, TypeError):
        raise UnsupportedCheck from None
    # The form exposes only a five-address preview; membership is still the
    # saved range itself, never a server-wide scan or preview promotion.
    for item in str(environ.get(probe.range_name, "")).replace(";", ",").split(","):
        if not item.strip():
            continue
        try:
            network = ip_network(item.strip(), strict=False)
        except ValueError:
            raise UnsupportedCheck from None
        if network.version != 4:
            raise UnsupportedCheck
        hosts = [network.network_address] if network.num_addresses == 1 else network.hosts()
        if address in hosts:
            break
    else:
        raise UnsupportedCheck
    if (require_credentials
            and (not environ.get(probe.username_name) or not environ.get(probe.password_name))):
        raise UnsupportedCheck
    return str(address)


def _timeout(timeout):
    try:
        selected = float(timeout)
    except (TypeError, ValueError):
        return 5.0
    return min(30.0, max(0.1, selected))


def get_session_class(module_name, class_name):
    return getattr(import_module(f"netbox_sync.collectors.{module_name}"), class_name)


def _api_check(target, environ, timeout, selected_address=""):
    if target == "vcenter":
        import json as _json
        port = 443
        user = environ.get("VCENTER_USER")
        password = environ.get("VCENTER_PASS")
        host = ""
        raw_vc = environ.get("NETBOX_SYNC_VCENTERS_JSON")
        if raw_vc:
            try:
                vc_list = _json.loads(raw_vc)
                match = next(
                    (item for item in vc_list if str(item.get("host", "")).lower() == str(selected_address or "").lower()),
                    vc_list[0] if vc_list else None,
                )
                if match:
                    host = str(match.get("host") or "").strip()
                    port = int(match.get("port") or 443)
                    user = match.get("username") or user
                    password = match.get("password") or password
            except Exception:
                pass
        if not host:
            entries = [part.strip() for part in str(environ.get("VCENTERS") or "").split(",") if "=" in part]
            if selected_address:
                matched = next((part for part in entries if part.split("=", 1)[1].strip().lower() == selected_address.lower()), "")
                host = matched.split("=", 1)[1].strip() if matched else selected_address.strip()
            elif entries:
                _, host = entries[0].split("=", 1)
                host = host.strip()
        if not host or not user or not password:
            raise UnsupportedCheck
        import ssl
        from pyVim.connect import Disconnect, SmartConnect
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        conn_timeout = int(max(1, round(timeout[0] if isinstance(timeout, tuple) else timeout)))
        si = SmartConnect(host=host, user=user, pwd=password, sslContext=ctx, port=port,
                          connectionPoolTimeout=conn_timeout)
        Disconnect(si)
        return
    if target == "netbox":
        base = str(environ.get("NETBOX_URL", "")).rstrip("/")
        token = environ.get("NETBOX_TOKEN")
        if not base or not token:
            raise UnsupportedCheck
        response = requests.get(
            f"{base}/api/status/", headers={"Authorization": f"Token {token}"},
            timeout=timeout, verify=False)
    else:
        base = str(environ.get("AE_URL", "")).rstrip("/")
        key = environ.get("AE_API_KEY")
        if not base or not key:
            raise UnsupportedCheck
        response = ae_read_assets(
            url=base, api_key=key, row_count=1, start_index=1, timeout=timeout)
    response.raise_for_status()


def _session_check(probe, address, environ, timeout):
    credentials = (environ[probe.username_name], environ[probe.password_name])
    port = int(environ.get(probe.port_name) or 443)
    raw_profiles = environ.get("NETBOX_SYNC_COLLECTOR_PROFILES_JSON")
    if raw_profiles:
        import json as _json
        try:
            target_ip = ip_address(address)
            for item in _json.loads(raw_profiles):
                if any(target_ip in ip_network(cidr, strict=False) for cidr in (item.get("addresses") or [])):
                    if item.get("username") and item.get("password") and (
                        getattr(probe, "range_name", "") == f"{item.get('family', '').upper()}_RANGES"
                        or (item.get("family") == "redfish" and probe.range_name == "BMC_RANGES")
                        or (item.get("family") == "san_switch" and probe.range_name == "SAN_RANGES")
                    ):
                        credentials = (item["username"], item["password"])
                        port = int(item.get("primary_port") or port)
                        break
        except Exception:
            pass
    options = {"credentials": credentials, "timeout": timeout}
    if probe.module_name == "redfish":
        session = get_session_class(probe.module_name, probe.class_name)(
            f"{address}:{port}", **options)
    elif probe.module_name == "unifi":
        session = get_session_class(probe.module_name, probe.class_name)(
            address, port, **options)
    else:
        session = get_session_class(probe.module_name, probe.class_name)(
            address, port=port, **options)
    try:
        if hasattr(session, "login"):
            session.login()
        if probe.class_name == "FMCSession":
            if not session.domain_uuid:
                raise ValueError("FMC domain unavailable")
            command = f"/api/fmc_config/v1/domain/{session.domain_uuid}/info/health"
        else:
            command = probe.read_command
        getattr(session, probe.read_method)(command)
    finally:
        if hasattr(session, "logout"):
            session.logout()
        else:
            session.close()


def run_connection_check(target: str, addresses: Sequence[str], environ: Mapping[str, str],
                         timeout: float = 5) -> TestOutcome:
    """Perform exactly one existing-client read, with no discovery or sync."""
    probe = ConnectionProbe.registry.get(target)
    if probe is None:
        return TestOutcome("unsupported", "Connection check is not configured.")
    bounded_timeout = _timeout(timeout)
    timeout = (bounded_timeout, bounded_timeout)
    try:
        if not probe.range_name:
            selected = str(addresses[0]).strip() if addresses else ""
            _api_check(target, environ, timeout, selected_address=selected)
            return TestOutcome("succeeded", "Connection check succeeded.", selected)
        address = _selected_address(probe, addresses, environ)
        _session_check(probe, address, environ, bounded_timeout)
        return TestOutcome("succeeded", "Connection check succeeded.", address)
    except UnsupportedCheck:
        return TestOutcome("unsupported", "Connection check is not configured.")
    except Exception:
        return TestOutcome("failed", "Connection check failed.")
