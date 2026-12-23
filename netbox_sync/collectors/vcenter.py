"""vCenter collector: read-only VM inventory via pyVmomi.

Connects to each configured vCenter (see config.VCENTERS) with a self-signed
TLS context, pulls every VirtualMachine, and normalizes it to a plain dict
for the NetBox writer (netbox_sync.vcenter_sync). Never powers or modifies
anything.
"""
import json
import os
import ssl

from pyVim.connect import Disconnect, SmartConnect
from pyVmomi import vim

from netbox_sync.config import VCENTER_PASS, VCENTER_USER, VCENTERS, log

_SSL_CTX = ssl.create_default_context()
_SSL_CTX.check_hostname = False
_SSL_CTX.verify_mode = ssl.CERT_NONE


def configured_vcenters():
    """Return list of (name, host, port, user, password, options) dicts."""
    raw = os.getenv("NETBOX_SYNC_VCENTERS_JSON")
    if raw:
        try:
            items = json.loads(raw)
            if isinstance(items, list):
                out = []
                for item in items:
                    if not isinstance(item, dict) or not item.get("host"):
                        continue
                    out.append({
                        "name": str(item.get("name") or item["host"]),
                        "host": str(item["host"]),
                        "port": int(item.get("port") or 443),
                        "username": item.get("username") or VCENTER_USER,
                        "password": item.get("password") or VCENTER_PASS,
                        "dc_site_map": item.get("dc_site_map") or [],
                        "cabling_enabled": bool(item.get("cabling_enabled", True)),
                        "ethernet_enabled": bool(item.get("ethernet_enabled", True)),
                        "ilo_enabled": bool(item.get("ilo_enabled", True)),
                    })
                if out:
                    return out
        except Exception as exc:
            log("WARN", f"Failed to parse NETBOX_SYNC_VCENTERS_JSON: {exc}")
    return [
        {
            "name": name,
            "host": host,
            "port": 443,
            "username": VCENTER_USER,
            "password": VCENTER_PASS,
            "dc_site_map": [],
            "cabling_enabled": True,
            "ethernet_enabled": True,
            "ilo_enabled": True,
        }
        for name, host in VCENTERS
    ]


def connect(host, *, user=None, pwd=None, port=443):
    """SmartConnect to a vCenter; returns the ServiceInstance."""
    return SmartConnect(host=host, user=user or VCENTER_USER, pwd=pwd or VCENTER_PASS,
                        sslContext=_SSL_CTX, port=int(port or 443), connectionPoolTimeout=15)


def _datacenter_of(vm):
    """Walk up the parent chain to find the enclosing Datacenter name."""
    ent = vm.parent
    seen = 0
    while ent is not None and seen < 25:
        if isinstance(ent, vim.Datacenter):
            return ent.name
        ent = getattr(ent, "parent", None)
        seen += 1
    return ""


def iter_dc_vms(si):
    """Yield (datacenter_name, vim.VirtualMachine) for every VM."""
    content = si.content
    view = content.viewManager.CreateContainerView(
        content.rootFolder, [vim.VirtualMachine], True)
    try:
        for vm in view.view:
            yield _datacenter_of(vm), vm
    finally:
        view.Destroy()


def _nic_list(vm):
    """Per-NIC info: config hardware MAC/port-group + guest IPs keyed by MAC."""
    guest_ips = {}
    if vm.guest and vm.guest.net:
        for n in vm.guest.net:
            guest_ips[(n.macAddress or "").lower()] = {
                "ips": list(n.ipAddress or []),
                "connected": bool(n.connected),
                "network": n.network or "",
            }
    nics = []
    for dev in vm.config.hardware.device:
        if not isinstance(dev, vim.vm.device.VirtualEthernetCard):
            continue
        network = ""
        if hasattr(dev.backing, "network") and dev.backing.network:
            network = dev.backing.network.name
        elif hasattr(dev.backing, "port") and dev.backing.port:
            network = getattr(dev.backing.port, "portgroupKey", "") or ""
        g = guest_ips.get((dev.macAddress or "").lower(), {})
        nics.append({
            "label": dev.deviceInfo.label,
            "mac": dev.macAddress,
            "network": g.get("network") or network,
            "connected": bool(dev.connectable.connected) if dev.connectable else False,
            "ips": g.get("ips", []),
        })
    return nics


def _disk_list(vm):
    disks = []
    for dev in vm.config.hardware.device:
        if not isinstance(dev, vim.vm.device.VirtualDisk):
            continue
        ds_name, file_name = "", ""
        try:
            ds_name = dev.backing.datastore.name
        except Exception:
            pass
        file_name = getattr(dev.backing, "fileName", "") or ""
        disks.append({
            "label": dev.deviceInfo.label,
            "size_gb": int(round(dev.capacityInKB / 1024 / 1024)),
            "thin": bool(getattr(dev.backing, "thinProvisioned", False)),
            "datastore": ds_name,
            "file": file_name,
        })
    return disks


def _attrs(vm):
    """Custom attributes as {fieldName: value} using availableField key->name."""
    key_to_name = {}
    try:
        for f in (vm.availableField or []):
            key_to_name[f.key] = f.name
    except Exception:
        pass
    out = {}
    try:
        for cv in (vm.customValue or []):
            out[key_to_name.get(cv.key, str(cv.key))] = cv.value
    except Exception:
        pass
    return out


def extract_vm(vm, datacenter, vcenter):
    """Normalize one vim.VirtualMachine into a plain dict for the writer."""
    cfg, g, r = vm.config, vm.guest, vm.runtime
    host, cluster = "", ""
    if r and r.host:
        host = r.host.name or ""
        if r.host.parent:
            cluster = r.host.parent.name or ""
    datastores = [d.name for d in (vm.datastore or []) if getattr(d, "name", None)]
    return {
        "name": vm.name,
        "uuid": cfg.uuid if cfg else "",
        "instance_uuid": cfg.instanceUuid if cfg else "",
        "annotation": cfg.annotation or "" if cfg else "",
        "folder": vm.parent.name if vm.parent else "",
        "vcpus": cfg.hardware.numCPU if cfg else None,
        "memory_mb": cfg.hardware.memoryMB if cfg else None,
        "power": str(r.powerState) if r else "",
        "guest_os": cfg.guestFullName if cfg else "",
        "guest_id": cfg.guestId if cfg else "",
        "hw_version": cfg.version if cfg else "",
        "hostname": (g.hostName or None) if g else None,
        "primary_ip": (g.ipAddress or None) if g else None,
        "tools_version": f"{g.toolsVersion} ({g.toolsRunningStatus})" if g else "",
        "host": host,
        "cluster": cluster,
        "datacenter": datacenter,
        "vcenter": vcenter,
        "datastores": datastores,
        "nics": _nic_list(vm),
        "disks": _disk_list(vm),
        "attrs": _attrs(vm),
    }


LAST_COLLECT_ERRORS = set()


def collect_all():
    """Return {vcenter_name: [extract_vm(...), ...]} for all configured vCenters."""
    LAST_COLLECT_ERRORS.clear()
    result = {}
    for entry in configured_vcenters():
        name, host = entry["name"], entry["host"]
        try:
            si = connect(host, user=entry["username"], pwd=entry["password"], port=entry["port"])
        except Exception as e:
            log("ERROR", f"vCenter {name} ({host}) connect failed: {e}")
            LAST_COLLECT_ERRORS.add(name)
            result[name] = []
            continue
        try:
            vms = [extract_vm(vm, dc, name) for dc, vm in iter_dc_vms(si)]
            result[name] = vms
            log("INFO", f"vCenter {name}: collected {len(vms)} VMs")
        except Exception as e:
            log("ERROR", f"vCenter {name} ({host}) collect failed: {e}")
            LAST_COLLECT_ERRORS.add(name)
            result[name] = []
        finally:
            Disconnect(si)
    return result


# ── Host adapters (physical NICs + FC HBAs) for host cabling ─────────────────

def _fmt_wwn(value):
    """Normalize a WWN (int or hex string) to colon-separated lowercase."""
    if value is None:
        return None
    try:
        hexstr = f"{int(value):016x}"
    except (TypeError, ValueError):
        hexstr = "".join(c for c in str(value) if c in "0123456789abcdefABCDEF").lower()
    if len(hexstr) != 16:
        return None
    return ":".join(hexstr[i:i + 2] for i in range(0, 16, 2))


def extract_host_adapters(host, vcenter):
    """Extract one ESXi host's physical NICs and FC HBAs as plain dicts.

    NIC:   {name, mac, driver, speed_mb}
    FC:    {name, port_wwn, node_wwn, speed}   (WWN colon-separated lowercase)
    """
    nics, fc_hbas = [], []
    cm = getattr(host, "configManager", None)

    # Physical NICs
    try:
        net_info = cm.networkSystem.networkInfo
        for pnic in (getattr(net_info, "pnic", None) or []):
            if not isinstance(pnic, vim.host.PhysicalNic):
                continue
            link = getattr(pnic, "linkSpeed", None)
            nics.append({
                "name": getattr(pnic, "device", None),
                "mac": (getattr(pnic, "mac", None) or "").lower() or None,
                "driver": getattr(pnic, "driver", None),
                "speed_mb": getattr(link, "speedMb", None) if link else None,
            })
    except Exception as e:
        log("DEBUG", f"  host {getattr(host,'name','?')}: NIC read failed: {e}")

    # FC HBAs only (skip iSCSI / block)
    try:
        sdi = cm.storageSystem.storageDeviceInfo
        for hba in (getattr(sdi, "hostBusAdapter", None) or []):
            if not isinstance(hba, vim.host.FibreChannelHba):
                continue
            fc_hbas.append({
                "name": getattr(hba, "device", None),
                "port_wwn": _fmt_wwn(getattr(hba, "portWorldWideName", None)),
                "node_wwn": _fmt_wwn(getattr(hba, "nodeWorldWideName", None)),
                "speed": getattr(hba, "speed", None),
            })
    except Exception as e:
        log("DEBUG", f"  host {getattr(host,'name','?')}: HBA read failed: {e}")

    return {
        "host_name": getattr(host, "name", None),
        "host_serial": _host_serial(host),
        "vcenter": vcenter,
        "nics": [n for n in nics if n["name"] and n["mac"]],
        "fc_hbas": [h for h in fc_hbas if h["name"] and h["port_wwn"]],
    }


def _host_serial(host):
    """Best-effort host hardware serial (for device-match fallback)."""
    try:
        for info in host.hardware.systemInfo.otherIdentifyingInfo:
            if getattr(info, "identifierType", None) and \
               "serial" in str(info.identifierType.key).lower():
                return info.identifierValue
    except Exception:
        pass
    return None


def collect_host_adapters():
    """Return [extract_host_adapters(...), ...] for every host in all vCenters."""
    out = []
    for entry in configured_vcenters():
        name, host = entry["name"], entry["host"]
        try:
            si = connect(host, user=entry["username"], pwd=entry["password"], port=entry["port"])
        except Exception as e:
            log("ERROR", f"vCenter {name} ({host}) connect failed: {e}")
            continue
        try:
            content = si.RetrieveContent()
            view = content.viewManager.CreateContainerView(
                content.rootFolder, [vim.HostSystem], True)
            try:
                for h in view.view:
                    out.append(extract_host_adapters(h, name))
            finally:
                view.Destroy()
            log("INFO", f"vCenter {name}: collected adapters for hosts")
        finally:
            Disconnect(si)
    return out


def extract_ethernet_evidence(host_adapters):
    """Build {mac: [host_adapter_record]} from online vmnics.

    host_adapter_record: {host_name, vcenter, nic_name, speed_mb, driver}
    Only nics with a non-empty MAC and a link speed (i.e. link up) are included.
    """
    evidence = {}
    for ha in host_adapters or []:
        host_name = ha.get("host_name")
        vcenter = ha.get("vcenter")
        for nic in ha.get("nics", []):
            mac = (nic.get("mac") or "").lower()
            speed_mb = nic.get("speed_mb")
            if not mac or not speed_mb:
                continue
            evidence.setdefault(mac, []).append({
                "host_name": host_name,
                "vcenter": vcenter,
                "nic_name": nic.get("name"),
                "speed_mb": speed_mb,
                "driver": nic.get("driver"),
            })
    return evidence


def collect_host_port_map():
    """Build {(host_name, vmnic_name): (switch_name, switch_ip, port_id)} from vCenter CDP info.

    Queries each ESXi host's network hints for CDP neighbor info, which tells us
    exactly which physical switch port each vmnic is connected to.
    """
    out = {}
    for entry in configured_vcenters():
        name, host = entry["name"], entry["host"]
        try:
            si = connect(host, user=entry["username"], pwd=entry["password"], port=entry["port"])
        except Exception as e:
            log("ERROR", f"vCenter {name} ({host}) connect failed: {e}")
            continue
        try:
            content = si.RetrieveContent()
            view = content.viewManager.CreateContainerView(
                content.rootFolder, [vim.HostSystem], True)
            try:
                for h in view.view:
                    host_name = h.name
                    net_sys = h.configManager.networkSystem
                    try:
                        hints = net_sys.QueryNetworkHint()
                        for hint in hints:
                            if not hasattr(hint, 'device'):
                                continue
                            vmnic = hint.device
                            cdp = getattr(hint, 'connectedSwitchPort', None)
                            if cdp:
                                dev_id = getattr(cdp, 'devId', None)
                                port_id = getattr(cdp, 'portId', None)
                                switch_ip = getattr(cdp, 'address', None)
                                if dev_id and port_id:
                                    out[(host_name, vmnic)] = (dev_id, switch_ip, port_id)
                    except Exception as e:
                        log("DEBUG", f"  host {host_name}: CDP hint failed: {e}")
            finally:
                view.Destroy()
            log("INFO", f"vCenter {name}: collected CDP port map for hosts")
        finally:
            Disconnect(si)
    return out
