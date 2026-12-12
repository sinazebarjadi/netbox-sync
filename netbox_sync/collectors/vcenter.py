"""vCenter collector: read-only VM inventory via pyVmomi.

Connects to each configured vCenter (see config.VCENTERS) with a self-signed
TLS context, pulls every VirtualMachine, and normalizes it to a plain dict
for the NetBox writer (netbox_sync.vcenter_sync). Never powers or modifies
anything.
"""
import ssl

from pyVim.connect import Disconnect, SmartConnect
from pyVmomi import vim

from netbox_sync.config import VCENTER_PASS, VCENTER_USER, VCENTERS, log

_SSL_CTX = ssl.create_default_context()
_SSL_CTX.check_hostname = False
_SSL_CTX.verify_mode = ssl.CERT_NONE


def connect(host):
    """SmartConnect to a vCenter; returns the ServiceInstance."""
    return SmartConnect(host=host, user=VCENTER_USER, pwd=VCENTER_PASS,
                        sslContext=_SSL_CTX, port=443, connectionPoolTimeout=15)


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


def collect_all():
    """Return {vcenter_name: [extract_vm(...), ...]} for all configured vCenters."""
    result = {}
    for name, host in VCENTERS:
        try:
            si = connect(host)
        except Exception as e:
            log("ERROR", f"vCenter {name} ({host}) connect failed: {e}")
            result[name] = []
            continue
        try:
            vms = [extract_vm(vm, dc, name) for dc, vm in iter_dc_vms(si)]
            result[name] = vms
            log("INFO", f"vCenter {name}: collected {len(vms)} VMs")
        finally:
            Disconnect(si)
    return result
