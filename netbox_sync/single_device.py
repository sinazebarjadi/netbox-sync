"""Single-device targeted synchronization executed by the plugin worker."""
import ipaddress

from netbox_sync import change_log
from netbox_sync.collectors.brocade import probe_san_switch, san_collect_inventory
from netbox_sync.collectors.cisco import (
    _site_switch_group_ids, _site_vlan_index,
    cisco_collect_inventory, ensure_svi_interface, ensure_vlan_group,
    probe_cisco_switch, sync_cisco_interfaces, sync_cisco_vlans,
    sync_interface_vlans,
)
from netbox_sync.collectors.dahua import dahua_collect, probe_dahua
from netbox_sync.collectors.fortigate import (
    fortigate_collect, probe_fortigate, resolve_fortigate_port_vlans,
    sync_fortigate_interfaces,
)
from netbox_sync.collectors.fortiweb import fortiweb_collect, probe_fortiweb
from netbox_sync.collectors.ftd import ftd_collect, probe_ftd
from netbox_sync.collectors.hikvision import hikvision_collect, probe_hikvision
from netbox_sync.collectors.mikrotik import mikrotik_collect, probe_mikrotik
from netbox_sync.collectors.msa import probe_storage, storage_collect_inventory
from netbox_sync.collectors.redfish import probe_redfish, rf_collect_inventory
from netbox_sync.collectors.ruckus import probe_ruckus, ruckus_collect
from netbox_sync.collectors.unifi import probe_unifi, unifi_collect
from netbox_sync.collectors.unv import probe_unv, unv_collect
from netbox_sync.config import log
from netbox_sync.ipam import (
    _containing_prefix, _prefix_masklen, ensure_host_ip, sweep_stale_host_ips,
    sync_appliance_management_services, sync_rir_aggregates,
)
from netbox_sync.vpn_sync import reset_vpn_caches, sync_vpn_tunnels
from netbox_sync.fhrp_sync import reset_fhrp_caches, sync_fhrp_groups
from netbox_sync.ops_tracking import record_device_ops, reset_ops_caches
from netbox_sync.netbox import (
    ensure_ap_device, ensure_cisco_device, ensure_custom_fields,
    ensure_dahua_device, ensure_fortigate_device, ensure_fortiweb_device,
    ensure_ftd_device, ensure_fmc_record, ensure_hikvision_device, ensure_mikrotik_device, ensure_primary_ip,
    ensure_ruckus_device, ensure_san_switch_device, ensure_server_device,
    ensure_storage_device, ensure_unifi_console, ensure_unv_device,
    get_netbox, mark_ap_offline, sync_inventory,
)
from netbox_sync.report import classify_error, get_reporter, record_processing_failure
from netbox_sync.summary_fields import apply_summary_cf
from netbox_sync.sync import process_nvrs


FAMILIES = {
    "server":    (probe_redfish, rf_collect_inventory, ensure_server_device),
    "storage":   (probe_storage, storage_collect_inventory, ensure_storage_device),
    "san":       (probe_san_switch, san_collect_inventory, ensure_san_switch_device),
    "cisco":     (probe_cisco_switch, cisco_collect_inventory, ensure_cisco_device),
    "fortigate": (probe_fortigate, fortigate_collect, ensure_fortigate_device),
    "fortiweb":  (probe_fortiweb, fortiweb_collect, ensure_fortiweb_device),
    "ruckus":    (probe_ruckus, ruckus_collect, ensure_ruckus_device),
    "unifi":     (probe_unifi, unifi_collect, ensure_unifi_console),
    "hikvision": (probe_hikvision, hikvision_collect, ensure_hikvision_device),
    "dahua":     (probe_dahua, dahua_collect, ensure_dahua_device),
    "unv":       (probe_unv, unv_collect, ensure_unv_device),
    "ftd":       (probe_ftd, ftd_collect, ensure_ftd_device),
    "mikrotik":  (probe_mikrotik, mikrotik_collect, ensure_mikrotik_device),
}

_REPORTER_FAMILIES = {
    "server": "servers",
    "storage": "storage",
    "san": "san_switches",
    "cisco": "cisco_switches",
    "fortigate": "fortigates",
    "fortiweb": "fortiwebs",
    "ftd": "ftds",
    "ruckus": "ruckus",
    "unifi": "unifi",
    "hikvision": "hikvision_nvrs",
    "dahua": "dahua_nvrs",
    "unv": "unv_nvrs",
    "mikrotik": "mikrotiks",
}


def _sync_unifi(ip, probe):
    """UniFi single-device path: console + every AP on the controller."""
    data = unifi_collect(ip)
    dev_id = ensure_unifi_console(probe, ap_count=len(data["aps"]),
                                  site_count=len(data["sites"]))
    console_name = (data["summary"].get("name") or probe.get("hostname") or ip)
    version = data["summary"].get("version") or probe.get("firmware")
    try:
        get_netbox().dcim.devices.update(
            [{"id": dev_id, "status": "active",
              "custom_fields": {"unifi_version": version}}])
    except Exception as e:
        log("ERROR", f"  UniFi console update failed for {ip}: {e}")
    try:
        ensure_primary_ip(dev_id, ip, console_name)
    except Exception as e:
        log("WARN", f"  UniFi primary IPv4 sync failed for {ip}: {e}")

    synced = 0
    seen_macs = set()
    for ap in data["aps"]:
        try:
            ensure_ap_device(ap, console_name, manufacturer="Ubiquiti")
            seen_macs.add(ap["mac"])
            if ap.get("ip"):
                try:
                    _ap_id = next(iter(get_netbox().dcim.devices.filter(
                        cf_wap_mac=ap["mac"])), None)
                    if _ap_id:
                        ensure_primary_ip(_ap_id.id, ap["ip"], ap.get("name"),
                                          mac=ap.get("mac"))
                except Exception:
                    pass
            synced += 1
        except Exception as e:
            log("ERROR", f"  AP {ap.get('name')} sync failed: {e}")
    try:
        for d in get_netbox().dcim.devices.filter(cf_wap_wlc=console_name,
                                                  cf_wap_enabled=True):
            mac = (d.custom_fields or {}).get("wap_mac")
            if mac and mac not in seen_macs:
                mark_ap_offline(d.id, d.name)
    except Exception as e:
        log("ERROR", f"  UniFi AP offline sweep failed for {ip}: {e}")
    log("INFO", f"  [OK] UniFi {ip} — {synced} APs synced")
    return 0


def _sync_cisco_detail(api, dev_id, ip, probe, data):
    """Replicate the nightly Cisco Pass-2 for a single switch: VLAN group +
    VLANs, switchport interfaces, interface-VLAN linkage, SVI + primary IPv4,
    and per-SVI host IPs. Best-effort — each step logs and continues on error.
    """
    ports = data.get("ports", [])
    vlans = data.get("vlans", {})
    trunks = data.get("trunks", [])
    ip_brief = data.get("ip_brief", {})
    hostname = probe.get("hostname") or ip

    vid_map = {}
    try:
        dev_rec = api.dcim.devices.get(id=dev_id)
        site_id = getattr(getattr(dev_rec, "site", None), "id", None)
        if site_id:
            group_id = ensure_vlan_group(site_id, hostname)
            vid_map = sync_cisco_vlans(group_id, hostname, vlans)
    except Exception as e:
        log("WARN", f"  VLAN sync failed for {ip}: {e}")

    try:
        sync_cisco_interfaces(dev_id, ports)
        log("INFO", f"  [OK] Cisco {ip} — {len(ports)} interfaces synced")
    except Exception as e:
        log("ERROR", f"  Cisco interface sync failed for {ip}: {e}")

    if vid_map:
        try:
            sync_interface_vlans(dev_id, ports, trunks, vid_map)
            log("INFO", f"  [OK] Cisco {ip} — VLAN linkage synced")
        except Exception as e:
            log("ERROR", f"  Cisco VLAN linkage failed for {ip}: {e}")

    carrier = ip_brief.get(ip)
    if carrier and carrier not in {p["port"] for p in ports}:
        try:
            ensure_svi_interface(dev_id, carrier, vid_map)
        except Exception as e:
            log("WARN", f"  SVI creation failed for {carrier} on {ip}: {e}")
    try:
        ensure_primary_ip(dev_id, ip, hostname, iface_name=carrier)
    except Exception as e:
        log("WARN", f"  primary IPv4 sync failed for {ip}: {e}")

    seen_host_ips = set()
    try:
        for iface_name, addr in ip_brief.items():
            pfx_rec = _containing_prefix(addr)
            if not pfx_rec:
                continue
            if iface_name not in {p["port"] for p in ports} and iface_name != carrier:
                try:
                    ensure_svi_interface(dev_id, iface_name, vid_map, mgmt_only=False)
                except Exception as e:
                    log("WARN", f"  SVI {iface_name} creation failed for {ip}: {e}")
            masklen = _prefix_masklen(pfx_rec.prefix)
            ip_id = ensure_host_ip(dev_id, f"{addr}/{masklen}", iface_name,
                                   hostname, iface_name)
            if ip_id:
                seen_host_ips.add(addr)
    except Exception as e:
        log("WARN", f"  SVI host IP sync failed for {ip}: {e}")
    try:
        sweep_stale_host_ips(dev_id, seen_host_ips | ({ip} if carrier else set()))
    except Exception as e:
        log("ERROR", f"  host IP sweep failed for {ip}: {e}")
    if data.get("fhrp_groups"):
        try:
            sync_fhrp_groups([
                dict(g, assignments=[dict(a, device_id=dev_id) for a in g.get("assignments", [])])
                for g in data["fhrp_groups"]
            ])
        except Exception as e:
            log("WARN", f"  Cisco FHRP sync failed for {ip}: {e}")


def _sync_fortigate_detail(api, dev_id, ip, probe, data):
    """Best-effort FortiGate detail sync in single_device: interfaces (with native
    MACs), existing site VLAN linkage, and carrier primary IP."""
    ports = data.get("ports") or []
    vlans = data.get("vlans") or []
    iface_vid_map = {}
    vid_map = {}
    try:
        dev_rec = api.dcim.devices.get(id=dev_id)
        site_id = getattr(getattr(dev_rec, "site", None), "id", None)
        if site_id and vlans:
            site_index = _site_vlan_index(site_id)
            fg_host = (probe.get("hostname") or ip).strip()
            sw_gids = _site_switch_group_ids(site_id, exclude_hosts={fg_host})
            iface_vid_map, _ = resolve_fortigate_port_vlans(
                site_index, vlans, lambda _: None, lambda *_: None,
                preferred_group_ids=sw_gids or None)
            for v in vlans:
                if v.get("name") in iface_vid_map and v["vid"] not in vid_map:
                    vid_map[v["vid"]] = iface_vid_map[v["name"]]
    except Exception as e:
        log("WARN", f"  FortiGate VLAN lookup failed for {ip}: {e}")
    try:
        sync_fortigate_interfaces(dev_id, ports, vid_map, port_vid_map=iface_vid_map)
        log("INFO", f"  [OK] FortiGate {ip} — {len(ports)} interfaces synced")
    except Exception as e:
        log("ERROR", f"  FortiGate interface sync failed for {ip}: {e}")


def sync_single_device(ip, family=None, reporter=None):
    """Probe and reconcile one device (or FMC appliance) by IPv4 address."""
    addr = ipaddress.ip_address(str(ip).strip())
    if addr.version != 4:
        raise ValueError("Only IPv4 target addresses are supported.")
    ip = str(addr)
    if family and family not in FAMILIES:
        raise ValueError(f"Unsupported device family: {family}")

    change_log.start_run()
    reset_vpn_caches()
    reset_fhrp_caches()
    reset_ops_caches()
    reporter = reporter or get_reporter()
    api = get_netbox()
    ensure_custom_fields()

    families = [family] if family else list(FAMILIES.keys())
    for fam in families:
        probe_fn, collect_fn, ensure_fn = FAMILIES[fam]
        rep_key = _REPORTER_FAMILIES.get(fam, fam)
        log("INFO", f"Probing {ip} as {fam} ...")
        probe = probe_fn(ip)
        if not probe:
            log("WARN", f"  {ip} did not respond as {fam}")
            continue

        reporter.start_family(rep_key)
        reporter.record_device_outcome("discovered", family=rep_key, count=1)
        log("INFO", f"  {ip} identified as {fam}: {probe.get('model')} / {probe.get('serial')}")
        try:
            collect_host = probe.get("host") if fam == "server" else ip
            data = collect_fn(collect_host)

            if fam == "ftd":
                try:
                    ensure_fmc_record(ip, data.get("fmc"))
                except Exception as e:
                    log("WARN", f"  FMC {ip} version update failed: {e}")
                synced = 0
                for ftd in data["ftds"]:
                    mgmt_ip = ftd.get("mgmt_ip")
                    try:
                        dev_id = ensure_fn(ftd, fmc_ip=ip)
                        if mgmt_ip:
                            ensure_primary_ip(dev_id, mgmt_ip, ftd.get("name"))
                            sync_appliance_management_services(dev_id, "ftd", mgmt_ip)
                        synced += 1
                    except Exception as e:
                        log("ERROR", f"  FTD sync failed for {ftd.get('name')}: {e}")
                        record_processing_failure(rep_key, ip, classify_error(e))
                try:
                    sync_vpn_tunnels(data.get("tunnels") or [])
                except Exception as e:
                    log("WARN", f"  FMC {ip} VPN tunnel sync failed: {e}")
                log("INFO", f"  [OK] FMC {ip} — {synced} FTDs synced")
                reporter.finish_family(rep_key)
                return 0

            if fam == "cisco":
                dev_id = ensure_fn(probe, stack=data.get("stack"))
                _sync_cisco_detail(api, dev_id, ip, probe, data)
            else:
                dev_id = ensure_fn(probe)
                if fam == "fortigate":
                    _sync_fortigate_detail(api, dev_id, ip, probe, data)
                carrier = None
                if fam == "fortigate":
                    for p in (data.get("ports") or []):
                        if (p.get("ip") or "").split(" ")[0] == ip:
                            carrier = p["name"]
                            break
                ensure_primary_ip(
                    dev_id, ip, probe.get("hostname"),
                    iface_name=carrier,
                    mac=probe.get("ilo_mac") if fam == "server" else None)
                if fam in ("fortigate", "mikrotik") and data.get("tunnels"):
                    try:
                        sync_vpn_tunnels(data["tunnels"], default_device_id=dev_id)
                    except Exception as e:
                        log("WARN", f"  {fam} {ip} VPN tunnel sync failed: {e}")
                if fam == "fortigate" and data.get("fhrp_groups"):
                    try:
                        sync_fhrp_groups(data["fhrp_groups"])
                    except Exception as e:
                        log("WARN", f"  FortiGate {ip} FHRP sync failed: {e}")
                if fam in ("fortigate", "cisco"):
                    try:
                        sync_rir_aggregates()
                    except Exception as e:
                        log("WARN", f"  RIR/Aggregate sync failed: {e}")
                try:
                    sync_appliance_management_services(
                        dev_id, fam, ip,
                        extra_services=data.get("services") if fam == "fortiweb" else None,
                    )
                except Exception as e:
                    log("WARN", f"  {fam} {ip} service sync failed: {e}")
                try:
                    record_device_ops(
                        dev_id,
                        family=fam,
                        ha_clustered=bool(
                            (fam == "fortigate" and (data.get("ha") or {}).get("clustered"))
                            or (fam == "fortiweb" and len(data.get("ha_members") or []) >= 2)
                        ),
                        stacked=bool(fam == "cisco" and len(data.get("stack") or []) > 1),
                        config_payload=data.get("config_payload"),
                    )
                except Exception as e:
                    log("WARN", f"  {fam} {ip} ops tracking failed: {e}")

            if fam in ("hikvision", "dahua", "unv"):
                process_nvrs([probe], collect_fn, ensure_fn, fam, {}, {}, api)
            elif fam == "unifi":
                rc = _sync_unifi(ip, probe)
                reporter.finish_family(rep_key)
                return rc
            elif fam == "san":
                from netbox_sync.collectors.brocade import sync_san_interfaces
                ports = data.get("ports", [])
                nameserver = data.get("nameserver", [])
                inv = data.get("inventory", {})
                try:
                    sync_san_interfaces(dev_id, ports, nameserver)
                    log("INFO", f"  [OK] SAN {ip} — {len(ports)} ports, {len(nameserver)} nameserver entries")
                except Exception as e:
                    log("ERROR", f"  SAN interface sync failed for {ip}: {e}")
                    record_processing_failure(rep_key, ip, classify_error(e))
                sync_inventory(dev_id, inv)
                log("INFO", f"  [OK] SAN {ip} — {len(inv)} inventory items synced")
            else:
                apply_summary_cf(fam, dev_id, probe, data)
                inv = data.get("inventory", {})
                sync_inventory(dev_id, inv)
                log("INFO", f"  [OK] {fam} {ip} synced (id={dev_id}, {len(inv)} items)")
            reporter.finish_family(rep_key)
            return 0
        except KeyboardInterrupt:
            raise
        except Exception as e:
            log("ERROR", f"  {fam} sync failed for {ip}: {e}")
            record_processing_failure(rep_key, ip, classify_error(e))
            reporter.finish_family(rep_key, status="failed")
            raise RuntimeError(f"{fam} sync failed for {ip}: {e}") from e

    raise RuntimeError(f"{ip} did not match any known device family")
