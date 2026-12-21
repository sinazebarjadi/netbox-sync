#!/usr/bin/env python3
"""Sync a single device to NetBox by IP, without running the full discovery.

Usage:
    python sync_single_device.py <ip> [--type server|storage|san|cisco|fortigate|ruckus|unifi|hikvision|dahua|unv|ftd]

Examples:
    python sync_single_device.py 10.168.0.2
    python sync_single_device.py 10.168.0.2 --type ruckus
    python sync_single_device.py 10.168.0.2 --type dahua
    python sync_single_device.py 10.168.0.2 --type ftd    # FMC IP, syncs all managed FTDs
"""
import argparse
import os
import sys

from netbox_sync.config import log, _validate_config
from netbox_sync.netbox import (get_netbox, ensure_custom_fields,
                                ensure_server_device, ensure_storage_device,
                                ensure_san_switch_device, ensure_cisco_device,
                                ensure_fortigate_device, ensure_ruckus_device,
                                ensure_unifi_console, ensure_hikvision_device,
                                ensure_dahua_device, ensure_unv_device,
                                ensure_ftd_device, ensure_ap_device,
                                mark_ap_offline)
from netbox_sync.collectors.redfish import probe_redfish, rf_collect_inventory
from netbox_sync.collectors.msa import probe_storage, storage_collect_inventory
from netbox_sync.collectors.brocade import probe_san_switch, san_collect_inventory
from netbox_sync.collectors.cisco import (probe_cisco_switch, cisco_collect_inventory,
                                          sync_cisco_interfaces, ensure_vlan_group,
                                          sync_cisco_vlans, sync_interface_vlans,
                                          ensure_svi_interface)
from netbox_sync.ipam import (_containing_prefix, _prefix_masklen,
                              ensure_host_ip, sweep_stale_host_ips)
from netbox_sync.collectors.fortigate import probe_fortigate, fortigate_collect
from netbox_sync.collectors.ruckus import probe_ruckus, ruckus_collect
from netbox_sync.collectors.unifi import probe_unifi, unifi_collect
from netbox_sync.collectors.hikvision import probe_hikvision, hikvision_collect
from netbox_sync.collectors.dahua import probe_dahua, dahua_collect
from netbox_sync.collectors.unv import probe_unv, unv_collect
from netbox_sync.collectors.ftd import probe_ftd, ftd_collect
from netbox_sync.sync import process_nvrs, sync_inventory, ensure_primary_ip
from netbox_sync.summary_fields import apply_summary_cf

FAMILIES = {
    "server":    (probe_redfish, rf_collect_inventory, ensure_server_device),
    "storage":   (probe_storage, storage_collect_inventory, ensure_storage_device),
    "san":       (probe_san_switch, san_collect_inventory, ensure_san_switch_device),
    "cisco":     (probe_cisco_switch, cisco_collect_inventory, ensure_cisco_device),
    "fortigate": (probe_fortigate, fortigate_collect, ensure_fortigate_device),
    "ruckus":    (probe_ruckus, ruckus_collect, ensure_ruckus_device),
    "unifi":     (probe_unifi, unifi_collect, ensure_unifi_console),
    "hikvision": (probe_hikvision, hikvision_collect, ensure_hikvision_device),
    "dahua":     (probe_dahua, dahua_collect, ensure_dahua_device),
    "unv":       (probe_unv, unv_collect, ensure_unv_device),
    "ftd":       (probe_ftd, ftd_collect, ensure_ftd_device),
}


def _sync_unifi(ip, probe):
    """UniFi single-device path: console + every AP on the controller.

    Mirrors the nightly pipeline's UniFi section — collecting the console
    alone leaves APs un-synced, which is why new APs never appeared after
    a Sync Single Device run.
    """
    from netbox_sync.sync import sync_unifi_wlans, resolve_site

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
                        ensure_primary_ip(_ap_id.id, ap["ip"], ap.get("name"))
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


def main():
    parser = argparse.ArgumentParser(description="Sync a single device to NetBox by IP")
    parser.add_argument("ip", help="IP address of the device (for FTD: the FMC management IP)")
    parser.add_argument("--type", choices=list(FAMILIES.keys()),
                        help="Device family (auto-detect if omitted)")
    args = parser.parse_args()

    try:
        _validate_config()
    except RuntimeError as exc:
        log("ERROR", str(exc))
        return 1

    if os.getenv("SYNC_LOCK_BACKEND", "file").lower() == "redis":
        from netbox_sync.locking import configured_execution_lock
        try:
            with configured_execution_lock():
                return _run_single(args)
        except KeyboardInterrupt:
            log("INFO", "Aborted by user.")
            return 130
        except Exception as exc:
            log("ERROR", str(exc))
            return 1
    return _run_single(args)


def _run_single(args):
    api = get_netbox()
    ensure_custom_fields()

    ip = args.ip
    families = [args.type] if args.type else list(FAMILIES.keys())

    for fam in families:
        probe_fn, collect_fn, ensure_fn = FAMILIES[fam]
        log("INFO", f"Probing {ip} as {fam} ...")
        probe = probe_fn(ip)
        if not probe:
            log("WARN", f"  {ip} did not respond as {fam}")
            continue

        log("INFO", f"  {ip} identified as {fam}: {probe.get('model')} / {probe.get('serial')}")
        try:
            # Server collectors take host (IP:port), not just IP
            collect_host = probe.get("host") if fam == "server" else ip
            data = collect_fn(collect_host)

            if fam == "ftd":
                # FTD path: the IP is the FMC; enumerate all managed FTDs
                synced = 0
                for ftd in data["ftds"]:
                    mgmt_ip = ftd.get("mgmt_ip")
                    try:
                        dev_id = ensure_fn(ftd, fmc_ip=ip)
                        if mgmt_ip:
                            ensure_primary_ip(dev_id, mgmt_ip, ftd.get("name"))
                        synced += 1
                    except Exception as e:
                        log("ERROR", f"  FTD sync failed for {ftd.get('name')}: {e}")
                log("INFO", f"  [OK] FMC {ip} — {synced} FTDs synced")
                return 0

            if fam == "cisco":
                # A stack -> one device PER member. The collector gathers the
                # membership (show switch); it must be forwarded just like the
                # nightly pipeline does, otherwise only the active unit syncs.
                dev_id = ensure_fn(probe, stack=data.get("stack"))
                _sync_cisco_detail(api, dev_id, ip, probe, data)
            else:
                dev_id = ensure_fn(probe)
                ensure_primary_ip(dev_id, ip, probe.get("hostname"))
            if fam in ("hikvision", "dahua", "unv"):
                # NVR path: process cameras
                process_nvrs([probe], collect_fn, ensure_fn, fam, {}, {}, api)
            elif fam == "unifi":
                # UniFi path: console + APs + WLANs
                return _sync_unifi(ip, probe)
            elif fam == "san":
                # SAN switch path: sync FC interfaces + inventory
                from netbox_sync.collectors.brocade import sync_san_interfaces
                ports = data.get("ports", [])
                nameserver = data.get("nameserver", [])
                inv = data.get("inventory", {})
                try:
                    sync_san_interfaces(dev_id, ports, nameserver)
                    log("INFO", f"  [OK] SAN {ip} — {len(ports)} ports, {len(nameserver)} nameserver entries")
                except Exception as e:
                    log("ERROR", f"  SAN interface sync failed for {ip}: {e}")
                sync_inventory(dev_id, inv)
                log("INFO", f"  [OK] SAN {ip} — {len(inv)} inventory items synced")
            else:
                # Write the summary-level custom fields (cpu/ram/bios/port_count
                # ...) exactly like the nightly pipeline — otherwise manual
                # single-device runs leave those fields empty until a nightly.
                apply_summary_cf(fam, dev_id, probe, data)
                inv = data.get("inventory", {})
                sync_inventory(dev_id, inv)
                log("INFO", f"  [OK] {fam} {ip} synced (id={dev_id}, {len(inv)} items)")
            return 0
        except Exception as e:
            log("ERROR", f"  {fam} sync failed for {ip}: {e}")
            return 1

    log("ERROR", f"  {ip} did not match any known device family")
    return 1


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

    # VLAN group + VLANs (needs the device's site)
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

    # Primary IPv4 on the real mgmt SVI (from show ip interface brief).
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

    # IPAM: host addresses for each SVI inside its containing prefix.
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


if __name__ == "__main__":
    sys.exit(main())
