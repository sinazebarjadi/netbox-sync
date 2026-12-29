"""run_sync: the main reconciliation job — scan, ensure devices, collect and
sync inventory, sync SAN interfaces, then mark unreachable devices offline."""
from concurrent.futures import ThreadPoolExecutor, as_completed
import time

from netbox_sync.collectors.brocade import san_collect_inventory, sync_san_interfaces
from netbox_sync.collectors.cisco import (cisco_collect_inventory,
                                          sync_cisco_interfaces,
                                          ensure_vlan_group,
                                          sync_cisco_vlans,
                                          sync_interface_vlans,
                                          ensure_svi_interface,
                                          sweep_stale_vlans,
                                          sweep_legacy_site_vlans,
                                          sync_cdp_cables,
                                          sync_camera_cable,
                                          sync_device_cable,
                                          build_mac_map,
                                          build_host_mac_map,
                                          build_attachment_mac_map,
                                          _site_vlan_index,
                                          _site_switch_group_ids,
                                          _mac_to_cisco,
                                          _cisco_mac_lookup,
                                          _norm_sw_name,
                                          _broadcast_components,
                                          _component_key,
                                          _assign_component_keys,
                                          _sweep_stale_groups)
from netbox_sync.collectors.fortigate import (fortigate_collect,
                                              sync_fortigate_interfaces,
                                              resolve_fortigate_vlans,
                                              resolve_fortigate_port_vlans,
                                              _fortigate_iface_mac)
from netbox_sync.collectors.fortiweb import fortiweb_collect
from netbox_sync.collectors.ftd import ftd_collect
from netbox_sync.collectors.hikvision import hikvision_collect
from netbox_sync.collectors.dahua import dahua_collect
from netbox_sync.collectors.unv import unv_collect
from netbox_sync.collectors.msa import storage_collect_inventory
from netbox_sync.collectors.redfish import rf_collect_inventory
from netbox_sync.collectors.ruckus import (ruckus_collect, probe_ruckus,
                                           _ruckus_role_and_cluster,
                                           _parse_ha_map)
from netbox_sync.collectors.unifi import unifi_collect
from netbox_sync.collectors.mikrotik import mikrotik_collect
from netbox_sync.config import (log, RUCKUS_HA_MAP, POWER_SYNC_ENABLED,
                                 VCENTER_SYNC_ENABLED, HOST_CABLING_ENABLED,
                                 HOST_ETHERNET_ENABLED, HOST_ILO_ENABLED,
                                 SCAN_WORKERS, power_watts_for_model)
from netbox_sync.vcenter_sync import sync_vcenter_all
from netbox_sync.collectors.vcenter import collect_host_adapters, collect_host_port_map
from netbox_sync.host_cabling import (sync_host_cabling, sync_host_ethernet,
                                      sync_ilo_cabling)
from netbox_sync.report import (classify_error, clear as clear_scan_report,
                                get_reporter, print_summary, record_processing_failure)
from netbox_sync.ipam import (_prefix_from_ip, _iface_addr_with_prefixlen,
                              ensure_prefix, ensure_host_ip,
                              PrefixLookup, _prefix_masklen,
                              sweep_collected_prefixes, sweep_stale_host_ips,
                              build_ip_bare_index,
                              sync_nat_ips, sweep_nat_ips,
                              sync_nat_services, sweep_nat_services,
                              sync_device_services,
                              sync_appliance_management_services,
                              sync_parent_prefixes, sweep_stale_parents,
                              sync_rir_aggregates)
from netbox_sync.vpn_sync import reset_vpn_caches, sync_vpn_tunnels
from netbox_sync.fhrp_sync import reset_fhrp_caches, sync_fhrp_groups
from netbox_sync.ops_tracking import record_device_ops, reset_ops_caches
from netbox_sync.netbox import (get_netbox, ensure_server_device,
                                ensure_storage_device, ensure_san_switch_device,
                                ensure_cisco_device, ensure_fortigate_device,
                                ensure_fortiweb_device, ensure_ftd_device,
                                ensure_fmc_record,
                                ensure_mikrotik_device,
                                ensure_ruckus_device, ensure_ap_device,
                                ensure_hikvision_device, ensure_camera_device,
                                ensure_dahua_device, ensure_unv_device,
                                ensure_camera_interface,
                                CAMERA_IFACE_NAME,
                                ensure_primary_ip,
                                mark_server_offline, mark_storage_offline,
                                mark_san_offline, mark_cisco_offline,
                                mark_fortigate_offline, mark_fortiweb_offline,
                                mark_ftd_offline, mark_mikrotik_offline, mark_ap_offline,
                                mark_ruckus_offline, mark_hikvision_offline,
                                mark_dahua_offline, mark_unv_offline,
                                mark_camera_offline, check_device_missing,
                                mark_unifi_offline,
                                ensure_unifi_console, get_or_create_site,
                                sync_wireless_lans, sweep_wireless_lans,
                                 ensure_custom_fields_if_set,
                                 ensure_custom_fields,
                                 _check_offline,
                                 sync_inventory,
                                 sync_device_power, sync_rack_power,
                                 get_or_create_manufacturer,
                                 get_or_create_inventory_role,
                                 get_or_create_platform,
                                 resolve_device_platform)
from netbox_sync.scanner import scan_all
from netbox_sync.utils import resolve_site, identity_mac
from netbox_sync.netbox import get_netbox, ensure_device_interface
from netbox_sync import change_log


def sync_unifi_wlans(data, console_name, desc_site_votes, site_indexes,
                     group_vlan_seen, legacy_sites, *, fg_hosts=()):
    """Aggregate a UniFi console's WLANs console-globally (unique SSIDs,
    first site wins) and resolve VLAN bindings per site (first unique match
    wins; missing VLANs are created in the majority-AP site)."""
    desc_by_name = {s["name"]: s["desc"] for s in data["sites"]}
    # UniFi site -> NetBox site: majority of its APs' resolved sites.
    desc_site = {d: max(v, key=v.get)
                 for d, v in desc_site_votes.items()}
    site_id_by_name = {}
    switch_gids_by_site = {}
    wlan_by_ssid = {}
    for sname, wlist in (data["wlans"] or {}).items():
        for w in wlist:
            entry = wlan_by_ssid.setdefault(
                w["ssid"], dict(w, vlan_id=None, _bindings=[]))
            vid = (data["networks"].get(sname) or {}).get(
                w.get("networkconf_id"))
            if vid:
                entry["_bindings"].append((desc_by_name.get(sname), vid))
    vid_map = {}
    missing = {}   # netbox site name -> [{vid, name, status}]
    for entry in wlan_by_ssid.values():
        for desc, vid in entry["_bindings"]:
            site_name = desc_site.get(desc)
            if not site_name:
                continue   # no APs at that UniFi site -> can't place
            site_id = site_id_by_name.get(site_name)
            if site_id is None:
                site_id = get_or_create_site(site_name)
                site_id_by_name[site_name] = site_id
            site_index = site_indexes.get(site_id)
            if site_index is None:
                site_index = _site_vlan_index(site_id)
                site_indexes[site_id] = site_index
            matches = site_index.get(vid, [])
            if len(matches) > 1:
                if site_id not in switch_gids_by_site:
                    try:
                        switch_gids_by_site[site_id] = _site_switch_group_ids(
                            site_id, exclude_hosts=fg_hosts)
                    except Exception:
                        switch_gids_by_site[site_id] = set()
                sw_gids = switch_gids_by_site[site_id]
                pref = [m for m in matches if m[0] in sw_gids]
                if pref:
                    matches = pref
            if len(matches) == 1:
                entry["vlan_id"] = vid
                vid_map[vid] = matches[0][1]
                break
        else:
            if entry["_bindings"]:
                desc, vid = entry["_bindings"][0]
                site_name = desc_site.get(desc)
                if site_name:
                    entry["vlan_id"] = vid
                    missing.setdefault(site_name, []).append(
                        {"vid": vid, "name": f"VLAN{vid:04d}",
                         "status": "active"})
    for site_name, vlans in missing.items():
        site_id = site_id_by_name[site_name]
        group_id = ensure_vlan_group(site_id, console_name)
        created = sync_cisco_vlans(group_id, console_name, vlans)
        vid_map.update(created)
        group_vlan_seen.setdefault(group_id, set()).update(created.keys())
        legacy_sites.add(site_id)
    seen_ssids = sync_wireless_lans(console_name,
                                    list(wlan_by_ssid.values()),
                                    vid_map, group_prefix="UniFi")
    sweep_wireless_lans(console_name, seen_ssids)
    log("INFO", f"  [OK] UniFi {data['summary'].get('reported_ip')} — "
                f"{len(data['aps'])} APs, "
                f"{len(seen_ssids)} WLANs, "
                f"{len(data['sites'])} sites synced")


# NVR names used as cam_nvr linkage keys must be unique per NVR. Hikvision
# NVRs with an unconfigured deviceName all report "Network Video Recorder" —
# sharing one key made each NVR's camera sweep offline the OTHER NVRs'
# cameras (219 cameras mass-offlined on 2026-08-11).
_GENERIC_NVR_NAMES = {"", "nvr", "network video recorder"}


def _unique_nvr_name(raw_name, hostname, ip, family):
    raw = (raw_name or "").strip()
    if raw.lower() in _GENERIC_NVR_NAMES:
        raw = (hostname or "").strip()
    if raw.lower() in _GENERIC_NVR_NAMES:
        raw = f"{family.lower()}-nvr-{ip.replace('.', '-')}"
    return raw


def _collect_parallel(probes, collect_fn, *, key_fn=lambda p: p["ip"],
                      max_workers=None, retries=1, retry_delay=0):
    """Collect hardware telemetry concurrently while preserving probe order."""
    items = list(probes)
    if not items:
        return {}

    def _run_one(item):
        target = key_fn(item)
        for attempt in range(1, retries + 1):
            try:
                return collect_fn(target), None
            except KeyboardInterrupt:
                raise
            except Exception as exc:
                if attempt < retries:
                    if retry_delay:
                        time.sleep(retry_delay)
                    continue
                return None, exc

    if len(items) == 1:
        return {0: _run_one(items[0])}

    workers = max_workers or min(max(SCAN_WORKERS // 2, 4), 10)
    workers = max(1, min(workers, len(items)))
    results = {}
    ex = ThreadPoolExecutor(max_workers=workers)
    futures = {ex.submit(_run_one, p): idx for idx, p in enumerate(items)}
    try:
        for fut in as_completed(futures):
            idx = futures[fut]
            results[idx] = fut.result()
    except KeyboardInterrupt:
        ex.shutdown(wait=False, cancel_futures=True)
        raise
    else:
        ex.shutdown(wait=True)
    return results


def _is_empty_camera_slot(cam):
    """True when an NVR channel carries no identifying data at all.

    An unpopulated NVR slot has no IP, no serial, no model and no MAC — only a
    generic label ("IPCamera 17", "Channel15"). Such a slot must never become a
    NetBox device. Any one identifier is enough to treat the channel as a real
    camera (Hikvision keeps a configured channel's IP even when the camera is
    merely offline, so an empty slot is genuinely blank).
    """
    if not isinstance(cam, dict):
        return True
    try:
        return not any((cam.get(k) or "").strip() if isinstance(cam.get(k), str)
                       else cam.get(k)
                       for k in ("serial", "ip", "model", "mac"))
    except (AttributeError, TypeError):
        return False


def process_nvrs(probes, collect_fn, ensure_fn, family, mac_map,
                 switch_by_ip, api):
    """Process one NVR family end to end (Hikvision / Dahua / Uniview):
    collect, ensure the NVR device, refresh nvr_* fields + primary IP, then
    sync each camera (device, eth0, primary IP, MAC-table cable) and sweep
    cameras that disappeared."""
    live_ips = set()
    reporter = get_reporter()
    reporter.start_family(f"{family}_nvrs", f"{family} NVRs")
    nvr_collected = _collect_parallel(probes, collect_fn, retries=2, retry_delay=5)
    for idx, probe in enumerate(probes):
        ip = probe["ip"]
        live_ips.add(ip)
        log("INFO", f"Processing {family} NVR {ip}  "
                    f"({probe.get('model')} / {probe.get('serial')})")
        nvr_name = _unique_nvr_name(None, probe.get("hostname"), ip, family)
        data, collect_exc = nvr_collected[idx]
        if collect_exc is not None:
            log("ERROR", f"  {family} collection failed for {ip}: {collect_exc}")
            record_processing_failure(f"{family} NVR", ip, classify_error(collect_exc))
        if data is None:
            # collection failed (restricted account, flaky link, ...), but the
            # probe succeeded — still ensure the NVR device itself so it shows
            # up in NetBox; cameras sync on a later successful run. The camera
            # sweep stays safe: no channel/serial evidence => it skips.
            try:
                dev_id = ensure_fn(probe)
                cf = {"nvr_ip": ip, "nvr_enabled": True,
                      "nvr_model": probe.get("model"),
                      "nvr_firmware": probe.get("firmware")}
                api.dcim.devices.update([{"id": dev_id, "status": "active",
                                          "custom_fields": cf}])
                ensure_primary_ip(dev_id, ip, nvr_name)
            except Exception as e:
                log("ERROR", f"  ensure device failed for {ip}: {e}")
                record_processing_failure(f"{family} NVR", ip, classify_error(e))
            # Mark cameras offline when the NVR is unreachable for consecutive
            # runs — the camera is only "alive" if the NVR reports it.
            _mark_nvr_cameras_offline_if_unreachable(api, ip, nvr_name, family)
            continue

        try:
            dev_id = ensure_fn(probe)
        except Exception as e:
            log("ERROR", f"  ensure device failed for {ip}: {e}")
            record_processing_failure(f"{family} NVR", ip, classify_error(e))
            continue

        nvr_name = _unique_nvr_name(data["summary"].get("name"),
                                    probe.get("hostname"), ip, family)
        try:
            cf = {"nvr_ip": ip, "nvr_enabled": True,
                  "nvr_model": data["summary"].get("model") or probe.get("model"),
                  "nvr_firmware": data["summary"].get("firmware") or probe.get("firmware"),
                  "nvr_camera_count": len(data["cameras"])}
            api.dcim.devices.update([{"id": dev_id, "status": "active",
                                      "custom_fields": cf}])
        except Exception as e:
            log("ERROR", f"  NVR update failed for {ip}: {e}")
            record_processing_failure(f"{family} NVR", ip, classify_error(e))

        try:
            ensure_primary_ip(dev_id, ip, nvr_name)
        except Exception as e:
            log("WARN", f"  NVR primary IPv4 sync failed for {ip}: {e}")

        # Physical disks are synchronized exclusively from ManageEngine
        # AssetExplorer (sync_assetexplorer), never by scanning the NVR.

        # Cameras -> separate devices, linked to the NVR via cam_nvr.
        seen_camera_serials = set()
        seen_camera_channels = set()
        for cam in data["cameras"]:
            # Shared guard for every NVR family: an empty channel slot has no
            # IP, serial, model or MAC and must never become a NetBox device.
            if _is_empty_camera_slot(cam):
                log("DEBUG", f"  {family} NVR {ip}: skipping empty channel "
                             f"{cam.get('channel')}: {cam.get('name')!r}")
                continue
            serial = (cam.get("serial") or "").strip()
            if serial:
                # what the NVR reported — independent of sync success, so a
                # failed ensure can never cause a false offline marking
                seen_camera_serials.add(serial)
            if cam.get("channel") is not None:
                # channel presence alone proves the camera is still attached —
                # a serial fetch failure (NVR rate-limit) must never offline it
                seen_camera_channels.add(str(cam["channel"]))
            try:
                cam_dev = ensure_camera_device(
                    cam, nvr_name, manufacturer=cam.get("manufacturer"))
                cam_iface = None
                if mac_map:
                    try:
                        cam_iface = ensure_camera_interface(
                            cam_dev, bool(cam.get("online")), mac=cam.get("mac"))
                    except Exception as e:
                        log("WARN", f"  camera {cam.get('name')} interface sync failed: {e}")
                if cam.get("ip"):
                    try:
                        ensure_primary_ip(
                            cam_dev, cam["ip"], cam.get("name"),
                            iface_name=CAMERA_IFACE_NAME if cam_iface else None,
                            mac=cam.get("mac"))
                    except Exception as e:
                        log("WARN", f"  camera {cam.get('name')} primary IP failed: {e}")
                if cam_iface and cam.get("mac") and mac_map:
                    try:
                        sync_camera_cable(cam_dev, cam.get("name"), cam_iface,
                                          cam["mac"], mac_map, switch_by_ip)
                    except Exception as e:
                        log("WARN", f"  camera {cam.get('name')} cable sync failed: {e}")
            except Exception as e:
                log("ERROR", f"  camera sync failed for ch{cam.get('channel')}: {e}")

        # Cameras no longer reported by this NVR -> offline after
        # OFFLINE_THRESHOLD consecutive misses (never deleted, and never on a
        # single flaky collect). "Reported" = serial seen OR channel still
        # listed (a serial-fetch failure on a rate-limited NVR must not offline
        # a live camera).
        try:
            for d in list(api.dcim.devices.filter(cf_cam_nvr=nvr_name,
                                                  cf_cam_enabled=True)):
                serial = (d.custom_fields or {}).get("cam_serial") or ""
                # fall back to the device serial field when cam_serial unset
                if not serial:
                    serial = (d.serial or "").strip()
                ch = str((d.custom_fields or {}).get("cam_channel") or "")
                seen = bool((ch and ch in seen_camera_channels)
                            or (serial and serial in seen_camera_serials))
                # No channel and no serial evidence -> leave the camera alone.
                if seen or ch or serial:
                    check_device_missing(d, seen, mark_camera_offline, "camera",
                                         api.dcim.devices)
        except Exception as e:
            log("ERROR", f"  camera offline sweep failed for {ip}: {e}")

        log("INFO", f"  [OK] {family} NVR {ip} — {len(data['cameras'])} cameras synced")
    reporter.finish_family(f"{family}_nvrs")
    return live_ips


def _mark_nvr_cameras_offline_if_unreachable(api, nvr_ip, nvr_name, family):
    """When an NVR is unreachable (collect failed), count a miss per camera.

    A camera is only 'alive' if its NVR reports it. The shared
    OFFLINE_THRESHOLD still applies, so one failed run of a flaky NVR does not
    mark the whole camera set offline."""
    try:
        for d in list(api.dcim.devices.filter(cf_cam_nvr=nvr_name,
                                              cf_cam_enabled=True)):
            check_device_missing(d, False, mark_camera_offline, "camera",
                                 api.dcim.devices)
    except Exception as e:
        log("ERROR", f"  failed to mark cameras offline for unreachable NVR {nvr_ip}: {e}")


def _live_device_ids(api, live_ips, cf_ip_field, cf_enabled_field):
    """Device ids whose inventory is live this run (matched by scanned IP)."""
    ids = set()
    if not live_ips:
        return ids
    try:
        for dev in api.dcim.devices.filter(**{f"cf_{cf_enabled_field}": True}):
            cf = getattr(dev, "custom_fields", None) or {}
            if cf.get(cf_ip_field) in live_ips:
                ids.add(dev.id)
    except Exception as e:
        log("WARN", f"  could not resolve live inventory devices: {e}")
    return ids


def _ruckus_missing(fields, clusters, attempted, live):
    vip = fields.get("wlc_vip")
    units = clusters.get(vip, {}) if vip else {}
    addresses = {vip or fields.get("wlc_ip"), units.get("primary"), units.get("secondary")}
    addresses.discard(None)
    addresses.discard("")
    return bool(addresses) and addresses <= attempted and addresses.isdisjoint(live)


def run_sync():
    change_log.start_run()
    reset_vpn_caches()
    reset_fhrp_caches()
    reset_ops_caches()
    log("INFO", "=" * 60)
    log("INFO", "Unified sync started (servers + storage + SAN + Cisco switches)")
    log("INFO", "=" * 60)

    reporter = get_reporter()
    clear_scan_report()
    reporter.clear()

    # Custom fields MUST exist before anything runs: every lookup/sweep uses
    # cf_* filters, and NetBox silently ignores filters on nonexistent fields
    # (matches ALL devices — mass-offlined a fresh NetBox once).
    try:
        ensure_custom_fields()
    except Exception as e:
        log("ERROR", f"  custom-field bootstrap failed: {e}")
        record_processing_failure("bootstrap", "custom fields", classify_error(e))

    found = scan_all()
    attempted = getattr(found, "attempted", {})
    for family, probes in found.items():
        reporter.start_family(family)
        reporter.record_device_outcome("discovered", family=family, count=len(probes))
    api = get_netbox()

    # ── Process servers ───────────────────────────────────────────────────────
    reporter.start_family("servers", "Servers")
    live_server_ips = {h["ip"] for h in found["servers"]}
    live_storage_ips = {h["ip"] for h in found["storage"]}
    live_server_dev_ids = _live_device_ids(api, live_server_ips,
                                           "bmc_ip", "redfish_enabled")
    live_storage_dev_ids = _live_device_ids(api, live_storage_ips,
                                            "storage_ip", "storage_enabled")

    def _all_live_ids():
        return live_server_dev_ids | live_storage_dev_ids

    server_collected = _collect_parallel(
        found["servers"], rf_collect_inventory, key_fn=lambda p: p["host"]
    )
    for idx, probe in enumerate(found["servers"]):
        ip = probe["ip"]
        host = probe["host"]
        log("INFO", f"Processing SERVER {ip}  ({probe.get('model')} / {probe.get('serial')})")

        try:
            dev_id = ensure_server_device(probe)
        except Exception as e:
            log("ERROR", f"  ensure_server_device failed for {ip}: {e}")
            record_processing_failure("servers", ip, classify_error(e))
            continue
        live_server_dev_ids.add(dev_id)

        try:
            ensure_primary_ip(dev_id, probe["ip"], probe.get("hostname"),
                              mac=probe.get("ilo_mac"))
        except Exception as e:
            log("WARN", f"  primary IPv4 sync failed for {ip}: {e}")

        data, exc = server_collected[idx]
        if exc is not None:
            log("ERROR", f"  inventory collection failed for {ip}: {exc}")
            record_processing_failure("servers", ip, classify_error(exc))
            continue

        s   = data["summary"]
        inv = data["inventory"]

        try:
            plat_id = get_or_create_platform(
                resolve_device_platform(
                    "server", firmware=s.get("ilo_firmware"),
                    manufacturer=probe.get("manufacturer") or "HPE",
                    model=s.get("model") or probe.get("model")),
                manufacturer_id=get_or_create_manufacturer(probe.get("manufacturer") or "HPE"))
            payload = {
                "id": dev_id,
                "status": "active",
                **({"platform": plat_id} if plat_id is not None else {}),
                "custom_fields": {
                    "bmc_ip":                 ip,
                    "redfish_enabled":        True,
                    "redfish_model":          s.get("model"),
                    "redfish_power_state":    s.get("power_state"),
                    "redfish_bios_version":   s.get("bios_version"),
                    "redfish_ilo_firmware":   s.get("ilo_firmware"),
                    "redfish_cpu_model":      s.get("cpu_model"),
                    "redfish_cpu_sockets":    s.get("cpu_sockets"),
                    "redfish_cpu_cores":      s.get("cpu_cores"),
                    "redfish_cpu_threads":    s.get("cpu_threads"),
                    "redfish_ram_gib":        s.get("ram_gib"),
                    "redfish_disk_total_gib": s.get("disk_total_gib"),
                    **({"redfish_power_watts": int(s["power_watts"])}
                       if s.get("power_watts") else {}),
                },
            }
            if s.get("serial"): payload["serial"] = s["serial"]
            api.dcim.devices.update([payload])
        except Exception as e:
            log("ERROR", f"  server update failed for {ip}: {e}")
            record_processing_failure("servers", ip, classify_error(e))

        try:
            sync_inventory(dev_id, inv, live_device_ids=_all_live_ids())
            log("INFO", f"  [OK] Server {ip} — {len(inv)} items synced")
        except Exception as e:
            log("ERROR", f"  inventory sync failed for {ip}: {e}")
            record_processing_failure("servers", ip, classify_error(e))
        try:
            sync_appliance_management_services(dev_id, "server", ip)
            record_device_ops(dev_id, family="server")
        except Exception as e:
            log("WARN", f"  Server {ip} service/ops sync failed: {e}")

    reporter.finish_family("servers")
    # ── Process storage ──────────────────────────────────────────────────────
    reporter.start_family("storage", "Storage")
    storage_collected = _collect_parallel(found["storage"], storage_collect_inventory)
    for idx, probe in enumerate(found["storage"]):
        ip = probe["ip"]
        log("INFO", f"Processing STORAGE {ip}  ({probe.get('model')} / {probe.get('serial')})")

        try:
            dev_id = ensure_storage_device(probe)
        except Exception as e:
            log("ERROR", f"  ensure_storage_device failed for {ip}: {e}")
            record_processing_failure("storage", ip, classify_error(e))
            continue
        live_storage_dev_ids.add(dev_id)

        try:
            ensure_primary_ip(dev_id, probe["ip"], probe.get("hostname"),
                              mac=probe.get("ilo_mac"))
        except Exception as e:
            log("WARN", f"  primary IPv4 sync failed for {ip}: {e}")
        try:
            sync_appliance_management_services(dev_id, "storage", ip)
        except Exception as e:
            log("WARN", f"  Storage {ip} service sync failed: {e}")

        data, exc = storage_collected[idx]
        if exc is not None:
            log("ERROR", f"  inventory collection failed for {ip}: {exc}")
            record_processing_failure("storage", ip, classify_error(exc))
            continue

        summary = data["summary"]
        inv = data["inventory"]

        try:
            payload = {
                "id": dev_id,
                "status": "active",
                "custom_fields": {
                    "storage_ip":                 ip,
                    "storage_enabled":            True,
                    "storage_health":             summary.get("health") or probe.get("health"),
                    "storage_firmware":           summary.get("firmware") or probe.get("firmware"),
                    "storage_model":              summary.get("model") or probe.get("model"),
                    "storage_disk_count":         summary.get("disk_count"),
                    "storage_total_capacity_gib": summary.get("disk_total_gib"),
                },
            }
            if summary.get("serial"): payload["serial"] = summary["serial"]
            api.dcim.devices.update([payload])
        except Exception as e:
            log("ERROR", f"  storage update failed for {ip}: {e}")
            record_processing_failure("storage", ip, classify_error(e))

        try:
            sync_inventory(dev_id, inv, live_device_ids=_all_live_ids())
            log("INFO", f"  [OK] Storage {ip} — {len(inv)} items synced")
        except Exception as e:
            log("ERROR", f"  inventory sync failed for {ip}: {e}")
            record_processing_failure("storage", ip, classify_error(e))

    reporter.finish_family("storage")
    # ── Process SAN switches ──────────────────────────────────────────────────
    reporter.start_family("san_switches", "SAN switches")
    live_san_ips = {h["ip"] for h in found["san_switches"]}
    san_collected = _collect_parallel(found["san_switches"], san_collect_inventory)
    for idx, probe in enumerate(found["san_switches"]):
        ip = probe["ip"]
        log("INFO", f"Processing SAN SWITCH {ip}  ({probe.get('model')} / wwn={probe.get('wwn')})")

        try:
            dev_id = ensure_san_switch_device(probe)
        except Exception as e:
            log("ERROR", f"  ensure_san_switch_device failed for {ip}: {e}")
            record_processing_failure("san_switches", ip, classify_error(e))
            continue

        try:
            ensure_primary_ip(dev_id, probe["ip"], probe.get("hostname"),
                              mac=probe.get("ilo_mac"))
        except Exception as e:
            log("WARN", f"  primary IPv4 sync failed for {ip}: {e}")
        try:
            sync_appliance_management_services(dev_id, "san", ip)
        except Exception as e:
            log("WARN", f"  SAN {ip} service sync failed: {e}")

        data, exc = san_collected[idx]
        if exc is not None:
            log("ERROR", f"  SAN inventory collection failed for {ip}: {exc}")
            record_processing_failure("san_switches", ip, classify_error(e))
            continue

        summary = data["summary"]
        ports = data["ports"]
        nameserver = data["nameserver"]
        inv = data["inventory"]

        try:
            payload = {
                "id": dev_id,
                "status": "active",
                "custom_fields": {
                    "san_switch_ip":        ip,
                    "san_switch_enabled":   True,
                    "san_switch_wwn":       summary.get("wwn") or probe.get("wwn"),
                    "san_switch_firmware":  summary.get("firmware") or probe.get("firmware"),
                    "san_switch_model":     summary.get("model") or probe.get("model"),
                    "san_switch_port_count": summary.get("port_count"),
                },
            }
            if summary.get("serial"): payload["serial"] = summary["serial"]
            api.dcim.devices.update([payload])
        except Exception as e:
            log("ERROR", f"  SAN switch update failed for {ip}: {e}")
            record_processing_failure("san_switches", ip, classify_error(e))

        try:
            sync_san_interfaces(dev_id, ports, nameserver)
            log("INFO", f"  [OK] SAN {ip} — {len(ports)} ports, {len(nameserver)} nameserver entries")
        except Exception as e:
            log("ERROR", f"  SAN interface sync failed for {ip}: {e}")
            record_processing_failure("san_switches", ip, classify_error(e))

        try:
            sync_inventory(dev_id, inv)
            log("INFO", f"  [OK] SAN {ip} — {len(inv)} inventory items synced")
        except Exception as e:
            log("ERROR", f"  SAN inventory sync failed for {ip}: {e}")
            record_processing_failure("san_switches", ip, classify_error(e))

    reporter.finish_family("san_switches")
    # ── Process Cisco switches ────────────────────────────────────────────────
    reporter.start_family("cisco_switches", "Cisco switches")
    live_cisco_ips = {h["ip"] for h in found["cisco_switches"]}
    group_vlan_seen = {}
    switch_group_ips = {}
    site_indexes = {}
    containing_prefix = PrefixLookup()
    site_prefix_seen = {}
    prefix_owners = {}
    legacy_sites = set()

    # Pass 1: collect everything, then ensure devices — broadcast domains are
    # derived from the CDP topology (needs every switch's data first), and the
    # stack membership comes from the collection (show switch / show inventory).
    collected = []
    cisco_collected = _collect_parallel(found["cisco_switches"], cisco_collect_inventory)
    for idx, probe in enumerate(found["cisco_switches"]):
        ip = probe["ip"]
        log("INFO", f"Processing CISCO {ip}  ({probe.get('model')} / {probe.get('serial')})")

        data, exc = cisco_collected[idx]
        if exc is not None:
            log("ERROR", f"  Cisco inventory collection failed for {ip}: {exc}")
            record_processing_failure("cisco_switches", ip, classify_error(exc))
            continue

        try:
            dev_id = ensure_cisco_device(probe, stack=data.get("stack"))
        except Exception as e:
            log("ERROR", f"  ensure_cisco_device failed for {ip}: {e}")
            record_processing_failure("cisco_switches", ip, classify_error(e))
            continue

        collected.append((probe, dev_id, data))

    # Build the CDP topology: nodes = switches, edges = same-site adjacency.
    norm_of_ip = {}
    site_of_ip = {}
    for probe, dev_id, data in collected:
        ip = probe["ip"]
        norm_of_ip[ip] = _norm_sw_name(probe.get("hostname"))
        try:
            dev_rec = api.dcim.devices.get(id=dev_id)
            site_of_ip[ip] = getattr(getattr(dev_rec, "site", None), "id", None)
        except Exception:
            site_of_ip[ip] = None
    name_to_ip = {n: ip for ip, n in norm_of_ip.items() if n}
    edges = []
    for probe, dev_id, data in collected:
        a_ip = probe["ip"]
        a = norm_of_ip[a_ip]
        for n in data["neighbors"]:
            b = _norm_sw_name(n.get("device_id"))
            if b and b in name_to_ip \
                    and site_of_ip.get(a_ip) == site_of_ip.get(name_to_ip[b]):
                edges.append((a, b))
    components = _broadcast_components(set(norm_of_ip.values()), edges)
    vtp_by_name = {norm_of_ip[p["ip"]]: (d["vtp"].get("domain") or "")
                   for p, _, d in collected if norm_of_ip.get(p["ip"])}
    site_by_name = {norm_of_ip[p["ip"]]: site_of_ip.get(p["ip"])
                    for p, _, _ in collected if norm_of_ip.get(p["ip"])}
    key_by_name = _assign_component_keys(components, vtp_by_name, site_by_name)
    if key_by_name:
        log("INFO", f"  Broadcast domains from CDP topology: "
                    f"{sorted(set(key_by_name.values()))}")

    # Pass 2: process each switch with its component's group
    for probe, dev_id, data in collected:
        ip = probe["ip"]
        summary = data["summary"]
        ports = data["ports"]
        neighbors = data["neighbors"]
        vlans = data["vlans"]
        trunks = data["trunks"]
        vtp = data["vtp"]
        ip_brief = data["ip_brief"]
        inv = data["inventory"]

        try:
            fw_str = summary.get("firmware") or probe.get("firmware")
            mod_str = summary.get("model") or probe.get("model")
            plat_id = get_or_create_platform(
                resolve_device_platform(
                    "cisco", firmware=fw_str,
                    manufacturer=probe.get("manufacturer") or "Cisco",
                    model=mod_str),
                manufacturer_id=get_or_create_manufacturer(probe.get("manufacturer") or "Cisco"))
            payload = {
                "id": dev_id,
                "status": "active",
                **({"platform": plat_id} if plat_id is not None else {}),
                "custom_fields": {
                    "cisco_ip":         ip,
                    "cisco_enabled":    True,
                    "cisco_firmware":   summary.get("firmware") or probe.get("firmware"),
                    "cisco_model":      summary.get("model") or probe.get("model"),
                    "cisco_port_count": summary.get("port_count"),
                },
            }
            if summary.get("serial"): payload["serial"] = summary["serial"]
            api.dcim.devices.update([payload])
        except Exception as e:
            log("ERROR", f"  Cisco switch update failed for {ip}: {e}")
            record_processing_failure("cisco_switches", ip, classify_error(e))

        site_id = site_of_ip.get(ip)
        vid_map = {}
        if site_id:
            try:
                key = key_by_name.get(norm_of_ip[ip]) or norm_of_ip[ip] or ip
                group_id = ensure_vlan_group(site_id, key)
                vid_map = sync_cisco_vlans(group_id, probe.get("hostname") or "", vlans)
                group_vlan_seen.setdefault(group_id, set()).update(vid_map.keys())
                switch_group_ips.setdefault(group_id, []).append(probe["ip"])
                legacy_sites.add(site_id)
            except Exception as e:
                log("WARN", f"  VLAN sync failed for {ip}: {e}")
        else:
            log("WARN", f"  no site on device for {ip} — skipping VLAN sync")

        try:
            sync_cisco_interfaces(dev_id, ports)
            log("INFO", f"  [OK] Cisco {ip} — {len(ports)} interfaces synced")
        except Exception as e:
            log("ERROR", f"  Cisco interface sync failed for {ip}: {e}")
            record_processing_failure("cisco_switches", ip, classify_error(e))

        if vid_map:
            try:
                sync_interface_vlans(dev_id, ports, trunks, vid_map)
                log("INFO", f"  [OK] Cisco {ip} — VLAN linkage synced")
            except Exception as e:
                log("ERROR", f"  Cisco VLAN linkage failed for {ip}: {e}")
                record_processing_failure("cisco_switches", ip, classify_error(e))

        # Primary IPv4 goes on the real management interface (SVI from
        # show ip interface brief) when identifiable; synthetic mgmt fallback.
        carrier = ip_brief.get(ip)
        if carrier:
            if carrier not in {p["port"] for p in ports}:
                try:
                    ensure_svi_interface(dev_id, carrier, vid_map)
                except Exception as e:
                    log("WARN", f"  SVI creation failed for {carrier} on {ip}: {e}")
        try:
            ensure_primary_ip(dev_id, probe["ip"], probe.get("hostname"),
                              iface_name=carrier)
        except Exception as e:
            log("WARN", f"  primary IPv4 sync failed for {ip}: {e}")

        # IPAM: SVI host addresses inside their containing prefixes
        seen_host_ips = set()
        try:
            for iface_name, addr in ip_brief.items():
                pfx_rec = containing_prefix(addr)
                if not pfx_rec:
                    log("DEBUG", f"  SVI {iface_name} {addr}: no containing prefix — skipped")
                    continue
                if iface_name not in {p["port"] for p in ports} and iface_name != carrier:
                    try:
                        ensure_svi_interface(dev_id, iface_name, vid_map,
                                             mgmt_only=False)
                    except Exception as e:
                        log("WARN", f"  SVI {iface_name} creation failed for {ip}: {e}")
                masklen = _prefix_masklen(pfx_rec.prefix)
                ip_id = ensure_host_ip(dev_id, f"{addr}/{masklen}", iface_name,
                                       probe.get("hostname") or ip, iface_name)
                if ip_id:
                    seen_host_ips.add(addr)
            log("INFO", f"  [OK] Cisco {ip} — {len(seen_host_ips)} SVI host IPs synced")
        except Exception as e:
            log("WARN", f"  SVI host IP sync failed for {ip}: {e}")
        try:
            sweep_stale_host_ips(dev_id, seen_host_ips | ({ip} if carrier else set()))
        except Exception as e:
            log("ERROR", f"  host IP sweep failed for {ip}: {e}")
            record_processing_failure("cisco_switches", ip, classify_error(e))

        if data.get("fhrp_groups"):
            try:
                fhrp_res = sync_fhrp_groups([
                    dict(g, assignments=[dict(a, device_id=dev_id) for a in g.get("assignments", [])])
                    for g in data["fhrp_groups"]
                ])
                log("INFO", f"  [OK] Cisco {ip} — {fhrp_res['groups']} FHRP groups synced")
            except Exception as e:
                log("WARN", f"  Cisco FHRP sync failed for {ip}: {e}")
        try:
            sync_appliance_management_services(dev_id, "cisco", ip)
            record_device_ops(
                dev_id, family="cisco",
                stacked=len(data.get("stack") or []) > 1,
                config_payload=data.get("config_payload"),
            )
        except Exception as e:
            log("WARN", f"  Cisco {ip} service/ops sync failed: {e}")

        try:
            sync_inventory(dev_id, inv)
            log("INFO", f"  [OK] Cisco {ip} — {len(inv)} inventory items synced")
        except Exception as e:
            log("ERROR", f"  Cisco inventory sync failed for {ip}: {e}")
            record_processing_failure("cisco_switches", ip, classify_error(e))

        try:
            sync_cdp_cables(dev_id, neighbors)
            log("INFO", f"  [OK] Cisco {ip} — {len(neighbors)} neighbors processed")
        except Exception as e:
            log("ERROR", f"  Cisco cable sync failed for {ip}: {e}")
            record_processing_failure("cisco_switches", ip, classify_error(e))

    # MAC -> switch-port map for camera cabling. Empty when no Cisco
    # switches were scanned (family disabled) — cabling then no-ops.
    mac_map = build_mac_map(collected)
    switch_by_ip = {p["ip"]: {"dev_id": d, "name": p.get("hostname") or p["ip"]}
                    for p, d, _ in collected}
    if mac_map:
        log("INFO", f"  camera cabling: MAC map holds {len(mac_map)} entries "
                    f"from {len(collected)} switch(es)")

    # Host-specific MAC map: includes port-channels (PoX) because ESXi hosts
    # connect via LACP trunks, unlike cameras on access ports.
    host_mac_map = build_host_mac_map(collected)
    if host_mac_map:
        log("INFO", f"  host ethernet: MAC map holds {len(host_mac_map)} entries "
                    f"from {len(collected)} switch(es)")

    # ── Physical host cabling (Ethernet via mac_map, FC via SAN WWN) ─────────
    # Runs after the Cisco pass (mac_map/switch_by_ip in memory) and the SAN
    # pass (FC interface descriptions carry connected-device WWNs).
    _run_host_cabling_pass(collect_host_adapters, mac_map, switch_by_ip)
    vmnic_macs = _run_host_ethernet_pass(collect_host_adapters, host_mac_map,
                                         switch_by_ip, collect_host_port_map)
    _run_host_ilo_pass(found["servers"], mac_map, switch_by_ip, vmnic_macs)

    # ── Process FortiGates ────────────────────────────────────────────────────
    reporter.start_family("fortigates", "FortiGates")
    live_fortigate_ips = {h["ip"] for h in found["fortigates"]}
    nat_seen = set()
    nat_ip_index = None
    fortigate_collected = _collect_parallel(found["fortigates"], fortigate_collect)
    for idx, probe in enumerate(found["fortigates"]):
        ip = probe["ip"]
        log("INFO", f"Processing FORTIGATE {ip}  ({probe.get('model')} / {probe.get('serial')})")

        data, exc = fortigate_collected[idx]
        if exc is not None:
            log("ERROR", f"  FortiGate inventory collection failed for {ip}: {exc}")
            record_processing_failure("fortigates", ip, classify_error(exc))
            continue

        ha = data.get("ha") or {}
        try:
            dev_id = ensure_fortigate_device(probe, ha=ha)
        except Exception as e:
            log("ERROR", f"  ensure_fortigate_device failed for {ip}: {e}")
            record_processing_failure("fortigates", ip, classify_error(e))
            continue

        summary = data["summary"]
        ports = data["ports"]
        vlans = data["vlans"]
        neighbors = data["neighbors"]
        inv = data["inventory"]

        try:
            payload = {
                "id": dev_id,
                "status": "active",
                "custom_fields": {
                    "fortigate_ip":         ip,
                    "fortigate_enabled":    True,
                    "fortigate_firmware":   summary.get("firmware") or probe.get("firmware"),
                    "fortigate_model":      summary.get("model") or probe.get("model"),
                    "fortigate_port_count": summary.get("port_count"),
                },
            }
            # Only the primary unit may stamp the cluster device serial
            if summary.get("serial") and (not ha.get("clustered")
                                          or (probe.get("serial") or "")
                                          == (ha.get("primary_serial") or "")):
                payload["serial"] = summary["serial"]
            api.dcim.devices.update([payload])
        except Exception as e:
            log("ERROR", f"  FortiGate update failed for {ip}: {e}")
            record_processing_failure("fortigates", ip, classify_error(e))

        site_id = None
        try:
            dev_rec = api.dcim.devices.get(id=dev_id)
            site_id = getattr(getattr(dev_rec, "site", None), "id", None)
        except Exception:
            site_id = None

        iface_vid_map = {}
        vid_map = {}
        if site_id:
            legacy_sites.add(site_id)
            try:
                site_index = site_indexes.get(site_id)
                if site_index is None:
                    site_index = _site_vlan_index(site_id)
                    site_indexes[site_id] = site_index

                def _get_mac(iface_name):
                    if not iface_name:
                        return None
                    try:
                        return _fortigate_iface_mac(ip, iface_name)
                    except Exception:
                        return None

                def _mac_lookup(vid, mac):
                    if not mac: return None
                    cmac = _mac_to_cisco(mac)
                    if not cmac: return None
                    for cand_gid, _vlan_id in site_index.get(vid, []):
                        for sw_ip in switch_group_ips.get(cand_gid, []):
                            try:
                                if vid in _cisco_mac_lookup(sw_ip, cmac):
                                    return cand_gid
                            except Exception:
                                continue
                    return None

                fg_host = (summary.get("hostname") or probe.get("hostname") or ip).strip()
                fg_hosts_seen = {
                    (p.get("hostname") or p.get("ip") or "").strip()
                    for p in found.get("fortigates", ())
                } | {fg_host}
                secondary_gids = _site_switch_group_ids(site_id, exclude_hosts=fg_hosts_seen)
                iface_vid_map, missing = resolve_fortigate_port_vlans(
                    site_index, vlans, _get_mac, _mac_lookup,
                    preferred_group_ids=set(switch_group_ips.keys()) or None,
                    secondary_group_ids=secondary_gids or None)
                if missing:
                    fg_host = probe.get("hostname") or ip
                    parent_by_name = {
                        p["name"]: p.get("parent") or ""
                        for p in ports if p.get("type") == "vlan"
                    }
                    buckets = {}
                    for v in missing:
                        vid = v["vid"]
                        if vid not in buckets.get(fg_host, {}):
                            gkey = fg_host
                        else:
                            vname = v.get("name") or ""
                            parent_tag = (v.get("parent") or parent_by_name.get(vname) or vname or "extra").strip()
                            gkey = f"{fg_host}:{parent_tag}"
                            if vid in buckets.get(gkey, {}):
                                gkey = f"{fg_host}:{vname or vid}"
                        buckets.setdefault(gkey, {})[vid] = v
                    created_count = 0
                    for gkey, vid_dict in buckets.items():
                        grp_vlans = list(vid_dict.values())
                        group_id = ensure_vlan_group(site_id, gkey)
                        created = sync_cisco_vlans(group_id, probe.get("hostname") or "", grp_vlans)
                        for gv in grp_vlans:
                            if gv["vid"] in created:
                                iface_vid_map[gv["name"]] = created[gv["vid"]]
                        created_count += len(created)
                        group_vlan_seen.setdefault(group_id, set()).update(created.keys())
                    log("INFO", f"  [OK] FortiGate {ip} — {len(iface_vid_map) - created_count} VLANs reused, {created_count} created")
                else:
                    log("INFO", f"  [OK] FortiGate {ip} — all {len(iface_vid_map)} VLANs reused from switches")
                for v in vlans:
                    if v.get("name") in iface_vid_map and v["vid"] not in vid_map:
                        vid_map[v["vid"]] = iface_vid_map[v["name"]]
            except Exception as e:
                log("WARN", f"  FortiGate VLAN resolution failed for {ip}: {e}")
        else:
            log("WARN", f"  no site on device for {ip} — skipping VLAN sync")

        try:
            sync_fortigate_interfaces(dev_id, ports, vid_map, port_vid_map=iface_vid_map)
            log("INFO", f"  [OK] FortiGate {ip} — {len(ports)} interfaces synced")
        except Exception as e:
            log("ERROR", f"  FortiGate interface sync failed for {ip}: {e}")
            record_processing_failure("fortigates", ip, classify_error(e))

        # IPAM: prefixes from interface IPs (real masks) + gateway addresses
        if site_id:
            seen_pfx = site_prefix_seen.setdefault(site_id, set())
            hostname = probe.get("hostname") or ip
            observed = set()
            try:
                for p in ports:
                    pfx = _prefix_from_ip(p.get("ip"))
                    if not pfx:
                        continue
                    target_vlan = iface_vid_map.get(p["name"]) or vid_map.get(p.get("vlanid"))
                    ensure_prefix(pfx, site_id, target_vlan,
                                  hostname, p["name"])
                    observed.add(pfx)
                seen_pfx.update(observed)
                if observed and data.get("prefix_inventory_complete"):
                    prefix_owners.setdefault(site_id, set()).add(hostname)
                log("INFO", f"  [OK] FortiGate {ip} — {len(seen_pfx)} prefixes synced")
            except Exception as e:
                log("WARN", f"  IPAM prefix sync failed for {ip}: {e}")
            seen_host_ips = set()
            try:
                for p in ports:
                    addr_masked, bare = _iface_addr_with_prefixlen(p.get("ip"))
                    if not addr_masked:
                        continue
                    ip_id = ensure_host_ip(dev_id, addr_masked, p["name"],
                                           hostname, p["name"])
                    if ip_id:
                        seen_host_ips.add(bare)
                log("INFO", f"  [OK] FortiGate {ip} — {len(seen_host_ips)} gateway IPs synced")
            except Exception as e:
                log("WARN", f"  gateway IP sync failed for {ip}: {e}")
            try:
                sweep_stale_host_ips(dev_id, seen_host_ips | {ip})
            except Exception as e:
                log("ERROR", f"  host IP sweep failed for {ip}: {e}")
                record_processing_failure("fortigates", ip, classify_error(e))

        # Primary IPv4 goes on the real carrier subinterface (matched from
        # cmdb interface IPs) when identifiable; synthetic mgmt fallback.
        # On HA clusters, only the primary unit may set the cluster's primary
        # IPv4 — a secondary probe never repoints it.
        _is_primary_probe = (not ha.get("clustered")
                             or (probe.get("serial") or "")
                             == (ha.get("primary_serial") or ""))
        if _is_primary_probe:
            carrier = None
            for p in ports:
                if (p.get("ip") or "").split(" ")[0] == ip:
                    carrier = p["name"]
                    break
            try:
                ensure_primary_ip(dev_id, probe["ip"], probe.get("hostname"),
                                  iface_name=carrier)
            except Exception as e:
                log("WARN", f"  primary IPv4 sync failed for {ip}: {e}")
        else:
            log("INFO", f"  {ip} is the secondary HA unit — primary IPv4 follows the primary")

        try:
            sync_inventory(dev_id, inv)
            log("INFO", f"  [OK] FortiGate {ip} — {len(inv)} inventory items synced")
        except Exception as e:
            log("ERROR", f"  FortiGate inventory sync failed for {ip}: {e}")
            record_processing_failure("fortigates", ip, classify_error(e))

        # NAT: VIPs become external IPs with nat_inside to their mapped
        # addresses (per-port fidelity via NetBox Services); pools plain
        fw = data.get("firewall") or {}
        try:
            if nat_ip_index is None and (fw.get("vips") or fw.get("ippools")):
                nat_ip_index = build_ip_bare_index(api)
            nat_seen.update(sync_nat_ips(fw.get("vips"), fw.get("ippools"), ip_index=nat_ip_index))
            svc_seen = sync_nat_services(dev_id, fw.get("vips"), ip_index=nat_ip_index)
            sweep_nat_services(dev_id, svc_seen)
            log("INFO", f"  [OK] FortiGate {ip} — {len(fw.get('vips') or [])} vips, "
                        f"{len(fw.get('ippools') or [])} pools -> IPAM + services")
        except Exception as e:
            log("ERROR", f"  NAT IPAM sync failed for {ip}: {e}")
            record_processing_failure("fortigates", ip, classify_error(e))

        if _is_primary_probe and data.get("tunnels"):
            try:
                vpn_res = sync_vpn_tunnels(data["tunnels"], default_device_id=dev_id)
                log("INFO", f"  [OK] FortiGate {ip} — {vpn_res['tunnels']} VPN tunnels synced "
                            f"({vpn_res['terminations']} terminations)")
            except Exception as e:
                log("WARN", f"  FortiGate VPN tunnel sync failed for {ip}: {e}")

        if _is_primary_probe and data.get("fhrp_groups"):
            try:
                fhrp_res = sync_fhrp_groups(data["fhrp_groups"])
                log("INFO", f"  [OK] FortiGate {ip} — {fhrp_res['groups']} FHRP groups synced "
                            f"({fhrp_res['assignments']} assignments)")
            except Exception as e:
                log("WARN", f"  FortiGate FHRP sync failed for {ip}: {e}")
        try:
            sync_appliance_management_services(dev_id, "fortigate", ip)
            if _is_primary_probe:
                record_device_ops(
                    dev_id, family="fortigate",
                    ha_clustered=bool(ha.get("clustered")),
                    config_payload=data.get("config_payload"),
                )
        except Exception as e:
            log("WARN", f"  FortiGate {ip} service/ops sync failed: {e}")

        try:
            sync_cdp_cables(dev_id, neighbors, protocol="lldp")
            log("INFO", f"  [OK] FortiGate {ip} — {len(neighbors)} neighbors processed")
        except Exception as e:
            log("ERROR", f"  FortiGate cable sync failed for {ip}: {e}")
            record_processing_failure("fortigates", ip, classify_error(e))

    if found["fortigates"]:
        try:
            sweep_nat_ips(nat_seen, ip_index=nat_ip_index)
        except Exception as e:
            log("ERROR", f"  NAT IP sweep failed: {e}")
            record_processing_failure("fortigates", ip, classify_error(e))

    reporter.finish_family("fortigates")
    # ── Process FortiWeb WAFs ────────────────────────────────────────────────
    reporter.start_family("fortiwebs", "FortiWeb WAFs")
    # Device-level inventory only (identity/model/firmware/mode/HA/ports).
    # Serial is the identity; a factory box may have no hostname -> fallback.
    live_fortiweb_ips = {h["ip"] for h in found["fortiwebs"]}
    fortiweb_collected = _collect_parallel(found["fortiwebs"], fortiweb_collect)
    for idx, probe in enumerate(found["fortiwebs"]):
        ip = probe["ip"]
        log("INFO", f"Processing FORTIWEB {ip}  ({probe.get('model')} / {probe.get('serial')})")
        data, exc = fortiweb_collected[idx]
        if exc is not None:
            log("ERROR", f"  FortiWeb collection failed for {ip}: {exc}")
            record_processing_failure("fortiwebs", ip, classify_error(exc))
            continue

        summary = data["summary"]
        ha_members = data.get("ha_members") or []
        extra = {"op_mode": summary.get("op_mode"),
                 "ha_status": summary.get("ha_status"),
                 "port_count": (data.get("interfaces") or {}).get("port_count"),
                 "ha_members": ha_members,
                 "ha_group": data.get("ha_group")}
        # prefer the collected hostname over the probe fallback
        eff_probe = dict(probe)
        if summary.get("name"):
            eff_probe["hostname"] = summary["name"]
        if summary.get("model"):
            eff_probe["model"] = summary["model"]
        if summary.get("version"):
            eff_probe["firmware"] = summary["version"]
        try:
            dev_id = ensure_fortiweb_device(eff_probe, extra)
        except Exception as e:
            log("ERROR", f"  ensure_fortiweb_device failed for {ip}: {e}")
            record_processing_failure("fortiwebs", ip, classify_error(e))
            continue

        # standalone boxes get their primary IP here; the HA path assigns the
        # shared mgmt IP to each node inside ensure_fortiweb_device.
        if len(ha_members) < 2 and dev_id:
            try:
                ensure_primary_ip(dev_id, ip, eff_probe.get("hostname"))
            except Exception as e:
                log("WARN", f"  FortiWeb primary IPv4 sync failed for {ip}: {e}")
        elif len(ha_members) >= 2:
            try:
                sync_fhrp_groups([{
                    "name": f"HA: FortiWeb {data.get('ha_group') or eff_probe.get('hostname') or ip}",
                    "protocol": "other",
                    "group_id": 0,
                    "description": f"FortiWeb HA ({summary.get('ha_status') or 'clustered'}) VIP {ip}",
                    "vips": [ip],
                    "assignments": [
                        {
                            "serial": m.get("serial"),
                            "device_name": m.get("hostname"),
                            "priority": 200 if m.get("role") == "primary" else 100,
                        }
                        for m in ha_members
                    ],
                    "prune_missing": True,
                }])
            except Exception as e:
                log("WARN", f"  FortiWeb FHRP HA sync failed for {ip}: {e}")
        if dev_id:
            try:
                sync_appliance_management_services(
                    dev_id, "fortiweb", ip, extra_services=data.get("services"))
                record_device_ops(
                    dev_id, family="fortiweb",
                    ha_clustered=len(ha_members) >= 2,
                    config_payload={"summary": summary, "services": data.get("services"), "ports": data.get("interfaces")},
                )
            except Exception as e:
                log("WARN", f"  FortiWeb {ip} service/ops sync failed: {e}")
        n = len(ha_members) if len(ha_members) >= 2 else 1
        log("INFO", f"  [OK] FortiWeb {ip} — {summary.get('model')} "
                    f"({summary.get('op_mode')}, HA {summary.get('ha_status')}"
                    + (f", {n} nodes" if n > 1 else "") + ")")

    reporter.finish_family("fortiwebs")
    # ── Process Cisco FTDs (via FMC) ─────────────────────────────────────────
    reporter.start_family("ftds", "Cisco FTDs")
    # Each found entry is an FMC appliance; its managed FTDs are the targets.
    # Each FTD is its own device with its own distinct mgmt IP (no shared-IP).
    live_ftd_ips = set()
    enumerated_fmcs = set()
    ftd_collected = _collect_parallel(found["ftds"], ftd_collect)
    for idx, probe in enumerate(found["ftds"]):
        fmc_ip = probe["ip"]
        log("INFO", f"Processing FMC {fmc_ip}  (FTD enumeration)")
        data, exc = ftd_collected[idx]
        if exc is not None:
            log("ERROR", f"  FTD collection failed for FMC {fmc_ip}: {exc}")
            record_processing_failure("ftds", fmc_ip, classify_error(exc))
            continue

        try:
            ensure_fmc_record(fmc_ip, data.get("fmc"))
        except Exception as e:
            log("WARN", f"  FMC {fmc_ip} version update failed: {e}")

        live_ftd_ips.update(ftd["mgmt_ip"] for ftd in data["ftds"] if ftd.get("mgmt_ip"))
        if (data.get("inventory_complete") and data["ftds"]
                and all(ftd.get("mgmt_ip") for ftd in data["ftds"])):
            enumerated_fmcs.add(fmc_ip)
        for ftd in data["ftds"]:
            mgmt_ip = ftd.get("mgmt_ip")
            try:
                dev_id = ensure_ftd_device(ftd, fmc_ip=fmc_ip)
                if mgmt_ip:
                    try:
                        ensure_primary_ip(dev_id, mgmt_ip, ftd.get("name"))
                        sync_appliance_management_services(dev_id, "ftd", mgmt_ip)
                        record_device_ops(dev_id, family="ftd", config_payload=ftd)
                    except Exception as e:
                        log("WARN", f"  FTD {ftd.get('name')} primary IP failed: {e}")
            except Exception as e:
                log("ERROR", f"  FTD sync failed for {ftd.get('name')}: {e}")
                record_processing_failure("ftds", ftd.get('name'), classify_error(e))
        log("INFO", f"  [OK] FMC {fmc_ip} — {len(data['ftds'])} FTDs synced")
        if data.get("tunnels"):
            try:
                vpn_res = sync_vpn_tunnels(data["tunnels"])
                log("INFO", f"  [OK] FMC {fmc_ip} — {vpn_res['tunnels']} VPN tunnels synced")
            except Exception as e:
                log("WARN", f"  FMC {fmc_ip} VPN tunnel sync failed: {e}")

    reporter.finish_family("ftds")
    # ── Process MikroTik RouterOS ──────────────────────────────────────────
    live_mikrotik_ips = set()
    mt_found = found.get("mikrotiks") or []
    if mt_found:
        reporter.start_family("mikrotiks", "MikroTik RouterOS")
        mt_collected = _collect_parallel(mt_found, mikrotik_collect)
        for idx, probe in enumerate(mt_found):
            ip = probe["ip"]
            try:
                data, exc = mt_collected[idx]
                if exc is not None:
                    raise exc
                eff_probe = data.get("summary") or probe
                dev_id = ensure_mikrotik_device(eff_probe)
                if dev_id:
                    live_mikrotik_ips.add(ip)
                    ensure_primary_ip(dev_id, ip, eff_probe.get("hostname"))
                    try:
                        sync_appliance_management_services(dev_id, "mikrotik", ip)
                        record_device_ops(dev_id, family="mikrotik", config_payload=data.get("config_payload"))
                    except Exception as e:
                        log("WARN", f"  MikroTik {ip} service/ops sync failed: {e}")
                    if data.get("tunnels"):
                        try:
                            vpn_res = sync_vpn_tunnels(data["tunnels"], default_device_id=dev_id)
                            log("INFO", f"  [OK] MikroTik {ip} — {vpn_res['tunnels']} VPN tunnels synced")
                        except Exception as e:
                            log("WARN", f"  MikroTik {ip} VPN tunnel sync failed: {e}")
            except Exception as e:
                log("ERROR", f"  MikroTik collection failed for {ip}: {e}")
                record_processing_failure("mikrotiks", ip, classify_error(e))
        reporter.finish_family("mikrotiks")
    # ── Process Ruckus ZoneDirectors ──────────────────────────────────────────
    reporter.start_family("ruckus", "Ruckus")
    live_ruckus_ips = {h["ip"] for h in found["ruckus"]}
    ruckus_ha_map = _parse_ha_map(RUCKUS_HA_MAP)
    ruckus_collected = _collect_parallel(found["ruckus"], ruckus_collect)
    for idx, probe in enumerate(found["ruckus"]):
        ip = probe["ip"]
        log("INFO", f"Processing RUCKUS {ip}  ({probe.get('model')} / {probe.get('serial')})")
        role, vip = _ruckus_role_and_cluster(ip, ruckus_ha_map)
        data, exc = ruckus_collected[idx]
        if exc is not None:
            log("ERROR", f"  Ruckus collection failed for {ip}: {exc}")
            record_processing_failure("ruckus", ip, classify_error(exc))
            continue

        # cluster identity comes only from vip/primary probes
        eff_probe = probe if role != "secondary" else dict(probe, serial="")
        try:
            dev_id = ensure_ruckus_device(eff_probe, role, vip)
        except Exception as e:
            log("ERROR", f"  ensure_ruckus_device failed for {ip}: {e}")
            record_processing_failure("ruckus", ip, classify_error(e))
            continue

        wlc_name = (data["summary"].get("name") or probe.get("hostname") or ip)
        try:
            cf = {"wlc_ip": ip, "wlc_enabled": True,
                  "wlc_model": data["summary"].get("model") or probe.get("model"),
                  "wlc_firmware": data["summary"].get("version") or probe.get("firmware"),
                  "wlc_ap_count": len(data["aps"]),
                  "wlc_ha_role": role}
            if vip:
                cf["wlc_vip"] = vip
            payload = {"id": dev_id, "status": "active", "custom_fields": cf}
            if role != "secondary" and data["summary"].get("serial"):
                payload["serial"] = data["summary"]["serial"]
            api.dcim.devices.update([payload])
        except Exception as e:
            log("ERROR", f"  ZD update failed for {ip}: {e}")
            record_processing_failure("ruckus", ip, classify_error(e))

        try:
            ensure_primary_ip(dev_id, vip or probe.get("reported_ip") or ip,
                              wlc_name)
        except Exception as e:
            log("WARN", f"  primary IPv4 sync failed for {ip}: {e}")

        if vip and role in ("primary", "secondary"):
            try:
                sync_fhrp_groups([{
                    "name": f"HA: Ruckus {vip}",
                    "protocol": "other",
                    "group_id": 0,
                    "description": f"Ruckus SmartRedundancy VIP {vip}",
                    "vips": [vip],
                    "assignments": [{
                        "device_id": dev_id,
                        "priority": 200 if role == "primary" else 100,
                    }],
                }])
            except Exception as e:
                log("WARN", f"  Ruckus FHRP HA sync failed for {ip}: {e}")
        try:
            sync_appliance_management_services(dev_id, "ruckus", vip or ip)
            record_device_ops(dev_id, family="ruckus", ha_clustered=bool(vip and role in ("primary", "secondary")))
        except Exception as e:
            log("WARN", f"  Ruckus {ip} service/ops sync failed: {e}")

        seen_macs = set()
        wlc_fw = data["summary"].get("version") or probe.get("firmware")
        for ap in data["aps"]:
            try:
                if not ap.get("firmware") and wlc_fw:
                    ap = dict(ap, firmware=wlc_fw)
                ap_dev = ensure_ap_device(ap, wlc_name)
                seen_macs.add(ap["mac"])
                if ap.get("ip"):
                    try:
                        ensure_primary_ip(ap_dev, ap["ip"], ap.get("name"),
                                          mac=ap.get("mac"))
                    except Exception as e:
                        log("WARN", f"  AP {ap.get('name')} primary IP failed: {e}")
            except Exception as e:
                log("ERROR", f"  AP sync failed for {ap.get('mac')}: {e}")
                record_processing_failure("ruckus", ap.get('mac'), classify_error(e))
        try:
            for d in list(api.dcim.devices.filter(cf_wap_wlc=wlc_name,
                                                  cf_wap_enabled=True)):
                mac = (d.custom_fields or {}).get("wap_mac")
                if mac and mac not in seen_macs:
                    mark_ap_offline(d.id, d.name)
        except Exception as e:
            log("ERROR", f"  AP offline sweep failed for {ip}: {e}")
            record_processing_failure("ruckus", ip, classify_error(e))

        try:
            dev_rec = api.dcim.devices.get(id=dev_id)
            site_id = getattr(getattr(dev_rec, "site", None), "id", None)
        except Exception:
            site_id = None
        if site_id:
            try:
                site_index = site_indexes.get(site_id)
                if site_index is None:
                    site_index = _site_vlan_index(site_id)
                    site_indexes[site_id] = site_index
                vid_map = {}
                missing = []
                try:
                    fg_exclude = {(p.get("hostname") or p.get("ip") or "").strip()
                                  for p in found.get("fortigates", ())}
                    sw_gids = _site_switch_group_ids(site_id, exclude_hosts=fg_exclude)
                except Exception:
                    sw_gids = set()
                for w in data["wlans"]:
                    vid = w.get("vlan_id")
                    if not vid:
                        continue
                    matches = site_index.get(vid, [])
                    if len(matches) > 1 and sw_gids:
                        pref = [m for m in matches if m[0] in sw_gids]
                        if pref:
                            matches = pref
                    if len(matches) == 1:
                        vid_map[vid] = matches[0][1]
                    else:
                        missing.append({"vid": vid,
                                        "name": w.get("name") or f"VLAN{vid:04d}",
                                        "status": "active"})
                if missing:
                    group_id = ensure_vlan_group(site_id, wlc_name)
                    created = sync_cisco_vlans(group_id, wlc_name, missing)
                    vid_map.update(created)
                    group_vlan_seen.setdefault(group_id, set()).update(created.keys())
                    legacy_sites.add(site_id)
                seen_ssids = sync_wireless_lans(wlc_name, data["wlans"], vid_map)
                sweep_wireless_lans(wlc_name, seen_ssids)
                log("INFO", f"  [OK] Ruckus {ip} — {len(data['aps'])} APs, "
                            f"{len(seen_ssids)} WLANs synced")
            except Exception as e:
                log("ERROR", f"  Ruckus WLAN sync failed for {ip}: {e}")
                record_processing_failure("ruckus", ip, classify_error(e))
        else:
            log("WARN", f"  no site on device for {ip} — skipping WLAN sync")

    # ZD offline: a cluster is offline only when the VIP AND all its units
    # are unreachable; standalone ZDs go offline when their IP is missing.
    if attempted.get("ruckus"):
        try:
            for dev in list(api.dcim.devices.filter(cf_wlc_enabled=True)):
                if _ruckus_missing(dev.custom_fields or {}, ruckus_ha_map,
                                   attempted["ruckus"], live_ruckus_ips):
                    mark_ruckus_offline(dev.id, dev.name)
        except Exception as e:
            log("ERROR", f"  Ruckus offline sweep failed: {e}")
            record_processing_failure("ruckus", "offline sweep", classify_error(e))

    reporter.finish_family("ruckus")
    # ── Process UniFi OS consoles ────────────────────────────────────────────
    reporter.start_family("unifi", "UniFi consoles")
    # One console manages many sites. APs reuse the shared AP machinery
    # (wap_* fields; wap_group = UniFi site desc, wap_wlc = console name).
    # WLANs are aggregated console-globally (unique SSIDs, first site wins);
    # VLAN bindings are resolved per site, first unique match wins.
    live_unifi_ips = {h["ip"] for h in found["unifi"]}
    unifi_collected = _collect_parallel(found["unifi"], unifi_collect)
    for idx, probe in enumerate(found["unifi"]):
        ip = probe["ip"]
        log("INFO", f"Processing UNIFI {ip}  ({probe.get('model')} / {probe.get('serial')})")
        data, exc = unifi_collected[idx]
        if exc is not None:
            log("ERROR", f"  UniFi collection failed for {ip}: {exc}")
            record_processing_failure("unifi", ip, classify_error(exc))
            continue

        try:
            dev_id = ensure_unifi_console(probe, ap_count=len(data["aps"]),
                                          site_count=len(data["sites"]))
        except Exception as e:
            log("ERROR", f"  ensure_unifi_console failed for {ip}: {e}")
            record_processing_failure("unifi", ip, classify_error(e))
            continue

        console_name = (data["summary"].get("name") or probe.get("hostname") or ip)
        try:
            version = data["summary"].get("version") or probe.get("firmware")
            api.dcim.devices.update([{"id": dev_id, "status": "active",
                                      "custom_fields": {"unifi_version": version}}])
        except Exception as e:
            log("ERROR", f"  UniFi console update failed for {ip}: {e}")
            record_processing_failure("unifi", ip, classify_error(e))

        try:
            ensure_primary_ip(dev_id, ip, console_name)
        except Exception as e:
            log("WARN", f"  UniFi primary IPv4 sync failed for {ip}: {e}")

        # APs: NetBox site comes from the standard SITE_IP_MAP resolution
        # (longest-prefix on the AP's IP, then keyword, then default) — the
        # UniFi site desc is kept only in wap_group. Each UniFi site's
        # majority AP site is remembered for the VLAN resolution below.
        desc_site_votes = {}   # unifi site desc -> {netbox site name: count}
        seen_macs = set()
        for ap in data["aps"]:
            desc = ap.get("group") or ""
            try:
                ap_dev = ensure_ap_device(ap, console_name,
                                          manufacturer="Ubiquiti")
                seen_macs.add(ap["mac"])
                site_name = resolve_site(ap.get("name") or "",
                                         ap.get("ip") or "")
                votes = desc_site_votes.setdefault(desc, {})
                votes[site_name] = votes.get(site_name, 0) + 1
                if ap.get("ip"):
                    try:
                        ensure_primary_ip(ap_dev, ap["ip"], ap.get("name"),
                                          mac=ap.get("mac"))
                    except Exception as e:
                        log("WARN", f"  AP {ap.get('name')} primary IP failed: {e}")
            except Exception as e:
                log("ERROR", f"  UniFi AP sync failed for {ap.get('mac')}: {e}")
                record_processing_failure("unifi", ap.get('mac'), classify_error(e))
        try:
            for d in list(api.dcim.devices.filter(cf_wap_wlc=console_name,
                                                  cf_wap_enabled=True)):
                mac = (d.custom_fields or {}).get("wap_mac")
                if mac and mac not in seen_macs:
                    mark_ap_offline(d.id, d.name)
        except Exception as e:
            log("ERROR", f"  UniFi AP offline sweep failed for {ip}: {e}")
            record_processing_failure("unifi", ip, classify_error(e))

        try:
            fg_exclude = {(p.get("hostname") or p.get("ip") or "").strip()
                          for p in found.get("fortigates", ())}
            sync_unifi_wlans(data, console_name, desc_site_votes,
                             site_indexes, group_vlan_seen, legacy_sites,
                             fg_hosts=fg_exclude)
        except Exception as e:
            log("ERROR", f"  UniFi WLAN sync failed for {ip}: {e}")
            record_processing_failure("unifi", ip, classify_error(e))
    reporter.finish_family("unifi")
    # ── Process NVRs (Hikvision / Dahua / Uniview) ───────────────────────────
    # The NVR is the device; each camera becomes its own device (serial is the
    # identity) with the parent NVR recorded in cam_nvr. Camera IPs are set as
    # primary IPs on the camera device (on eth0 when MAC cabling is active).
    # All three vendors share process_nvrs and the vendor-neutral nvr_*/cam_*
    # custom fields; offline sweeps are manufacturer-scoped (see below).
    live_hikvision_ips = process_nvrs(found["hikvision_nvrs"], hikvision_collect,
                                      ensure_hikvision_device, "Hikvision",
                                      mac_map, switch_by_ip, api)
    live_dahua_ips = process_nvrs(found["dahua_nvrs"], dahua_collect,
                                  ensure_dahua_device, "Dahua",
                                  mac_map, switch_by_ip, api)
    live_unv_ips = process_nvrs(found["unv_nvrs"], unv_collect,
                                ensure_unv_device, "UNV",
                                mac_map, switch_by_ip, api)

    # A VLAN observation does not authorize prefix deletion. Only a
    # complete firewall snapshot can retire its own marked prefixes.
    try:
        parents = sync_parent_prefixes()
    except Exception as e:
        log("WARN", f"  parent prefix sync failed, skipping prefix cleanup: {e}")
    else:
        try:
            for site_id, prefixes in parents.items():
                site_prefix_seen.setdefault(site_id, set()).update(prefixes)
            sweep_collected_prefixes(site_prefix_seen, prefix_owners)
            if parents:
                sweep_stale_parents()
        except Exception as e:
            log("ERROR", f"  prefix sweep failed: {e}")
    # Prefixes must be reconciled before VLANs that they reference.
    try:
        agg_res = sync_rir_aggregates()
        log("INFO", f"  IPAM RIR/Aggregates synced: {agg_res['rirs']} RIRs, "
                    f"{agg_res['aggregates']} aggregates")
    except Exception as e:
        log("WARN", f"  IPAM RIR/Aggregate sync failed: {e}")
    for group_id, seen in group_vlan_seen.items():
        try:
            sweep_stale_vlans(group_id, seen)
        except Exception as e:
            log("ERROR", f"  VLAN sweep failed for group {group_id}: {e}")
    for site_id in legacy_sites:
        try:
            sweep_legacy_site_vlans(site_id)
        except Exception as e:
            log("ERROR", f"  legacy VLAN sweep failed for site {site_id}: {e}")
        try:
            _sweep_stale_groups(site_id, set(group_vlan_seen.keys()), key_by_name)
        except Exception as e:
            log("ERROR", f"  stale group sweep failed for site {site_id}: {e}")

    # ── Mark unreachable devices offline ─────────────────────────────────────
    reporter.start_family("offline_sweeps", "Offline sweeps")
    # A device must be missing from OFFLINE_THRESHOLD consecutive scans before
    # being marked offline. This prevents transient iLO slowness under load
    # from causing false offline markings. Families whose ranges are disabled
    # are NOT swept — disabling a family must never affect its devices.

    # Before offlining, cable every managed end device from this run's MAC
    # tables (APs/NVRs/firewalls/storage/WLCs) so the port map is complete.
    try:
        _run_attachment_cabling_pass(collected, switch_by_ip)
    except Exception as e:
        log("ERROR", f"  attachment cabling failed: {e}")

    _offline_sweep(api, attempted.get("servers"), "cf_redfish_enabled", "bmc_ip",
                   live_server_ips, mark_server_offline, "servers (Redfish)")
    _offline_sweep(api, attempted.get("storage"), "cf_storage_enabled", "storage_ip",
                   live_storage_ips, mark_storage_offline, "storage")
    _offline_sweep(api, attempted.get("san_switches"), "cf_san_switch_enabled", "san_switch_ip",
                   live_san_ips, mark_san_offline, "SAN switches")
    _offline_sweep(api, attempted.get("cisco_switches"), "cf_cisco_enabled", "cisco_ip",
                   live_cisco_ips, mark_cisco_offline, "Cisco switches")
    _offline_sweep(api, attempted.get("fortigates"), "cf_fortigate_enabled", "fortigate_ip",
                   live_fortigate_ips, mark_fortigate_offline, "FortiGates")
    _offline_sweep(api, attempted.get("fortiwebs"), "cf_fortiweb_enabled", "fortiweb_ip",
                   live_fortiweb_ips, mark_fortiweb_offline, "FortiWeb WAFs")
    _offline_sweep(api, enumerated_fmcs, "cf_ftd_enabled", "ftd_ip",
                   live_ftd_ips, mark_ftd_offline, "Cisco FTDs")
    _offline_sweep(api, attempted.get("hikvision_nvrs"), "cf_nvr_enabled", "nvr_ip",
                   live_hikvision_ips, mark_hikvision_offline, "Hikvision NVRs",
                   mfr="Hikvision")
    _offline_sweep(api, attempted.get("dahua_nvrs"), "cf_nvr_enabled", "nvr_ip",
                   live_dahua_ips, mark_dahua_offline, "Dahua NVRs",
                   mfr="Dahua")
    _offline_sweep(api, attempted.get("unv_nvrs"), "cf_nvr_enabled", "nvr_ip",
                   live_unv_ips, mark_unv_offline, "Uniview NVRs",
                   mfr="Uniview")
    _offline_sweep(api, attempted.get("unifi"), "cf_unifi_enabled", "unifi_ip",
                   live_unifi_ips, mark_unifi_offline, "UniFi consoles")
    _offline_sweep(api, attempted.get("mikrotiks"), "cf_mikrotik_enabled", "mikrotik_ip",
                   live_mikrotik_ips, mark_mikrotik_offline, "MikroTik routers")

    reporter.finish_family("offline_sweeps")
    # Respect administrator choices for unrelated custom fields.
    try:
        ensure_custom_fields_if_set()
    except Exception as e:
        log("WARN", f"  custom-field visibility normalization failed: {e}")

    # ── Power utilization: per-device draw + per-rack feed totals ─────────────
    try:
        _power_sync_pass()
    except Exception as e:
        log("ERROR", f"  power sync pass failed: {e}")

    # ── vCenter VMs -> NetBox virtualization (read-only from vCenter) ─────────
    vcenter_summary = {}
    if VCENTER_SYNC_ENABLED:
        try:
            vcenter_summary = sync_vcenter_all()
        except Exception as e:
            vcenter_summary = {"vcenter": {"failed": 1}}
            log("ERROR", f"  vCenter sync failed: {e}")

    # ── Chat history retention (30 days) ─────────────────────────────────────
    try:
        from netbox_sync.chat_retention import prune_chat_history
        res = prune_chat_history()
        if res.get("messages") or res.get("sessions"):
            log("INFO", f"  chat retention: removed {res['messages']} message(s), "
                        f"{res['sessions']} empty old session(s)")
        elif res.get("error"):
            log("WARN", f"  chat retention skipped: {res['error']}")
    except Exception as e:
        log("WARN", f"  chat retention failed: {e}")

    # Families stay active through reconciliation and offline handling. A
    # discovery hit alone is not a successful family reconciliation.
    for family in found:
        reporter.finish_family(family)
    log("INFO", "Unified sync complete")
    log("INFO", "=" * 60)
    print_summary(found)
    return vcenter_summary


def _run_host_cabling_pass(collect_fn, mac_map, switch_by_ip):
    """Collect vCenter host adapters and cable hosts to ToR (eth) + SAN (FC).

    Best-effort: any failure is logged and never aborts the run. Gated behind
    HOST_CABLING_ENABLED (which itself requires vCenter sync)."""
    if not HOST_CABLING_ENABLED:
        return
    try:
        host_adapters = collect_fn()
    except Exception as e:
        log("ERROR", f"  host cabling: adapter collection failed: {e}")
        return
    if not host_adapters:
        return
    try:
        sync_host_cabling(host_adapters, mac_map=mac_map, switch_by_ip=switch_by_ip)
    except Exception as e:
        log("ERROR", f"  host cabling failed: {e}")


def _run_host_ethernet_pass(collect_fn, mac_map, switch_by_ip, port_map_fn=None):
    """Collect vCenter host adapters and cable each vmnic to its switch port.

    Returns the set of all host NIC MACs (needed to recognise a BMC shared
    with a host NIC), or None when the pass is disabled/failed.

    Best-effort: any failure is logged and never aborts the run. Gated behind
    HOST_ETHERNET_ENABLED (which itself requires vCenter sync)."""
    if not HOST_ETHERNET_ENABLED:
        return None
    try:
        host_adapters = collect_fn()
    except Exception as e:
        log("ERROR", f"  host ethernet: adapter collection failed: {e}")
        return None
    if not host_adapters:
        return set()
    vmnic_macs = {(n.get("mac") or "").lower()
                  for ha in host_adapters for n in (ha.get("nics") or [])
                  if n.get("mac")}
    try:
        host_port_map = port_map_fn() if port_map_fn else None
    except Exception as e:
        log("ERROR", f"  host ethernet: CDP port map collection failed: {e}")
        host_port_map = None
    try:
        sync_host_ethernet(host_adapters, mac_map=mac_map, switch_by_ip=switch_by_ip,
                           host_port_map=host_port_map)
    except Exception as e:
        log("ERROR", f"  host ethernet failed: {e}")
    return vmnic_macs


def _run_host_ilo_pass(server_probes, mac_map, switch_by_ip, vmnic_macs=None,
                       collect_fn=collect_host_adapters):
    """Cable host iLO/BMC management ports to their OOB switches.

    BMC MACs come from the Redfish probes of this run (``ilo_mac``); the MAC
    table of the OOB switches locates the physical port. ``vmnic_macs`` (from
    the ethernet pass) keeps shared-NIC BMCs from being cabled twice.

    Best-effort: any failure is logged and never aborts the run. Gated behind
    HOST_ILO_ENABLED.
    """
    if not HOST_ILO_ENABLED:
        return
    if vmnic_macs is None:
        try:
            vmnic_macs = {(n.get("mac") or "").lower()
                          for ha in collect_fn()
                          for n in (ha.get("nics") or []) if n.get("mac")}
        except Exception as e:
            log("WARN", f"  host ilo: cannot collect host NIC MACs: {e}")
            vmnic_macs = set()
    records = [p for p in (server_probes or []) if p.get("ilo_mac")]
    if not records:
        log("DEBUG", "  host ilo: no Redfish probe exposed a BMC MAC")
        return
    try:
        sync_ilo_cabling(records, mac_map=mac_map, switch_by_ip=switch_by_ip,
                         vmnic_macs=vmnic_macs)
    except Exception as e:
        log("ERROR", f"  host ilo cabling failed: {e}")


def _power_sync_pass():
    """Assign a power draw (watts) to every racked device, cable its Power Port
    to the rack's feed, then recompute each rack's feed utilization.

    Draw source per device: live Redfish reading when the server collector
    captured one this run (stored in cf via the summary), else the configurable
    model default. Racks without a Power Feed are skipped. No-op when
    POWER_SYNC_ENABLED is False."""
    if not POWER_SYNC_ENABLED:
        log("INFO", "  power sync disabled — skipping")
        return
    api = get_netbox()
    log("INFO", "  power sync: computing per-rack utilization")

    # Racks that have a feed; only these can report utilization.
    racks_with_feed = {}
    for feed in api.dcim.power_feeds.all():
        rack_id = getattr(feed, "rack_id", None)
        if rack_id is None:
            r = getattr(feed, "rack", None)
            rack_id = getattr(r, "id", None) if r else None
        if rack_id:
            racks_with_feed[rack_id] = getattr(feed, "name", str(rack_id))
    if not racks_with_feed:
        log("INFO", "  power sync: no racks have a power feed — nothing to do")
        return

    # All racked devices in those racks.
    watts_by_rack = {}
    updated = 0
    live = default = 0
    for rack_id in racks_with_feed:
        watts_by_rack[rack_id] = {}
        for dev in api.dcim.devices.filter(rack_id=rack_id):
            dt = getattr(dev, "device_type", None)
            model = getattr(dt, "model", None) if dt else None
            # The virtual PDU is the aggregation point, not a load — exclude it.
            role = getattr(dev, "role", None)
            if getattr(role, "name", None) == "PDU":
                continue
            cf = getattr(dev, "custom_fields", None) or {}
            # Live Redfish reading (written this run by the server collect) is
            # preferred; otherwise fall back to the configurable model default.
            if cf.get("redfish_power_watts"):
                watts = int(cf["redfish_power_watts"])
                live += 1
            else:
                watts = power_watts_for_model(model)
                default += 1
            # Passive gear (patch panels, cable managers, blanks) draws nothing
            # and NetBox rejects allocated_draw < 1 — skip them entirely.
            if not watts or int(watts) < 1:
                continue
            if sync_device_power(dev.id, watts):
                updated += 1
                watts_by_rack[rack_id][dev.id] = watts
    log("INFO", f"  power sync: updated {updated} racked device power ports "
                f"({live} live-measured, {default} model-default)")

    for rack_id in racks_with_feed:
        sync_rack_power(rack_id, per_device_watts=watts_by_rack.get(rack_id))


def _run_attachment_cabling_pass(collected, switch_by_ip):
    """Cable every managed end device in NetBox to its switch port using the
    MAC tables collected in this run (APs on trunk-mode ports, NVRs,
    firewalls, storage systems, WLCs, UniFi consoles). Cameras keep their own
    access-port map and are skipped here.

    Positive-evidence only: a device is moved/created solely when its identity
    MAC is seen on a physical, non-uplink switch port this run; otherwise its
    existing cable is kept (idle devices age out of the MAC table).
    """
    if not HOST_ETHERNET_ENABLED:
        return
    if not collected:
        log("DEBUG", "  attachment cabling: no switch data this run")
        return
    try:
        mac_map = build_attachment_mac_map(collected)
    except Exception as e:
        log("ERROR", f"  attachment cabling: MAC map build failed: {e}")
        return
    if not mac_map:
        return
    api = get_netbox()
    # Switch device names: CDP hostnames are short ("SiteF-SW") while a stack
    # is modelled as "<name>" + "<name>-M2" sharing one management IP. Resolve
    # the primary member (the one holding the interfaces) for every IP.
    for ip, info in list(switch_by_ip.items()):
        name = str(info.get("name") or "")
        if name.endswith("-M2"):
            base = name[:-3]
            try:
                devs = list(api.dcim.devices.filter(name=base))
            except Exception:
                devs = []
            if devs:
                switch_by_ip[ip] = {"dev_id": devs[0].id, "name": devs[0].name}
                continue
        try:
            devs = list(api.dcim.devices.filter(name=name))
        except Exception:
            devs = []
        primary = [d for d in devs if not str(d.name).endswith("-M2")]
        if primary:
            switch_by_ip[ip] = {"dev_id": primary[0].id, "name": primary[0].name}
    families = [
        ("ap", "wap_enabled", "wifig"),
        ("nvr", "nvr_enabled", "nvrg"),
        ("fortigate", "fortigate_enabled", "fwg"),
        ("fortiweb", "fortiweb_enabled", "wafg"),
        ("ftd", "ftd_enabled", "ftdg"),
        ("storage", "storage_enabled", "storg"),
        ("wlc", "wlc_enabled", "wlcg"),
        ("unifi", "unifi_enabled", "unifig"),
    ]
    api = get_netbox()
    summary = {"checked": 0, "cabled": 0, "no_mac": 0, "no_hit": 0}
    for label, cf, iface_name in families:
        try:
            devices = list(api.dcim.devices.filter(**{f"cf_{cf}": True}))
        except Exception as e:
            log("WARN", f"  attachment cabling: {label} query failed: {e}")
            continue
        for dev in devices:
            if (getattr(dev.role, "slug", "") or "") == "camera":
                continue
            mac = identity_mac(dev.custom_fields)
            if not mac:
                summary["no_mac"] += 1
                continue
            if mac not in mac_map:
                summary["no_hit"] += 1
                continue
            summary["checked"] += 1
            try:
                iid = ensure_device_interface(dev.id, iface_name=iface_name,
                                              description=f"netbox-sync: {label} LAN",
                                              mac=mac)
                if not iid:
                    continue
                rec = api.dcim.devices.get(id=dev.id)
                if sync_device_cable(rec, iid, iface_name, mac, mac_map,
                                     switch_by_ip, label):
                    summary["cabled"] += 1
            except Exception as e:
                log("WARN", f"  attachment cabling: {label} {dev.name} failed: {e}")
    log("INFO", f"  attachment cabling: {summary['cabled']} cabled from "
                f"{len(mac_map)} MAC-table ports (checked {summary['checked']}, "
                f"no identity MAC {summary['no_mac']}, not seen {summary['no_hit']})")
    return summary


def _offline_sweep(api, enabled, cf_field, ip_field, live_ips, mark_fn, label,
                   mfr=None):
    """One family's offline pass: every enabled device whose stored IP was not
    seen this scan gets a miss via _check_offline. No-op when the family is
    disabled (empty ranges) so it never offlines its existing devices.

    mfr scopes the sweep to devices of one manufacturer — required for the NVR
    families, which share the nvr_* custom fields across vendors: without it
    the Dahua sweep would offline Hikvision NVRs (and vice versa)."""
    if not enabled:
        return
    log("INFO", f"Checking for unreachable {label} ...")
    try:
        for dev in list(api.dcim.devices.filter(**{cf_field: True})):
            if mfr and (getattr(getattr(dev, "manufacturer", None), "name", "")
                        or "").lower() != mfr.lower():
                continue
            stored_ip = (dev.custom_fields or {}).get(ip_field)
            if not stored_ip: continue
            ip = str(stored_ip).split("/")[0].strip()
            target = dev.custom_fields.get("ftd_fmc") if ip_field == "ftd_ip" else ip
            if enabled is not True and target not in enabled:
                continue
            _check_offline(ip, live_ips, dev.id, dev.name, mark_fn, label, dev,
                           api.dcim.devices)
    except Exception as e:
        log("ERROR", f"{label} offline check failed: {e}")
