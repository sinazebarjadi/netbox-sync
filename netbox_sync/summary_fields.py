"""Shared summary-level custom-field builders.

Both the nightly pipeline (netbox_sync.sync) and the single-device CLI
(sync_single_device) must write the SAME summary custom fields, otherwise
manual single-device runs leave devices with empty cpu/ram/disk/port fields
that only a nightly run would fill. Centralising the builders keeps the two
paths identical.
"""
from netbox_sync.netbox import (
    get_netbox, get_or_create_manufacturer, get_or_create_platform,
    resolve_device_platform,
)
from netbox_sync.config import log


def server_summary_cf(probe, summary):
    """Summary-level server CF payload (nightly writes these after collection)."""
    ip = probe["ip"]
    cf = {
        "bmc_ip":                 ip,
        "redfish_enabled":        True,
        "redfish_model":          summary.get("model"),
        "redfish_power_state":    summary.get("power_state"),
        "redfish_bios_version":   summary.get("bios_version"),
        "redfish_ilo_firmware":   summary.get("ilo_firmware"),
        "redfish_cpu_model":      summary.get("cpu_model"),
        "redfish_cpu_sockets":    summary.get("cpu_sockets"),
        "redfish_cpu_cores":      summary.get("cpu_cores"),
        "redfish_cpu_threads":    summary.get("cpu_threads"),
        "redfish_ram_gib":        summary.get("ram_gib"),
        "redfish_disk_total_gib": summary.get("disk_total_gib"),
    }
    if summary.get("power_watts"):
        cf["redfish_power_watts"] = int(summary["power_watts"])
    return cf


def storage_summary_cf(probe, summary):
    ip = probe["ip"]
    return {
        "storage_ip":                 ip,
        "storage_enabled":            True,
        "storage_health":             summary.get("health") or probe.get("health"),
        "storage_firmware":           summary.get("firmware") or probe.get("firmware"),
        "storage_model":              summary.get("model") or probe.get("model"),
        "storage_disk_count":         summary.get("disk_count"),
        "storage_total_capacity_gib": summary.get("disk_total_gib"),
    }


def cisco_summary_cf(probe, summary):
    ip = probe["ip"]
    return {
        "cisco_ip":         ip,
        "cisco_enabled":    True,
        "cisco_firmware":   summary.get("firmware") or probe.get("firmware"),
        "cisco_model":      summary.get("model") or probe.get("model"),
        "cisco_port_count": summary.get("port_count"),
    }


def fortigate_summary_cf(probe, summary):
    ip = probe["ip"]
    return {
        "fortigate_ip":         ip,
        "fortigate_enabled":    True,
        "fortigate_firmware":   summary.get("firmware") or probe.get("firmware"),
        "fortigate_model":      summary.get("model") or probe.get("model"),
        "fortigate_port_count": summary.get("port_count"),
    }


# family -> builder. Families without a summary CF payload are omitted
# (ruckus / unifi / hikvision / dahua / unv / ftd / san write theirs elsewhere).
SUMMARY_CF_BUILDERS = {
    "server":    server_summary_cf,
    "storage":   storage_summary_cf,
    "cisco":     cisco_summary_cf,
    "fortigate": fortigate_summary_cf,
}


def apply_summary_cf(family, dev_id, probe, data):
    """Write the summary-level custom fields for a device, mirroring the
    nightly pipeline. No-op for families that don't have one. Returns True
    when a payload was applied."""
    builder = SUMMARY_CF_BUILDERS.get(family)
    if builder is None:
        return False
    api = get_netbox()
    summary = (data or {}).get("summary") or {}
    payload = {"id": dev_id, "status": "active",
               "custom_fields": builder(probe, summary)}
    if family in ("server", "cisco") and getattr(getattr(api, "dcim", None), "platforms", None) is not None:
        fw = summary.get("ilo_firmware") if family == "server" else (
            summary.get("firmware") or probe.get("firmware"))
        mfr = probe.get("manufacturer") or ("HPE" if family == "server" else "Cisco")
        mfr_id = (get_or_create_manufacturer(mfr)
                  if getattr(getattr(api, "dcim", None), "manufacturers", None) is not None
                  else None)
        plat_id = get_or_create_platform(
            resolve_device_platform(
                family, firmware=fw, manufacturer=mfr,
                model=summary.get("model") or probe.get("model")),
            manufacturer_id=mfr_id)
        if plat_id is not None:
            payload["platform"] = plat_id
    if summary.get("serial"):
        payload["serial"] = summary["serial"]
    try:
        api.dcim.devices.update([payload])
        return True
    except Exception as e:
        log("ERROR", f"  {family} summary update failed: {e}")
        return False
