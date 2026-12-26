"""Extract canonical vendor/product/version fingerprints from NetBox devices and VMs."""
from dataclasses import dataclass
import re


_VERSION_TOKEN_RE = re.compile(
    r"(?:v(?:er)?\.?\s*)?(\d+(?:\.\d+)+(?:\(\d+[a-zA-Z]*\)[a-zA-Z0-9]*|(?:[a-zA-Z]\d*|[uU]\d+))?)",
)
_MAJOR_TOKEN_RE = re.compile(r"\b(20\d{2}|10|11|\d{1,2})\b")
_MSA_FW_RE = re.compile(r"\b([A-Za-z]{2}\d{3}[A-Za-z]\d+(?:-\d+)?)\b")


@dataclass(frozen=True)
class DeviceFingerprint:
    object_type: str  # "device" or "virtual_machine"
    object_id: int
    device_name: str
    device_ip: str
    site_name: str
    family: str
    vendor: str
    product: str
    version: str
    cpe_prefix: str
    raw_label: str
    model_name: str = ""


def extract_clean_version(raw, *, allow_major_only=False):
    """Extract normalized version string (e.g. '7.2.8', '17.9.4a', '2022') from firmware/OS text."""
    text = str(raw or "").strip()
    if not text:
        return ""
    match = _VERSION_TOKEN_RE.search(text)
    if match:
        return match.group(1).lower()
    if allow_major_only:
        major = _MAJOR_TOKEN_RE.search(text)
        if major:
            return major.group(1).lower()
    return ""


def _primary_ip_text(record):
    pip = getattr(record, "primary_ip", None) or getattr(record, "primary_ip4", None)
    if pip is None:
        return ""
    addr = getattr(pip, "address", None) or str(pip)
    return str(addr).split("/", 1)[0].strip()


def _site_name(record):
    site = getattr(record, "site", None)
    return str(getattr(site, "name", "") or site or "")


def _mfr_name(record):
    dt = getattr(record, "device_type", None)
    mfr = getattr(dt, "manufacturer", None) if dt is not None else None
    return str(getattr(mfr, "name", "") or mfr or "").strip()


def _model_name(record):
    dt = getattr(record, "device_type", None)
    return str(getattr(dt, "model", "") or dt or "").strip()


def _platform_name(record):
    plat = getattr(record, "platform", None)
    return str(getattr(plat, "name", "") or plat or "").strip()


def _cf_dict(record):
    cf = getattr(record, "custom_fields", None)
    if isinstance(cf, dict):
        return cf
    cf = getattr(record, "custom_field_data", None)
    return cf if isinstance(cf, dict) else {}


def fingerprint_device(record):
    """Return a list of DeviceFingerprint objects derived from a NetBox dcim.Device."""
    cf = _cf_dict(record)
    mfr = _mfr_name(record).lower()
    model = _model_name(record)
    model_l = model.lower()
    platform = _platform_name(record)
    platform_l = platform.lower()
    obj_id = int(getattr(record, "id", 0) or 0)
    name = str(getattr(record, "name", "") or f"device-{obj_id}")
    ip = _primary_ip_text(record)
    site = _site_name(record)
    out = []
    seen_keys = set()

    def add(family, vendor, product, raw_ver, cpe_prefix, *, allow_empty_ver=False, precleaned=False):
        ver = str(raw_ver or "").strip().lower() if precleaned else extract_clean_version(raw_ver)
        if not ver and not (raw_ver if allow_empty_ver else False):
            return
        key = (vendor, product, ver, cpe_prefix)
        if key in seen_keys:
            return
        seen_keys.add(key)
        out.append(DeviceFingerprint(
            object_type="device",
            object_id=obj_id,
            device_name=name,
            device_ip=ip or str(
                cf.get("bmc_ip") or cf.get("cisco_ip") or cf.get("fortigate_ip")
                or cf.get("cam_ip") or cf.get("nvr_ip") or cf.get("mikrotik_ip") or ""
            ),
            site_name=site,
            family=family,
            vendor=vendor,
            product=product,
            version=ver,
            cpe_prefix=cpe_prefix,
            raw_label=str(raw_ver or model).strip()[:120],
            model_name=model[:120],
        ))

    if cf.get("fortigate_firmware") or cf.get("fortigate_enabled"):
        add("fortigate", "fortinet", "fortios", cf.get("fortigate_firmware") or platform, "cpe:2.3:o:fortinet:fortios")

    fweb_fw = cf.get("fortiweb_firmware") or cf.get("sw_version") or (platform if "fortiweb" in model_l else "")
    if "fortiweb" in model_l or cf.get("fortiweb_firmware") or cf.get("fortiweb_enabled"):
        add("fortiweb", "fortinet", "fortiweb", fweb_fw, "cpe:2.3:a:fortinet:fortiweb")

    ftd_fw = cf.get("ftd_firmware") or cf.get("sw_version") or (
        platform if ("ftd" in model_l or "firepower" in model_l or "threat defense" in model_l) else ""
    )
    fmc_fw = cf.get("fmc_firmware") or cf.get("ftd_firmware") or cf.get("sw_version") or (
        platform if ("fmc" in model_l or "firepower management" in model_l or "management center" in model_l) else ""
    )
    if cf.get("fmc_firmware") or "fmc" in model_l or "firepower management" in model_l or "management center" in model_l:
        add("fmc", "cisco", "secure_firewall_management_center", fmc_fw, "cpe:2.3:a:cisco:secure_firewall_management_center")
    if cf.get("ftd_firmware") or cf.get("ftd_enabled") or (
        ("ftd" in model_l or "firepower" in model_l or "threat defense" in model_l)
        and "fmc" not in model_l and "management center" not in model_l
    ):
        add("fmc", "cisco", "secure_firewall_threat_defense", ftd_fw, "cpe:2.3:a:cisco:secure_firewall_threat_defense")

    if cf.get("cisco_firmware") or cf.get("cisco_enabled") or (
        "cisco" in mfr
        and "ftd" not in model_l
        and "fmc" not in model_l
        and "firepower" not in model_l
        and "threat defense" not in model_l
        and "management center" not in model_l
        and platform
    ):
        fw = str(cf.get("cisco_firmware") or platform or "")
        if "nx" in model_l or "nexus" in model_l or "nx-os" in platform_l:
            prod = "nx-os"
        elif "xe" in fw.lower() or "xe" in platform_l or "c9" in model_l or "3850" in model_l or "3650" in model_l:
            prod = "ios_xe"
        else:
            prod = "ios"
        add("cisco", "cisco", prod, fw, f"cpe:2.3:o:cisco:{prod}")

    if cf.get("redfish_bios_version") or cf.get("redfish_ilo_firmware") or cf.get("redfish_enabled"):
        bios_ver = cf.get("redfish_bios_version")
        ilo_fw = str(cf.get("redfish_ilo_firmware") or "").strip()
        is_hpe = "hpe" in mfr or mfr == "hp" or "hewlett" in mfr or "proliant" in model_l
        is_dell = "dell" in mfr or "poweredge" in model_l
        if is_hpe:
            add("redfish", "hpe", "proliant_system_rom", bios_ver, "cpe:2.3:o:hpe:proliant_system_rom")
            if ilo_fw:
                gen_match = re.search(r"\bilo\s*([3-7])\b", ilo_fw, re.IGNORECASE)
                if not gen_match:
                    gen_match = re.search(r"\bgen\s*(8|9|10|11|12)\b|\bg(8|9|10|11|12)\b", model_l, re.IGNORECASE)
                    if gen_match:
                        server_gen = gen_match.group(1) or gen_match.group(2)
                        gen_num = {"8": "4", "9": "4", "10": "5", "11": "6", "12": "7"}.get(server_gen, "5")
                    else:
                        gen_num = "5"
                else:
                    gen_num = gen_match.group(1)
                clean_ilo_input = re.sub(r"\bilo\s*[3-7]\b", "", ilo_fw, flags=re.IGNORECASE).strip()
                ilo_prod = f"integrated_lights-out_{gen_num}_firmware"
                add("redfish", "hpe", ilo_prod, clean_ilo_input, f"cpe:2.3:o:hpe:{ilo_prod}")
        elif is_dell:
            add("redfish", "dell", "poweredge_bios", bios_ver, "cpe:2.3:o:dell:poweredge_bios")
            if ilo_fw:
                add("redfish", "dell", "idrac", ilo_fw, "cpe:2.3:o:dell:integrated_dell_remote_access_controller")
        else:
            add("redfish", mfr or "generic", "bmc_firmware", ilo_fw or bios_ver, "cpe:2.3:o:generic:bmc")

    if cf.get("storage_firmware") or cf.get("storage_enabled"):
        raw_stor = str(cf.get("storage_firmware") or platform or "").strip()
        msa_match = _MSA_FW_RE.search(raw_stor)
        msa_ver = msa_match.group(1).lower() if msa_match else extract_clean_version(raw_stor)
        name_l = name.lower()
        if "2040" in model_l or "2042" in model_l or "2040" in name_l or "2042" in name_l:
            msa_prod, msa_cpe = "msa_2040_san_storage_firmware", "cpe:2.3:o:hp:msa_2040_san_storage_firmware"
        elif "2050" in model_l or "2052" in model_l or "2050" in name_l or "2052" in name_l:
            msa_prod, msa_cpe = "msa_2050_san_storage_firmware", "cpe:2.3:o:hpe:msa_2050_san_storage_firmware"
        elif "2060" in model_l or "2062" in model_l or "2060" in name_l or "2062" in name_l:
            msa_prod, msa_cpe = "msa_2060_storage_firmware", "cpe:2.3:o:hpe:msa_2060_storage_firmware"
        else:
            msa_prod, msa_cpe = "msa_storage", "cpe:2.3:o:hpe:msa_storage"
        if msa_ver:
            add("storage", "hpe", msa_prod, msa_ver, msa_cpe, precleaned=True)

    if cf.get("san_switch_firmware") or cf.get("san_switch_enabled") or "brocade" in mfr:
        add(
            "san_switch",
            "broadcom",
            "fabric_operating_system",
            cf.get("san_switch_firmware") or platform,
            "cpe:2.3:o:broadcom:fabric_operating_system",
        )

    if cf.get("wlc_firmware") or cf.get("wlc_enabled"):
        raw_wlc = str(cf.get("wlc_firmware") or platform or "")
        wlc_build = re.search(r"(\d+(?:\.\d+)+)\s+build\s+(\d+)", raw_wlc, re.IGNORECASE)
        if wlc_build:
            add("ruckus", "commscope", "zonedirector", f"{wlc_build.group(1)}.{wlc_build.group(2)}", "cpe:2.3:o:commscope:zonedirector", precleaned=True)
        else:
            add("ruckus", "commscope", "zonedirector", raw_wlc, "cpe:2.3:o:commscope:zonedirector")

    if cf.get("unifi_version") or cf.get("unifi_enabled"):
        add("unifi", "ui", "unifi_network_application", cf.get("unifi_version") or platform, "cpe:2.3:a:ui:unifi_network_application")

    if cf.get("wap_firmware"):
        if "ubiquiti" in mfr or "unifi" in model_l or "u7" in model_l or "uap" in model_l:
            add("unifi", "ui", "unifi_ap_firmware", cf.get("wap_firmware"), "cpe:2.3:o:ui:unifi_access_point_firmware")
        else:
            raw_wap = str(cf.get("wap_firmware") or "")
            wap_build = re.search(r"(\d+(?:\.\d+)+)\s+build\s+(\d+)", raw_wap, re.IGNORECASE)
            if wap_build:
                add("ruckus", "commscope", "ruckus_ap_firmware", f"{wap_build.group(1)}.{wap_build.group(2)}", "cpe:2.3:o:commscope:ruckus_ap_firmware", precleaned=True)
            else:
                add("ruckus", "commscope", "ruckus_ap_firmware", raw_wap, "cpe:2.3:o:commscope:ruckus_ap_firmware")

    nvr_or_cam_fw = cf.get("nvr_firmware") or cf.get("cam_firmware")
    if nvr_or_cam_fw:
        is_cam = bool(cf.get("cam_firmware") and not cf.get("nvr_firmware"))
        prod = "ip_camera_firmware" if is_cam else "nvr_firmware"
        suffix = "ip_camera_firmware" if is_cam else "nvr"
        if "hikvision" in mfr or "ds-" in model_l or "hikvision" in model_l:
            add("hikvision", "hikvision", prod, nvr_or_cam_fw, f"cpe:2.3:o:hikvision:{suffix}")
        elif "dahua" in mfr or "dh-" in model_l or "ipc" in model_l:
            add("dahua", "dahua", prod, nvr_or_cam_fw, f"cpe:2.3:o:dahua:{suffix}")
        elif "uniview" in mfr or "unv" in mfr:
            add("unv", "uniview", prod, nvr_or_cam_fw, f"cpe:2.3:o:uniview:{suffix}")
        elif "exsem" in mfr:
            add("hikvision", "exsem", prod, nvr_or_cam_fw, f"cpe:2.3:o:exsem:{suffix}")
        elif "simaran" in mfr:
            add("hikvision", "simaran", prod, nvr_or_cam_fw, f"cpe:2.3:o:simaran:{suffix}")

    mt_fw = cf.get("mikrotik_firmware") or (cf.get("sw_version") or platform if "mikrotik" in mfr else "")
    if mt_fw and ("mikrotik" in mfr or cf.get("mikrotik_firmware") or cf.get("mikrotik_enabled")):
        add("mikrotik", "mikrotik", "routeros", mt_fw, "cpe:2.3:o:mikrotik:routeros")

    if "esxi" in platform_l or "vmware" in platform_l:
        if "vcenter" in platform_l or "vcsa" in model_l:
            add("vcenter", "vmware", "vcenter_server", platform, "cpe:2.3:a:vmware:vcenter_server")
        else:
            add("vcenter", "vmware", "esxi", platform, "cpe:2.3:o:vmware:esxi")

    # Common enterprise network/storage/security gear via platform or sw_version
    generic_ver = cf.get("sw_version") or platform
    if generic_ver:
        if "palo alto" in mfr or "pan-os" in platform_l:
            add("firewall", "paloaltonetworks", "pan-os", generic_ver, "cpe:2.3:o:paloaltonetworks:pan-os")
        elif "juniper" in mfr or "junos" in platform_l:
            add("switch", "juniper", "junos", generic_ver, "cpe:2.3:o:juniper:junos")
        elif "aruba" in mfr or "arubaos" in platform_l:
            add("switch", "arubanetworks", "arubaos", generic_ver, "cpe:2.3:o:arubanetworks:arubaos")
        elif "synology" in mfr or "dsm" in platform_l:
            add("storage", "synology", "diskstation_manager", generic_ver, "cpe:2.3:a:synology:diskstation_manager")
        elif "qnap" in mfr or "qts" in platform_l:
            add("storage", "qnap", "qts", generic_ver, "cpe:2.3:o:qnap:qts")
        elif "schneider" in mfr or "apc" in mfr:
            add("pdu", "schneider-electric", "apc_firmware", generic_ver, "cpe:2.3:o:schneider-electric:apc")
        elif "pfsense" in platform_l or "pfsense" in model_l:
            add("firewall", "netgate", "pfsense", generic_ver, "cpe:2.3:a:netgate:pfsense")
        elif "opnsense" in platform_l or "opnsense" in model_l:
            add("firewall", "opnsense", "opnsense", generic_ver, "cpe:2.3:a:opnsense:opnsense")

    return out


def fingerprint_vm(record):
    """Return DeviceFingerprint objects for a NetBox virtualization.VirtualMachine.

    Only emit fingerprints backed by verified application/appliance firmware
    custom fields (e.g. fmc_firmware, ftd_firmware). Never guess CVEs from the
    VM guest OS configuration string (platform / vc_guest_os).
    """
    cf = _cf_dict(record)
    obj_id = int(getattr(record, "id", 0) or 0)
    name = str(getattr(record, "name", "") or f"vm-{obj_id}")
    ip = _primary_ip_text(record)
    site = _site_name(record)

    out = []
    fmc_fw = str(cf.get("fmc_firmware") or "").strip()
    if fmc_fw:
        ver = extract_clean_version(fmc_fw)
        if ver:
            out.append(DeviceFingerprint(
                object_type="virtual_machine",
                object_id=obj_id,
                device_name=name,
                device_ip=ip,
                site_name=site,
                family="fmc",
                vendor="cisco",
                product="secure_firewall_management_center",
                version=ver,
                cpe_prefix="cpe:2.3:a:cisco:secure_firewall_management_center",
                raw_label=fmc_fw[:120],
            ))
    ftd_fw = str(cf.get("ftd_firmware") or "").strip()
    if ftd_fw:
        ver = extract_clean_version(ftd_fw)
        if ver:
            out.append(DeviceFingerprint(
                object_type="virtual_machine",
                object_id=obj_id,
                device_name=name,
                device_ip=ip,
                site_name=site,
                family="fmc",
                vendor="cisco",
                product="secure_firewall_threat_defense",
                version=ver,
                cpe_prefix="cpe:2.3:a:cisco:secure_firewall_threat_defense",
                raw_label=ftd_fw[:120],
            ))
    return out


def extract_fingerprints(devices, vms=()):
    """Extract all normalized fingerprints from NetBox devices and VMs."""
    fingerprints = []
    for dev in devices or ():
        fingerprints.extend(fingerprint_device(dev))
    for vm in vms or ():
        fingerprints.extend(fingerprint_vm(vm))
    return fingerprints
