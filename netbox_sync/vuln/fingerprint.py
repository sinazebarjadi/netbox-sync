"""Extract canonical vendor/product/version fingerprints from NetBox devices and VMs."""
from dataclasses import dataclass
import re


_VERSION_TOKEN_RE = re.compile(
    r"(?:v(?:er)?\.?\s*)?(\d+(?:\.\d+)+(?:[a-zA-Z]\d*|[uU]\d+)?)",
)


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


def extract_clean_version(raw):
    """Extract normalized version string (e.g. '7.2.8', '17.9.4a', '8.0u2') from messy firmware text."""
    text = str(raw or "").strip()
    if not text:
        return ""
    match = _VERSION_TOKEN_RE.search(text)
    if match:
        return match.group(1).lower()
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

    def add(family, vendor, product, raw_ver, cpe_prefix):
        ver = extract_clean_version(raw_ver)
        if not ver and not raw_ver:
            return
        out.append(DeviceFingerprint(
            object_type="device",
            object_id=obj_id,
            device_name=name,
            device_ip=ip or str(cf.get("bmc_ip") or cf.get("cisco_ip") or cf.get("fortigate_ip") or ""),
            site_name=site,
            family=family,
            vendor=vendor,
            product=product,
            version=ver,
            cpe_prefix=cpe_prefix,
            raw_label=str(raw_ver or model).strip()[:120],
        ))

    if cf.get("fortigate_firmware") or cf.get("fortigate_enabled"):
        add("fortigate", "fortinet", "fortios", cf.get("fortigate_firmware"), "cpe:2.3:o:fortinet:fortios")
    if cf.get("cisco_firmware") or cf.get("cisco_enabled"):
        fw = str(cf.get("cisco_firmware") or "")
        prod = "ios_xe" if ("xe" in fw.lower() or "c9" in model_l or "3850" in model_l or "3650" in model_l) else "ios"
        add("cisco", "cisco", prod, fw, f"cpe:2.3:o:cisco:{prod}")
    if cf.get("redfish_bios_version") or cf.get("redfish_enabled"):
        if "hpe" in mfr or "hewlett" in mfr or "proliant" in model_l:
            add("redfish", "hpe", "proliant_system_rom", cf.get("redfish_bios_version"), "cpe:2.3:o:hpe:proliant_system_rom")
        elif "dell" in mfr or "poweredge" in model_l:
            add("redfish", "dell", "poweredge_bios", cf.get("redfish_bios_version"), "cpe:2.3:o:dell:poweredge_bios")
        else:
            add("redfish", mfr or "generic", "bmc_firmware", cf.get("redfish_bios_version"), "cpe:2.3:o:generic:bmc")
    if cf.get("storage_firmware") or cf.get("storage_enabled"):
        add("storage", "hpe", "msa_storage", cf.get("storage_firmware"), "cpe:2.3:o:hpe:msa_storage")
    if cf.get("san_switch_firmware") or cf.get("san_switch_enabled"):
        add("san_switch", "broadcom", "fabric_os", cf.get("san_switch_firmware"), "cpe:2.3:o:broadcom:fabric_os")
    if cf.get("wlc_firmware"):
        add("ruckus", "commscope", "zonedirector", cf.get("wlc_firmware"), "cpe:2.3:o:commscope:zonedirector")
    if cf.get("unifi_version"):
        add("unifi", "ui", "unifi_network_application", cf.get("unifi_version"), "cpe:2.3:a:ui:unifi_network_application")
    if cf.get("nvr_firmware"):
        if "hikvision" in mfr:
            add("hikvision", "hikvision", "nvr_firmware", cf.get("nvr_firmware"), "cpe:2.3:o:hikvision:nvr")
        elif "dahua" in mfr:
            add("dahua", "dahua", "nvr_firmware", cf.get("nvr_firmware"), "cpe:2.3:o:dahua:nvr")
        elif "uniview" in mfr or "unv" in mfr:
            add("unv", "uniview", "nvr_firmware", cf.get("nvr_firmware"), "cpe:2.3:o:uniview:nvr")
    if "fortiweb" in model_l and cf.get("sw_version"):
        add("fortiweb", "fortinet", "fortiweb", cf.get("sw_version"), "cpe:2.3:a:fortinet:fortiweb")
    if ("ftd" in model_l or "firepower" in model_l) and cf.get("sw_version"):
        add("fmc", "cisco", "firepower_threat_defense", cf.get("sw_version"), "cpe:2.3:a:cisco:firepower_threat_defense")
    if "esxi" in platform_l or "vmware" in platform_l:
        add("vcenter", "vmware", "esxi", platform, "cpe:2.3:o:vmware:esxi")

    return out


def fingerprint_vm(record):
    """Return DeviceFingerprint objects for a NetBox virtualization.VirtualMachine."""
    cf = _cf_dict(record)
    platform = _platform_name(record) or str(cf.get("vc_guest_os") or "")
    plat_l = platform.lower()
    if not plat_l:
        return []
    obj_id = int(getattr(record, "id", 0) or 0)
    name = str(getattr(record, "name", "") or f"vm-{obj_id}")
    ip = _primary_ip_text(record)
    site = _site_name(record)

    rules = (
        ("windows server 2022", "microsoft", "windows_server_2022", "cpe:2.3:o:microsoft:windows_server_2022"),
        ("windows server 2019", "microsoft", "windows_server_2019", "cpe:2.3:o:microsoft:windows_server_2019"),
        ("windows server 2016", "microsoft", "windows_server_2016", "cpe:2.3:o:microsoft:windows_server_2016"),
        ("ubuntu", "canonical", "ubuntu_linux", "cpe:2.3:o:canonical:ubuntu_linux"),
        ("red hat", "redhat", "enterprise_linux", "cpe:2.3:o:redhat:enterprise_linux"),
        ("rhel", "redhat", "enterprise_linux", "cpe:2.3:o:redhat:enterprise_linux"),
        ("centos", "centos", "centos", "cpe:2.3:o:centos:centos"),
        ("debian", "debian", "debian_linux", "cpe:2.3:o:debian:debian_linux"),
        ("vmware", "vmware", "esxi", "cpe:2.3:o:vmware:esxi"),
    )
    for keyword, vendor, product, cpe_prefix in rules:
        if keyword in plat_l:
            return [DeviceFingerprint(
                object_type="virtual_machine",
                object_id=obj_id,
                device_name=name,
                device_ip=ip,
                site_name=site,
                family="vcenter",
                vendor=vendor,
                product=product,
                version=extract_clean_version(platform),
                cpe_prefix=cpe_prefix,
                raw_label=platform[:120],
            )]
    return []


def extract_fingerprints(devices, vms=()):
    """Extract all normalized fingerprints from NetBox devices and VMs."""
    fingerprints = []
    for dev in devices or ():
        fingerprints.extend(fingerprint_device(dev))
    for vm in vms or ():
        fingerprints.extend(fingerprint_vm(vm))
    return fingerprints
