"""CPE 2.3 and vendor-version range matcher with explicit confidence scoring."""
import re


_PART_SPLIT_RE = re.compile(r"(\d+|[a-zA-Z]+)")

VENDOR_ALIASES = {
    "fortinet": {"fortinet"},
    "cisco": {"cisco"},
    "hpe": {"hpe", "hp", "hewlett_packard_enterprise"},
    "dell": {"dell"},
    "vmware": {"vmware", "broadcom"},
    "broadcom": {"broadcom", "brocade"},
    "ui": {"ui", "ubiquiti"},
    "commscope": {"commscope", "ruckus", "ruckuswireless"},
    "hikvision": {"hikvision"},
    "dahua": {"dahua"},
    "uniview": {"uniview", "unv"},
    "microsoft": {"microsoft"},
    "canonical": {"canonical"},
    "redhat": {"redhat"},
}

PRODUCT_ALIASES = {
    "fortios": {"fortios", "fortigate"},
    "fortiweb": {"fortiweb"},
    "ios_xe": {"ios_xe", "ios"},
    "ios": {"ios", "ios_xe"},
    "firepower_threat_defense": {"firepower_threat_defense", "ftd"},
    "proliant_system_rom": {"proliant_system_rom", "integrated_lights-out_5", "integrated_lights-out_4", "ilo"},
    "poweredge_bios": {"poweredge_bios", "idrac"},
    "msa_storage": {"msa_storage", "msa_2040_san_firmware", "msa_2050_san_firmware", "msa_2060_firmware"},
    "fabric_os": {"fabric_os"},
    "zonedirector": {"zonedirector"},
    "unifi_network_application": {"unifi_network_application", "unifi_controller"},
    "esxi": {"esxi", "vsphere_esxi"},
    "nvr_firmware": {"nvr_firmware", "nvr"},
}


def parse_version_tuple(version_str):
    """Parse dotted/lettered firmware version into comparable tuple tokens."""
    tokens = []
    for raw in _PART_SPLIT_RE.findall(str(version_str or "").lower()):
        if raw.isdigit():
            tokens.append((0, int(raw), ""))
        else:
            tokens.append((1, 0, raw))
    return tuple(tokens)


def compare_versions(left, right):
    """Compare two version strings cleanly (-1, 0, 1)."""
    a = parse_version_tuple(left)
    b = parse_version_tuple(right)
    maxlen = max(len(a), len(b))
    for i in range(maxlen):
        ta = a[i] if i < len(a) else (0, 0, "")
        tb = b[i] if i < len(b) else (0, 0, "")
        if ta[0] != tb[0]:
            return -1 if ta[0] < tb[0] else 1
        if ta[1] != tb[1]:
            return -1 if ta[1] < tb[1] else 1
        if ta[2] != tb[2]:
            return -1 if ta[2] < tb[2] else 1
    return 0


def _match_vendor_product(affected, fp):
    adv_vendor = str(affected.get("vendor") or "").strip().lower()
    adv_product = str(affected.get("product") or "").strip().lower()
    if not adv_vendor or not adv_product:
        return False
    vendor_ok = (adv_vendor == fp.vendor) or (adv_vendor in VENDOR_ALIASES.get(fp.vendor, (fp.vendor,)))
    if not vendor_ok:
        return False
    allowed_products = PRODUCT_ALIASES.get(fp.product, {fp.product})
    return adv_product == fp.product or adv_product in allowed_products or fp.product in adv_product


def correlate_advisory(advisory_ranges, fp, *, min_confidence="version_range"):
    """Check if an advisory's affected_ranges matches DeviceFingerprint.

    Returns (matched: bool, confidence: str) where confidence is one of
    'exact_cpe', 'version_range', or 'model_only'.
    """
    allow_model_only = min_confidence == "model_only"
    for entry in advisory_ranges or ():
        if not isinstance(entry, dict) or not _match_vendor_product(entry, fp):
            continue
        exact_ver = str(entry.get("version") or "").strip()
        v_start_inc = str(entry.get("version_start_including") or "").strip()
        v_start_exc = str(entry.get("version_start_excluding") or "").strip()
        v_end_inc = str(entry.get("version_end_including") or "").strip()
        v_end_exc = str(entry.get("version_end_excluding") or "").strip()
        has_bounds = any((v_start_inc, v_start_exc, v_end_inc, v_end_exc))

        if exact_ver and exact_ver not in ("*", "-"):
            if fp.version and compare_versions(fp.version, exact_ver) == 0:
                return True, "exact_cpe"
            continue

        if has_bounds:
            if not fp.version:
                continue
            if v_start_inc and compare_versions(fp.version, v_start_inc) < 0:
                continue
            if v_start_exc and compare_versions(fp.version, v_start_exc) <= 0:
                continue
            if v_end_inc and compare_versions(fp.version, v_end_inc) > 0:
                continue
            if v_end_exc and compare_versions(fp.version, v_end_exc) >= 0:
                continue
            return True, "version_range"

        if allow_model_only:
            return True, "model_only"

    return False, ""
