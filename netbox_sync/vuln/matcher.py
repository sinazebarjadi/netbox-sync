"""CPE 2.3 and vendor-version range matcher with explicit confidence scoring."""
import re


_PART_SPLIT_RE = re.compile(r"(\d+|[a-zA-Z]+)")

VENDOR_ALIASES = {
    "fortinet": {"fortinet"},
    "cisco": {"cisco"},
    "hpe": {"hpe", "hp", "hewlett_packard_enterprise", "hewlett-packard", "hewlett_packard_enterprise_(hpe)"},
    "hp": {"hp", "hpe", "hewlett_packard_enterprise", "hewlett-packard"},
    "dell": {"dell", "dell_emc"},
    "vmware": {"vmware", "broadcom"},
    "brocade": {"brocade", "broadcom", "brocade_communications_systems,_inc."},
    "broadcom": {"broadcom", "brocade", "vmware", "brocade_communications_systems,_inc."},
    "ui": {"ui", "ubiquiti", "ubiquiti_networks", "ubiquiti_inc", "ubiquiti_inc.", "ubnt"},
    "commscope": {"commscope", "ruckus", "ruckuswireless"},
    "hikvision": {"hikvision"},
    "dahua": {"dahua", "dahuasecurity"},
    "uniview": {"uniview", "unv"},
    "mikrotik": {"mikrotik"},
    "paloaltonetworks": {"paloaltonetworks", "palo_alto_networks"},
    "juniper": {"juniper", "juniper_networks"},
    "arubanetworks": {"arubanetworks", "aruba", "hpe", "hp"},
    "synology": {"synology"},
    "qnap": {"qnap"},
    "netgate": {"netgate", "pfsense"},
    "opnsense": {"opnsense", "deciso"},
    "schneider-electric": {"schneider-electric", "apc"},
    "microsoft": {"microsoft"},
    "canonical": {"canonical", "ubuntu"},
    "redhat": {"redhat", "red_hat"},
    "rocky": {"rocky", "redhat", "rocky_linux"},
    "almalinux": {"almalinux", "redhat"},
    "centos": {"centos", "redhat"},
    "debian": {"debian"},
    "freebsd": {"freebsd"},
    "oracle": {"oracle"},
}

PRODUCT_ALIASES = {
    "fortios": {"fortios", "fortigate"},
    "fortiweb": {"fortiweb"},
    "ios_xe": {"ios_xe", "cisco_ios_xe", "cisco_ios_xe_software", "iosxe"},
    "ios": {"ios", "cisco_ios", "ios_software"},
    "nx-os": {"nx-os", "nxos", "cisco_nx-os"},
    "firepower_threat_defense": {
        "secure_firewall_threat_defense", "secure_firewall_threat_defense_software",
        "cisco_secure_firewall_threat_defense", "cisco_secure_firewall_threat_defense_(ftd)",
        "secure_firewall_ftd_software", "firepower_threat_defense",
        "firepower_threat_defense_software", "ftd",
    },
    "secure_firewall_threat_defense": {
        "secure_firewall_threat_defense", "secure_firewall_threat_defense_software",
        "cisco_secure_firewall_threat_defense", "cisco_secure_firewall_threat_defense_(ftd)",
        "secure_firewall_ftd_software", "firepower_threat_defense",
        "firepower_threat_defense_software", "ftd",
    },
    "firepower_management_center": {
        "secure_firewall_management_center", "secure_firewall_management_center_software",
        "cisco_secure_firewall_management_center_(fmc)", "secure_firewall_management_center_(fmc)",
        "firepower_management_center", "firepower_management_center_software", "fmc",
    },
    "secure_firewall_management_center": {
        "secure_firewall_management_center", "secure_firewall_management_center_software",
        "cisco_secure_firewall_management_center_(fmc)", "secure_firewall_management_center_(fmc)",
        "firepower_management_center", "firepower_management_center_software", "fmc",
    },
    "proliant_system_rom": {
        "proliant_system_rom", "proliant_rom", "system_rom", "proliant",
    },
    "integrated_lights-out_3_firmware": {
        "integrated_lights-out_3_firmware", "integrated_lights-out_3", "ilo_3",
        "hpe_integrated_lights-out", "integrated_lights-out",
    },
    "integrated_lights-out_4_firmware": {
        "integrated_lights-out_4_firmware", "integrated_lights-out_4", "ilo_4",
        "hpe_integrated_lights-out", "integrated_lights-out",
    },
    "integrated_lights-out_5_firmware": {
        "integrated_lights-out_5_firmware", "integrated_lights-out_5", "ilo_5",
        "hpe_integrated_lights-out", "integrated_lights-out",
    },
    "integrated_lights-out_6_firmware": {
        "integrated_lights-out_6_firmware", "integrated_lights-out_6", "ilo_6",
        "hpe_integrated_lights-out", "integrated_lights-out",
    },
    "integrated_lights-out_7_firmware": {
        "integrated_lights-out_7_firmware", "integrated_lights-out_7", "ilo_7",
        "hpe_integrated_lights-out", "integrated_lights-out",
    },
    "poweredge_bios": {"poweredge_bios"},
    "idrac": {"idrac", "integrated_dell_remote_access_controller", "idrac9", "idrac8"},
    "msa_2040_san_storage_firmware": {
        "msa_2040_san_storage_firmware", "msa_2040_san_firmware", "msa_2042_san_storage_firmware",
        "msa_1040_and_2040_san_storage", "msa_storage",
    },
    "msa_2050_san_storage_firmware": {
        "msa_2050_san_storage_firmware", "msa_2050_san_firmware", "msa_2052_san_storage_firmware",
        "msa_storage",
    },
    "msa_2060_storage_firmware": {
        "msa_2060_storage_firmware", "msa_2062_storage_firmware",
        "msa_2060_firmware", "msa_2062_firmware", "hpe_msa_controller", "msa_storage",
    },
    "msa_2060_firmware": {
        "msa_2060_storage_firmware", "msa_2062_storage_firmware",
        "msa_2060_firmware", "msa_2062_firmware", "hpe_msa_controller", "msa_storage",
    },
    "msa_storage": {
        "msa_storage", "msa_2040_san_storage_firmware", "msa_2040_san_firmware",
        "msa_2050_san_storage_firmware", "msa_2050_san_firmware",
        "msa_2060_storage_firmware", "msa_2062_storage_firmware",
        "msa_2060_firmware", "msa_1040_and_2040_san_storage", "msa",
    },
    "fabric_operating_system": {"fabric_operating_system", "fabric_os", "brocade_fabric_os"},
    "fabric_os": {"fabric_operating_system", "fabric_os", "brocade_fabric_os"},
    "zonedirector": {"zonedirector", "ruckus_zonedirector"},
    "ruckus_ap_firmware": {"ruckus_ap_firmware"},
    "unifi_network_application": {
        "unifi_network_application", "unifi_network_controller",
        "unifi_controller", "unifi_controller_firmware", "unifi",
    },
    "unifi_ap_firmware": {
        "unifi_ap_firmware", "unifi_access_point_firmware",
        "unifi_uap_firmware", "unifi_uap-ac_firmware",
        "unifi_ap_ac_lite_firmware", "unifi_ap_ac_pro_firmware",
        "unifi_meshing_access_point_firmware", "u6-lr_firmware",
        "u6-pro_firmware", "u6-lite_firmware", "u7-pro_firmware",
        "unifi_firmware", "unifi",
    },
    "nvr_firmware": {"nvr_firmware", "nvr", "xvr", "nvr_and_dvr_firmware"},
    "ip_camera_firmware": {
        "ip_camera_firmware", "ip_camera", "ip_cameras", "ipc", "ipc_firmware",
        "camera_firmware", "network_camera_firmware",
    },
    "routeros": {"routeros"},
    "esxi": {"esxi", "vsphere_esxi"},
    "vcenter_server": {"vcenter_server", "vcenter"},
    "photon_os": {"photon_os"},
    "pan-os": {"pan-os", "panos"},
    "junos": {"junos"},
    "arubaos": {"arubaos", "arubaos-cx"},
    "diskstation_manager": {"diskstation_manager", "dsm"},
    "qts": {"qts"},
    "pfsense": {"pfsense"},
    "opnsense": {"opnsense"},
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


_CISCO_IOS_TRAIN_RE = re.compile(r"^\d+\.\d+(?:\\?\(\d+[a-z]*\\?\))([a-z]+)", re.IGNORECASE)
_MSA_TRAIN_RE = re.compile(r"^([a-z]{2})\d{3}", re.IGNORECASE)
_ILO_PRODUCT_GEN_RE = re.compile(r"^integrated_lights-out_([3-7])_firmware$", re.IGNORECASE)
_ILO_BOUND_GEN_RE = re.compile(r"^ilo\s*([3-7])\s+v?(.+)$", re.IGNORECASE)


def _cisco_ios_train(version_str):
    """Return lowercase Cisco IOS release train letter(s) like 'e', 'ex', 't', 's', 'm'."""
    text = str(version_str or "").strip().replace("\\(", "(").replace("\\)", ")")
    m = _CISCO_IOS_TRAIN_RE.match(text)
    return m.group(1).lower() if m else ""


def _msa_train(version_str):
    """Return lowercase 2-letter HPE MSA firmware train ('gl', 'vl', 'in')."""
    m = _MSA_TRAIN_RE.match(str(version_str or "").strip())
    return m.group(1).lower() if m else ""


def _starts_numeric(version_str):
    tokens = parse_version_tuple(version_str)
    return bool(tokens) and tokens[0][0] == 0


class FingerprintIndex:
    """Narrow candidates using vendor aliases plus cached (vendor, product) buckets."""

    def __init__(self, fingerprints):
        self.by_vendor = {}
        self._vp_cache = {}
        for position, fp in enumerate(fingerprints):
            for alias in {fp.vendor, *VENDOR_ALIASES.get(fp.vendor, ())}:
                self.by_vendor.setdefault(alias, {})[position] = fp

    def candidates(self, ranges):
        matches = {}
        for entry in ranges:
            if not isinstance(entry, dict):
                continue
            vendor = str(entry.get("vendor") or "").strip().lower()
            if not vendor:
                continue
            product = str(entry.get("product") or "").strip().lower()
            if not product:
                matches.update(self.by_vendor.get(vendor, {}))
                continue
            cache_key = (vendor, product)
            bucket = self._vp_cache.get(cache_key)
            if bucket is None:
                probe = {"vendor": vendor, "product": product}
                bucket = {
                    pos: fp
                    for pos, fp in self.by_vendor.get(vendor, {}).items()
                    if _match_vendor_product(probe, fp)
                }
                self._vp_cache[cache_key] = bucket
            matches.update(bucket)
        for position in sorted(matches):
            yield matches[position]


def _match_vendor_product(affected, fp):
    adv_vendor = str(affected.get("vendor") or "").strip().lower()
    adv_product = str(affected.get("product") or "").strip().lower()
    if not adv_vendor or not adv_product:
        return False
    vendor_ok = (adv_vendor == fp.vendor) or (adv_vendor in VENDOR_ALIASES.get(fp.vendor, (fp.vendor,)))
    if not vendor_ok:
        return False
    allowed_products = PRODUCT_ALIASES.get(fp.product, {fp.product})
    if adv_product == fp.product or adv_product in allowed_products:
        return True
    if len(fp.product) >= 6 and fp.product in adv_product:
        return True
    model_name = getattr(fp, "model_name", "") or ""
    if model_name and fp.vendor in ("hikvision", "dahua", "uniview", "commscope"):
        model_slug = re.sub(r"[^a-z0-9]+", "", model_name.lower())
        adv_base = adv_product.removesuffix("_firmware").replace("\\", "")
        adv_slug = re.sub(r"[^a-z0-9]+", "", adv_base)
        if len(model_slug) >= 6 and len(adv_slug) >= 6 and (model_slug == adv_slug or model_slug in adv_slug):
            return True
    return False


def correlate_advisory(advisory_ranges, fp, *, min_confidence="version_range"):
    """Check if an advisory's affected_ranges matches DeviceFingerprint.

    Returns (matched: bool, confidence: str) where confidence is one of
    'exact_cpe', 'version_range', 'os_family', or 'model_only'.
    """
    allow_os_family = min_confidence in ("os_family", "model_only")
    allow_model_only = min_confidence == "model_only"
    is_cisco_ios = fp.vendor == "cisco" and fp.product == "ios"
    fp_train = _cisco_ios_train(fp.version) if is_cisco_ios else ""
    is_msa = fp.vendor == "hpe" and "msa" in fp.product
    fp_msa_train = _msa_train(fp.version) if is_msa else ""
    ilo_gen_m = _ILO_PRODUCT_GEN_RE.match(fp.product) if fp.vendor == "hpe" else None
    fp_ilo_gen = ilo_gen_m.group(1) if ilo_gen_m else ""

    for entry in advisory_ranges or ():
        if not isinstance(entry, dict) or not _match_vendor_product(entry, fp):
            continue
        exact_ver = str(entry.get("version") or "").strip()
        v_start_inc = str(entry.get("version_start_including") or "").strip()
        v_start_exc = str(entry.get("version_start_excluding") or "").strip()
        v_end_inc = str(entry.get("version_end_including") or "").strip()
        v_end_exc = str(entry.get("version_end_excluding") or "").strip()
        if fp_ilo_gen:
            adv_prod = str(entry.get("product") or "").strip().lower()
            entry_gens = set()
            cleaned = []
            for b in (exact_ver, v_start_inc, v_start_exc, v_end_inc, v_end_exc):
                gm = _ILO_BOUND_GEN_RE.match(b)
                if gm:
                    entry_gens.add(gm.group(1))
                    cleaned.append(gm.group(2).strip())
                else:
                    cleaned.append(b)
            if entry_gens and fp_ilo_gen not in entry_gens:
                continue
            if adv_prod in ("hpe_integrated_lights-out", "integrated_lights-out") and fp_ilo_gen not in entry_gens:
                continue
            exact_ver, v_start_inc, v_start_exc, v_end_inc, v_end_exc = cleaned
        has_start = bool(v_start_inc or v_start_exc)
        has_end = bool(v_end_inc or v_end_exc)
        has_bounds = has_start or has_end

        if exact_ver and exact_ver not in ("*", "-"):
            if fp.version and compare_versions(fp.version, exact_ver) == 0:
                return True, "exact_cpe"
            continue

        if has_bounds:
            if not fp.version:
                continue
            fp_num = _starts_numeric(fp.version)
            if any(
                b and b not in ("0", "*") and _starts_numeric(b) != fp_num
                for b in (v_start_inc, v_start_exc, v_end_inc, v_end_exc)
            ):
                continue
            if is_cisco_ios and fp_train:
                bound_trains = {
                    _cisco_ios_train(b)
                    for b in (v_start_inc, v_start_exc, v_end_inc, v_end_exc)
                    if b
                }
                bound_trains.discard("")
                if bound_trains and fp_train not in bound_trains:
                    continue
            if is_msa and fp_msa_train:
                msa_trains = {
                    _msa_train(b)
                    for b in (v_start_inc, v_start_exc, v_end_inc, v_end_exc)
                    if b
                }
                msa_trains.discard("")
                if msa_trains and fp_msa_train not in msa_trains:
                    continue
            if v_start_inc and compare_versions(fp.version, v_start_inc) < 0:
                continue
            if v_start_exc and compare_versions(fp.version, v_start_exc) <= 0:
                continue
            if has_start and not has_end:
                if allow_os_family:
                    return True, "os_family"
                continue
            if v_end_inc and compare_versions(fp.version, v_end_inc) > 0:
                continue
            if v_end_exc and compare_versions(fp.version, v_end_exc) >= 0:
                continue
            return True, "version_range"

        if entry.get("os_level") and allow_os_family:
            return True, "os_family"

        if allow_model_only:
            return True, "model_only"

    return False, ""


ADVISORY_RANGE_OVERRIDES = {
    # Fortinet PSIRT FG-IR-24-259: NVD CPE collapsed FortiWeb branches into 6.4.0..<7.4.5
    # even though 7.0.13+, 7.2.13+, 7.4.5+, and 7.6.1+ are fixed.
    ("CVE-2024-48884", "fortinet", "fortiweb"): [
        {"vendor": "fortinet", "product": "fortiweb", "version_start_including": "6.4.0", "version_end_excluding": "6.5.0"},
        {"vendor": "fortinet", "product": "fortiweb", "version_start_including": "7.0.0", "version_end_excluding": "7.0.13"},
        {"vendor": "fortinet", "product": "fortiweb", "version_start_including": "7.2.0", "version_end_excluding": "7.2.13"},
        {"vendor": "fortinet", "product": "fortiweb", "version_start_including": "7.4.0", "version_end_excluding": "7.4.5"},
        {"vendor": "fortinet", "product": "fortiweb", "version": "7.6.0"},
    ],
}


def normalize_advisory_ranges(cve_id, ranges):
    """Replace known coarse upstream CVE ranges with exact vendor per-branch bounds."""
    cve_key = str(cve_id or "").strip().upper()
    entries = list(ranges or ())
    if not cve_key or not entries:
        return entries
    matching_overrides = {
        (ov_vendor, ov_product): ov_ranges
        for (ov_cve, ov_vendor, ov_product), ov_ranges in ADVISORY_RANGE_OVERRIDES.items()
        if ov_cve == cve_key
    }
    if not matching_overrides:
        return entries
    normalized = []
    inserted = set()
    for entry in entries:
        if not isinstance(entry, dict):
            normalized.append(entry)
            continue
        key = (
            str(entry.get("vendor") or "").strip().lower(),
            str(entry.get("product") or "").strip().lower(),
        )
        if key in matching_overrides:
            if key not in inserted:
                normalized.extend(dict(r) for r in matching_overrides[key])
                inserted.add(key)
        else:
            normalized.append(entry)
    return normalized
