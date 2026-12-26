"""Unified scanner: probes all configured IP ranges in parallel thread pools
and returns discovered devices grouped by family."""
from concurrent.futures import ThreadPoolExecutor, as_completed

from netbox_sync.collectors.brocade import probe_san_switch
from netbox_sync.collectors.cisco import probe_cisco_switch
from netbox_sync.collectors.fortigate import probe_fortigate
from netbox_sync.collectors.fortiweb import probe_fortiweb
from netbox_sync.collectors.ftd import probe_ftd
from netbox_sync.collectors.hikvision import probe_hikvision
from netbox_sync.collectors.dahua import probe_dahua
from netbox_sync.collectors.unv import probe_unv
from netbox_sync.collectors.msa import probe_storage
from netbox_sync.collectors.mikrotik import probe_mikrotik
from netbox_sync.collectors.redfish import probe_redfish
from netbox_sync.collectors.ruckus import probe_ruckus
from netbox_sync.collectors.unifi import probe_unifi
from netbox_sync.config import (BMC_RANGES, STORAGE_RANGES, SAN_RANGES,
                                CISCO_RANGES, FORTIGATE_RANGES, RUCKUS_RANGES,
                                HIKVISION_RANGES, UNIFI_RANGES,
                                DAHUA_RANGES, UNV_RANGES, FORTIWEB_RANGES,
                                FMC_RANGES, MIKROTIK_RANGES, SCAN_WORKERS, log)
from netbox_sync.utils import expand_ranges
from netbox_sync.report import classify_error, record_probe_failure


def _drain_pool(ex, futures, on_hit):
    """Collect probe results. On Ctrl+C, cancel pending probes and shut down
    without waiting — the abort stays responsive while in-flight probes
    (up to ~20s of port-timeout retries each) finish in the background."""
    try:
        for f in as_completed(futures):
            try:
                r = f.result()
            except KeyboardInterrupt:
                ex.shutdown(wait=False, cancel_futures=True)
                raise
            except Exception as exc:
                record_probe_failure(
                    on_hit.__family__, futures[f], "no data",
                    classify_error(exc))
            else:
                if r:
                    on_hit(r)
    except KeyboardInterrupt:
        ex.shutdown(wait=False, cancel_futures=True)
        raise
    else:
        ex.shutdown(wait=True)


class ScanResults(dict):
    """Keep actual probe targets separate from successful discovery hits."""

    def __init__(self, families):
        super().__init__(families)
        self.attempted = {}


def scan_all():
    all_found = ScanResults({"servers": [], "storage": [], "san_switches": [], "cisco_switches": [],
                 "fortigates": [], "fortiwebs": [], "ftds": [], "ruckus": [],
                 "hikvision_nvrs": [], "unifi": [], "dahua_nvrs": [], "unv_nvrs": []})

    bmc_ips = expand_ranges(BMC_RANGES)
    if bmc_ips:
        log("INFO", f"Scanning {len(bmc_ips)} IPs across {len(BMC_RANGES)} BMC ranges ...")
        ex = ThreadPoolExecutor(max_workers=SCAN_WORKERS)
        futures = {ex.submit(probe_redfish, ip): ip for ip in bmc_ips}
        all_found.attempted["servers"] = set(futures.values())
        def _on_server(r):
            log("INFO", f"  + SERVER {r['ip']}  {r['model']}  s/n={r['serial']}")
            all_found["servers"].append(r)
        _on_server.__family__ = "Server"
        _drain_pool(ex, futures, _on_server)
        log("INFO", f"Server scan done: {len(all_found['servers'])} found.")
    else:
        log("INFO", "BMC ranges empty — skipping server scan.")

    server_ips = {h["ip"] for h in all_found["servers"]}
    all_storage_ips = expand_ranges(STORAGE_RANGES)
    storage_ips = [ip for ip in all_storage_ips if ip not in server_ips]
    skipped = len(all_storage_ips) - len(storage_ips)
    if skipped:
        log("INFO", f"Skipped {skipped} IP(s) in storage ranges already found as servers.")

    if storage_ips:
        log("INFO", f"Scanning {len(storage_ips)} IPs for storage ...")
        ex = ThreadPoolExecutor(max_workers=SCAN_WORKERS)
        futures = {ex.submit(probe_storage, ip): ip for ip in storage_ips}
        all_found.attempted["storage"] = set(futures.values())
        def _on_storage(r):
            log("INFO", f"  + STORAGE {r['ip']}  {r['model']}  s/n={r['serial']}")
            all_found["storage"].append(r)
        _on_storage.__family__ = "Storage"
        _drain_pool(ex, futures, _on_storage)
        log("INFO", f"Storage scan done: {len(all_found['storage'])} found.")
    else:
        log("INFO", "No storage IPs to scan (ranges empty or all excluded).")

    # ── SAN switches (SSH on port 22) ────────────────────────────────────────
    used_ips = server_ips | {h["ip"] for h in all_found["storage"]}
    all_san_ips = expand_ranges(SAN_RANGES)
    san_ips = [ip for ip in all_san_ips if ip not in used_ips]
    skipped_san = len(all_san_ips) - len(san_ips)
    if skipped_san:
        log("INFO", f"Skipped {skipped_san} IP(s) in SAN ranges already found as server/storage.")
    if san_ips:
        log("INFO", f"Scanning {len(san_ips)} IPs for SAN switches (SSH) ...")
        ex = ThreadPoolExecutor(max_workers=SCAN_WORKERS)
        futures = {ex.submit(probe_san_switch, ip): ip for ip in san_ips}
        all_found.attempted["san_switches"] = set(futures.values())
        def _on_san(r):
            log("INFO", f"  + SAN {r['ip']}  {r.get('model')}  wwn={r.get('wwn')}")
            all_found["san_switches"].append(r)
        _on_san.__family__ = "SAN switch"
        _drain_pool(ex, futures, _on_san)
        log("INFO", f"SAN switch scan done: {len(all_found['san_switches'])} found.")
    else:
        log("INFO", "No SAN switch IPs to scan (ranges empty or all excluded).")

    # ── Cisco switches (SSH, opt-in family) ─────────────────────────────────
    if CISCO_RANGES:
        used_ips = used_ips | {h["ip"] for h in all_found["san_switches"]}
        all_cisco_ips = expand_ranges(CISCO_RANGES)
        cisco_ips = [ip for ip in all_cisco_ips if ip not in used_ips]
        skipped_cisco = len(all_cisco_ips) - len(cisco_ips)
        if skipped_cisco:
            log("INFO", f"Skipped {skipped_cisco} IP(s) in Cisco ranges already found.")
        if cisco_ips:
            log("INFO", f"Scanning {len(cisco_ips)} IPs for Cisco switches (SSH) ...")
            ex = ThreadPoolExecutor(max_workers=SCAN_WORKERS)
            futures = {ex.submit(probe_cisco_switch, ip): ip for ip in cisco_ips}
            all_found.attempted["cisco_switches"] = set(futures.values())
            def _on_cisco(r):
                log("INFO", f"  + CISCO {r['ip']}  {r['model']}  s/n={r['serial']}")
                all_found["cisco_switches"].append(r)
            _on_cisco.__family__ = "Cisco switch"
            _drain_pool(ex, futures, _on_cisco)
            log("INFO", f"Cisco scan done: {len(all_found['cisco_switches'])} found.")
        else:
            log("INFO", "No Cisco IPs to scan (all excluded).")
    else:
        log("INFO", "Cisco ranges not configured — skipping Cisco scan.")

    # ── FortiGates (REST API, opt-in family) ────────────────────────────────
    if FORTIGATE_RANGES:
        used_ips = used_ips | {h["ip"] for h in all_found["cisco_switches"]}
        all_fg_ips = expand_ranges(FORTIGATE_RANGES)
        fg_ips = [ip for ip in all_fg_ips if ip not in used_ips]
        skipped_fg = len(all_fg_ips) - len(fg_ips)
        if skipped_fg:
            log("INFO", f"Skipped {skipped_fg} IP(s) in FortiGate ranges already found.")
        if fg_ips:
            log("INFO", f"Scanning {len(fg_ips)} IPs for FortiGates (API) ...")
            ex = ThreadPoolExecutor(max_workers=SCAN_WORKERS)
            futures = {ex.submit(probe_fortigate, ip): ip for ip in fg_ips}
            all_found.attempted["fortigates"] = set(futures.values())
            def _on_fg(r):
                log("INFO", f"  + FORTIGATE {r['ip']}  {r['model']}  s/n={r['serial']}")
                all_found["fortigates"].append(r)
            _on_fg.__family__ = "FortiGate"
            _drain_pool(ex, futures, _on_fg)
            log("INFO", f"FortiGate scan done: {len(all_found['fortigates'])} found.")
        else:
            log("INFO", "No FortiGate IPs to scan (all excluded).")
    else:
        log("INFO", "FortiGate ranges not configured — skipping FortiGate scan.")

    # ── FortiWeb WAFs (REST API, opt-in family) ─────────────────────────────
    if FORTIWEB_RANGES:
        used_ips = used_ips | {h["ip"] for h in all_found["fortigates"]}
        all_fw_ips = expand_ranges(FORTIWEB_RANGES)
        fw_ips = [ip for ip in all_fw_ips if ip not in used_ips]
        skipped_fw = len(all_fw_ips) - len(fw_ips)
        if skipped_fw:
            log("INFO", f"Skipped {skipped_fw} IP(s) in FortiWeb ranges already found.")
        if fw_ips:
            log("INFO", f"Scanning {len(fw_ips)} IPs for FortiWeb WAFs (API) ...")
            ex = ThreadPoolExecutor(max_workers=SCAN_WORKERS)
            futures = {ex.submit(probe_fortiweb, ip): ip for ip in fw_ips}
            all_found.attempted["fortiwebs"] = set(futures.values())
            def _on_fw(r):
                log("INFO", f"  + FORTIWEB {r['ip']}  {r['model']}  s/n={r['serial']}")
                all_found["fortiwebs"].append(r)
            _on_fw.__family__ = "FortiWeb"
            _drain_pool(ex, futures, _on_fw)
            log("INFO", f"FortiWeb scan done: {len(all_found['fortiwebs'])} found.")
        else:
            log("INFO", "No FortiWeb IPs to scan (all excluded).")
    else:
        log("INFO", "FortiWeb ranges not configured — skipping FortiWeb scan.")

    # ── Cisco FTDs via FMC (REST API, opt-in family) ────────────────────────
    # Each range IP is an FMC appliance; its managed FTDs are the targets.
    used_ips = used_ips | {h["ip"] for h in all_found["fortiwebs"]}
    if FMC_RANGES:
        all_fmc_ips = expand_ranges(FMC_RANGES)
        fmc_ips = [ip for ip in all_fmc_ips if ip not in used_ips]
        if fmc_ips:
            log("INFO", f"Scanning {len(fmc_ips)} IPs for Cisco FMCs (API) ...")
            ex = ThreadPoolExecutor(max_workers=SCAN_WORKERS)
            futures = {ex.submit(probe_ftd, ip): ip for ip in fmc_ips}
            all_found.attempted["ftds"] = set(futures.values())
            def _on_fmc(r):
                log("INFO", f"  + FMC {r['ip']}  (FTD management)")
                all_found["ftds"].append(r)
            _on_fmc.__family__ = "FTD"
            _drain_pool(ex, futures, _on_fmc)
            log("INFO", f"FMC scan done: {len(all_found['ftds'])} found.")
        else:
            log("INFO", "No FMC IPs to scan (all excluded).")
    else:
        log("INFO", "FMC ranges not configured — skipping FTD scan.")

    # ── Ruckus ZoneDirectors (SSH, opt-in family) ───────────────────────────
    used_ips = used_ips | {h["ip"] for h in all_found["ftds"]}
    if RUCKUS_RANGES:
        all_ruckus_ips = expand_ranges(RUCKUS_RANGES)
        ruckus_ips = [ip for ip in all_ruckus_ips if ip not in used_ips]
        if ruckus_ips:
            log("INFO", f"Scanning {len(ruckus_ips)} IPs for Ruckus ZDs (SSH) ...")
            ex = ThreadPoolExecutor(max_workers=SCAN_WORKERS)
            futures = {ex.submit(probe_ruckus, ip): ip for ip in ruckus_ips}
            all_found.attempted["ruckus"] = set(futures.values())
            def _on_ruckus(r):
                log("INFO", f"  + RUCKUS {r['ip']}  {r['model']}  s/n={r['serial']}")
                all_found["ruckus"].append(r)
            _on_ruckus.__family__ = "Ruckus"
            _drain_pool(ex, futures, _on_ruckus)
            log("INFO", f"Ruckus scan done: {len(all_found['ruckus'])} found.")
        else:
            log("INFO", "No Ruckus IPs to scan (all excluded).")
    else:
        log("INFO", "Ruckus ranges not configured — skipping Ruckus scan.")

    # ── UniFi OS consoles (HTTPS API, opt-in family) ────────────────────────
    used_ips = used_ips | {h["ip"] for h in all_found["ruckus"]}
    if UNIFI_RANGES:
        all_unifi_ips = expand_ranges(UNIFI_RANGES)
        unifi_ips = [ip for ip in all_unifi_ips if ip not in used_ips]
        skipped_unifi = len(all_unifi_ips) - len(unifi_ips)
        if skipped_unifi:
            log("INFO", f"Skipped {skipped_unifi} IP(s) in UniFi ranges already found.")
        if unifi_ips:
            log("INFO", f"Scanning {len(unifi_ips)} IPs for UniFi consoles (API) ...")
            ex = ThreadPoolExecutor(max_workers=SCAN_WORKERS)
            futures = {ex.submit(probe_unifi, ip): ip for ip in unifi_ips}
            all_found.attempted["unifi"] = set(futures.values())
            def _on_unifi(r):
                log("INFO", f"  + UNIFI {r['ip']}  {r['model']}  s/n={r['serial']}")
                all_found["unifi"].append(r)
            _on_unifi.__family__ = "UniFi console"
            _drain_pool(ex, futures, _on_unifi)
            log("INFO", f"UniFi scan done: {len(all_found['unifi'])} found.")
        else:
            log("INFO", "No UniFi IPs to scan (all excluded).")
    else:
        log("INFO", "UniFi ranges not configured — skipping UniFi scan.")

    # ── Dahua NVRs (HTTP CGI, opt-in family) ────────────────────────────────
    used_ips = used_ips | {h["ip"] for h in all_found["unifi"]}
    if DAHUA_RANGES:
        all_dahua_ips = expand_ranges(DAHUA_RANGES)
        dahua_ips = [ip for ip in all_dahua_ips if ip not in used_ips]
        skipped_dahua = len(all_dahua_ips) - len(dahua_ips)
        if skipped_dahua:
            log("INFO", f"Skipped {skipped_dahua} IP(s) in Dahua ranges already found.")
        if dahua_ips:
            log("INFO", f"Scanning {len(dahua_ips)} IPs for Dahua NVRs (HTTP) ...")
            ex = ThreadPoolExecutor(max_workers=SCAN_WORKERS)
            futures = {ex.submit(probe_dahua, ip): ip for ip in dahua_ips}
            all_found.attempted["dahua_nvrs"] = set(futures.values())
            def _on_dahua(r):
                log("INFO", f"  + DAHUA {r['ip']}  {r['model']}  s/n={r['serial']}")
                all_found["dahua_nvrs"].append(r)
            _on_dahua.__family__ = "Dahua NVR"
            _drain_pool(ex, futures, _on_dahua)
            log("INFO", f"Dahua scan done: {len(all_found['dahua_nvrs'])} found.")
        else:
            log("INFO", "No Dahua IPs to scan (all excluded).")
    else:
        log("INFO", "Dahua ranges not configured — skipping Dahua scan.")

    # ── Uniview NVRs (HTTP LAPI, opt-in family) ──────────────────────────────
    used_ips = used_ips | {h["ip"] for h in all_found["dahua_nvrs"]}
    if UNV_RANGES:
        all_unv_ips = expand_ranges(UNV_RANGES)
        unv_ips = [ip for ip in all_unv_ips if ip not in used_ips]
        skipped_unv = len(all_unv_ips) - len(unv_ips)
        if skipped_unv:
            log("INFO", f"Skipped {skipped_unv} IP(s) in UNV ranges already found.")
        if unv_ips:
            log("INFO", f"Scanning {len(unv_ips)} IPs for Uniview NVRs (HTTP) ...")
            ex = ThreadPoolExecutor(max_workers=SCAN_WORKERS)
            futures = {ex.submit(probe_unv, ip): ip for ip in unv_ips}
            all_found.attempted["unv_nvrs"] = set(futures.values())
            def _on_unv(r):
                log("INFO", f"  + UNV {r['ip']}  {r['model']}  s/n={r['serial']}")
                all_found["unv_nvrs"].append(r)
            _on_unv.__family__ = "Uniview NVR"
            _drain_pool(ex, futures, _on_unv)
            log("INFO", f"Uniview scan done: {len(all_found['unv_nvrs'])} found.")
        else:
            log("INFO", "No Uniview IPs to scan (all excluded).")
    else:
        log("INFO", "Uniview ranges not configured — skipping Uniview scan.")

    # ── Hikvision NVRs (HTTP ISAPI, opt-in family) ──────────────────────────
    used_ips = used_ips | {h["ip"] for h in all_found["unv_nvrs"]}
    if HIKVISION_RANGES:
        all_nvr_ips = expand_ranges(HIKVISION_RANGES)
        nvr_ips = [ip for ip in all_nvr_ips if ip not in used_ips]
        if nvr_ips:
            log("INFO", f"Scanning {len(nvr_ips)} IPs for Hikvision NVRs (HTTP) ...")
            ex = ThreadPoolExecutor(max_workers=SCAN_WORKERS)
            futures = {ex.submit(probe_hikvision, ip): ip for ip in nvr_ips}
            all_found.attempted["hikvision_nvrs"] = set(futures.values())
            def _on_nvr(r):
                log("INFO", f"  + NVR {r['ip']}  {r['model']}  s/n={r['serial']}")
                all_found["hikvision_nvrs"].append(r)
            _on_nvr.__family__ = "Hikvision NVR"
            _drain_pool(ex, futures, _on_nvr)
            log("INFO", f"Hikvision scan done: {len(all_found['hikvision_nvrs'])} found.")
        else:
            log("INFO", "No Hikvision IPs to scan (all excluded).")
    else:
        log("INFO", "Hikvision ranges not configured — skipping Hikvision scan.")

    # ── MikroTik RouterOS (SSH, opt-in family) ──────────────────────────────
    used_ips = used_ips | {h["ip"] for h in all_found["hikvision_nvrs"]}
    if MIKROTIK_RANGES:
        all_mt_ips = expand_ranges(MIKROTIK_RANGES)
        mt_ips = [ip for ip in all_mt_ips if ip not in used_ips]
        if mt_ips:
            log("INFO", f"Scanning {len(mt_ips)} IPs for MikroTik RouterOS (SSH) ...")
            all_found["mikrotiks"] = []
            ex = ThreadPoolExecutor(max_workers=SCAN_WORKERS)
            futures = {ex.submit(probe_mikrotik, ip): ip for ip in mt_ips}
            all_found.attempted["mikrotiks"] = set(futures.values())
            def _on_mt(r):
                log("INFO", f"  + MIKROTIK {r['ip']}  {r['model']}  fw={r.get('firmware')}")
                all_found["mikrotiks"].append(r)
            _on_mt.__family__ = "MikroTik"
            _drain_pool(ex, futures, _on_mt)
            log("INFO", f"MikroTik scan done: {len(all_found['mikrotiks'])} found.")
    return all_found
