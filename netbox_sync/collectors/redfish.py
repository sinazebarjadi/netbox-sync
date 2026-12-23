"""Redfish (HPE iLO) session, probing and per-server inventory collection."""
import time

import requests

from netbox_sync.config import (REDFISH_USER, REDFISH_PASS, REDFISH_PORT,
                                resolve_collector_profile, log)
from netbox_sync.models import SERVER_MODEL_MAP
from netbox_sync.netbox import get_or_create_inventory_role
from netbox_sync.utils import (normalize_model, gib_from_bytes, _to_int,
                               _capacity_to_bytes, _pick, _make_add_item,
                               _get_location, _get_oem, _chassis_url,
                                is_port_open, mount_mss_adapter,
                                name_cpu, name_ram, name_disk,
                                name_psu, name_nic, name_hba, is_ssd)
from netbox_sync.report import classify_error, record_probe_failure


class RedfishSession:
    def __init__(self, host, credentials=None, timeout=30):
        creds, port, _, _ = resolve_collector_profile(
            "redfish", host, (REDFISH_USER, REDFISH_PASS), REDFISH_PORT)
        if ":" in host:
            self.base = f"https://{host}"
        else:
            self.base = f"https://{host}:{port}"
        self.timeout = timeout
        self.username, self.password = credentials or creds
        self.s    = requests.Session()
        mount_mss_adapter(self.s)
        self.s.headers.update({"OData-Version": "4.0"})
        self.token = None
        self.session_location = None

    def login(self):
        r = self.s.post(f"{self.base}/redfish/v1/SessionService/Sessions/",
                        json={"UserName": self.username, "Password": self.password},
                        verify=False, timeout=self.timeout)
        r.raise_for_status()
        self.token = r.headers.get("X-Auth-Token")
        self.session_location = r.headers.get("Location")
        if not self.token or not self.session_location:
            raise RuntimeError("Redfish login ok but missing token/location")

    def get(self, path):
        r = self.s.get(f"{self.base}{path}",
                       headers={"X-Auth-Token": self.token},
                       verify=False, timeout=self.timeout)
        r.raise_for_status()
        return r.json()

    def logout(self):
        try:
            if self.token and self.session_location:
                url = self.session_location if self.session_location.startswith("http") \
                      else f"{self.base}{self.session_location}"
                self.s.delete(url, headers={"X-Auth-Token": self.token},
                              verify=False, timeout=10)
        except Exception:
            pass
        finally:
            self.s.close()
            self.token = self.session_location = None


class Ilo4JsonSession:
    def __init__(self, host):
        self.base = f"https://{host}"
        self.host_ip = str(host).split(":")[0]
        self.s = requests.Session()
        self.s.verify = False
        mount_mss_adapter(self.s)

    def login(self):
        creds, _, _, _ = resolve_collector_profile(
            "redfish", self.host_ip, (REDFISH_USER, REDFISH_PASS), REDFISH_PORT)
        r = self.s.post(f"{self.base}/json/login_session",
                        json={"method": "login", "user_login": creds[0],
                              "password": creds[1]},
                        timeout=30)
        r.raise_for_status()
        return r.json().get("session_key")

    def get(self, path, params=None):
        r = self.s.get(f"{self.base}{path}", params=params, timeout=30)
        r.raise_for_status()
        return r.json()

    def logout(self):
        self.s.close()


def _collect_gen9_memory(host, add_item):
    try:
        js = Ilo4JsonSession(host)
        js.login()
        mem = js.get("/json/mem_info", params={"detail": "true"})
        total_mib = 0
        for mod in mem.get("mem_modules", []):
            size_mb = _to_int(mod.get("mem_mod_size")) or 0
            if size_mb == 0:
                continue
            total_mib += size_mb
            cpu = mod.get("mem_cpu_num", "?")
            slot = mod.get("mem_mod_num", "?")
            size_gb = size_mb // 1024
            speed = mod.get("mem_mod_frequency", 0)
            part = mod.get("mem_mod_part_num", "")
            mtype = (mod.get("mem_mod_type") or "").replace("MEM_DIMM_", "")
            tech = (mod.get("mem_mod_tech") or "").replace("MEM_", "")
            ranks = mod.get("mem_mod_ranks", "?")
            volt = (mod.get("mem_mod_min_volt") or 0) / 1000.0
            status = (mod.get("mem_mod_status") or "").replace("MEM_", "")
            unique_key = f"gen9-dimm-{cpu}-{slot}-{part}"
            add_item(
                name=f"RAM {size_gb}GB {speed}MHz - CPU {cpu}, Slot {slot}",
                manufacturer="HPE SmartMemory",
                part_number=part,
                serial=unique_key,
                description=(f"Type={mtype} {tech} Ranks={ranks} Volt={volt}V "
                             f"Status={status} Location=CPU {cpu} Slot {slot}"),
                role_id=get_or_create_inventory_role("Memory"))
        js.logout()
        return int(round(total_mib / 1024)) if total_mib else None
    except Exception:
        return None

def _resolve_server_name(rf, sys_data):
    serial = (sys_data.get("SerialNumber") or "").strip()
    model  = (sys_data.get("Model") or "").strip()
    hn = (sys_data.get("HostName") or "").strip()
    if hn and hn.lower() not in ("", "localhost", "computer system"):
        return hn
    try:
        mgr_col  = rf.get("/redfish/v1/Managers/")
        mgr      = rf.get(mgr_col["Members"][0]["@odata.id"])
        hp       = (mgr.get("Oem") or {})
        hp       = hp.get("Hp") or hp.get("Hpe") or {}
        srv_name = (hp.get("ServerName") or "").strip()
        if srv_name and srv_name.lower() not in ("", "computer system"):
            return srv_name
        ilo_name = (hp.get("iLOName") or mgr.get("HostName") or "").strip()
        if ilo_name and ilo_name.lower() not in ("", "manager", "ilo"):
            return ilo_name
    except Exception: pass
    asset = (sys_data.get("AssetTag") or "").strip()
    if asset and asset.lower() not in ("", "unknown"): return asset
    ip = rf.base.replace("https://", "").replace("http://", "")
    normalized = normalize_model(model, SERVER_MODEL_MAP) if model else None
    if normalized and normalized != "Unknown" and serial:
        return f"{normalized}-{serial}"
    if normalized and normalized != "Unknown":
        return f"{normalized}-{ip}"
    if serial: return f"HPE-{serial}"
    return f"HPE-{ip}"

def _manager_ilo_mac(rf):
    """MAC of the BMC's dedicated management port (iLO/iDRAC), if exposed.

    Reads the manager's EthernetInterfaces collection and prefers the port
    whose name says "dedicated"; otherwise the first enabled port with a MAC
    (the shared/failover port may be disabled). Returns 'aa:bb:..' or None.
    """
    try:
        col = rf.get("/redfish/v1/Managers/")
        members = col.get("Members") or []
        if not members:
            return None
        mgr = rf.get(members[0]["@odata.id"])
        url = (mgr.get("EthernetInterfaces") or {}).get("@odata.id")
        if not url:
            return None
        ports = []
        for m in rf.get(url).get("Members") or []:
            try:
                d = rf.get(m["@odata.id"])
            except Exception:
                continue
            mac = (d.get("MACAddress") or "").strip()
            if not mac:
                continue
            state = ((d.get("Status") or {}).get("State") or "").lower()
            ports.append({
                "name": (d.get("Name") or "").lower(),
                "mac": mac.lower().replace("-", ":"),
                "enabled": state == "enabled",
                "speed": d.get("SpeedMbps"),
            })
    except Exception:
        return None

    for p in ports:
        if "dedicated" in p["name"]:
            return p["mac"]
    for p in ports:
        if p["enabled"]:
            return p["mac"]
    return ports[0]["mac"] if ports else None


def _read_bmc_firmware(rf):
    """Best-effort read of the BMC/iLO FirmwareVersion from /redfish/v1/Managers/."""
    try:
        col = rf.get("/redfish/v1/Managers/")
        members = col.get("Members") or []
        if not members:
            return None
        mgr = rf.get(members[0]["@odata.id"])
        fw_ver = str(mgr.get("FirmwareVersion") or "").strip()
        if not fw_ver:
            return None
        oem = mgr.get("Oem") or {}
        hp = oem.get("Hp") or oem.get("Hpe") or {}
        mgr_type = str(hp.get("ManagerType") or mgr.get("Model") or "").strip()
        if mgr_type and mgr_type.lower() not in fw_ver.lower():
            ver_part = fw_ver if fw_ver.lower().startswith("v") else f"v{fw_ver}"
            return f"{mgr_type} {ver_part}"
        return fw_ver
    except Exception:
        return None


def probe_redfish(ip, retries=3, retry_delay=5):
    _, port, _, _ = resolve_collector_profile(
        "redfish", ip, (REDFISH_USER, REDFISH_PASS), REDFISH_PORT)
    for attempt in range(1, retries + 1):
        if not is_port_open(ip, port):
            if attempt < retries: time.sleep(retry_delay); continue
            record_probe_failure("Server", ip, "unreachable",
                                 f"port {port} closed or timed out")
            return None
        host = f"{ip}:{port}"
        try:
            rf = RedfishSession(host)
            rf.login()
            try:
                root   = rf.get("/redfish/v1/")
                syscol = rf.get(root["Systems"]["@odata.id"])
                sys    = rf.get(syscol["Members"][0]["@odata.id"])
                name   = _resolve_server_name(rf, sys)
                return {
                    "ip":           ip,
                    "host":         host,
                    "serial":       sys.get("SerialNumber"),
                    "model":        sys.get("Model"),
                    "hostname":     name,
                    "manufacturer": sys.get("Manufacturer") or "HPE",
                    "ilo_mac":      _manager_ilo_mac(rf),
                }
            finally:
                rf.logout()
        except Exception as exc:
            if attempt < retries: time.sleep(retry_delay); continue
            record_probe_failure("Server", ip, "no data", classify_error(exc))
    return None


def _read_power_watts(rf, sys_odata):
    """Live power draw (watts) for a server via Redfish. Tries, in order:
      1. Chassis /Power -> PowerControl[0].PowerConsumedWatts (most iLOs)
      2. Chassis /Power -> PowerControl[0].PowerMetrics.AverageConsumedWatts
      3. System / PowerControl (some iLO5 expose it on the ComputerSystem)
      4. Sum of PowerSupplies[].PowerOutputWatts / LastPowerOutputWatts
    Returns an int watt value or None when nothing reports it."""
    chassis_urls = []
    try:
        ch_col = rf.get("/redfish/v1/Chassis/")
        chassis_urls = [m["@odata.id"] for m in ch_col.get("Members", [])]
    except Exception:
        pass

    def _pc_watts(power):
        for pc in (power.get("PowerControl") or []):
            for key in ("PowerConsumedWatts",):
                v = pc.get(key)
                if isinstance(v, (int, float)) and v > 0:
                    return int(round(v))
            metrics = pc.get("PowerMetrics") or {}
            for key in ("AverageConsumedWatts", "ConsumedWatts", "InstantaneousPower"):
                v = metrics.get(key)
                if isinstance(v, (int, float)) and v > 0:
                    return int(round(v))
        return None

    for ch_url in chassis_urls:
        try:
            # ch_url may carry a trailing slash; strip it before appending
            power = rf.get(f"{ch_url.rstrip('/')}/Power")
            w = _pc_watts(power)
            if w:
                return w
            # PSU sum fallback
            total = 0
            for psu in (power.get("PowerSupplies") or []):
                for key in ("PowerOutputWatts", "LastPowerOutputWatts", "PowerInputWatts"):
                    v = psu.get(key)
                    if isinstance(v, (int, float)) and v > 0:
                        total += v
                        break
            if total > 0:
                return int(round(total))
        except Exception:
            continue

    # System-level PowerControl (some implementations)
    try:
        sysdata = rf.get(sys_odata)
        pc = sysdata.get("PowerControl")
        if isinstance(pc, dict):
            w = _pc_watts({"PowerControl": [pc]})
            if w:
                return w
    except Exception:
        pass
    return None


def rf_collect_inventory(host):
    rf = RedfishSession(host)
    rf.login()
    try:
        root      = rf.get("/redfish/v1/")
        syscol    = rf.get(root["Systems"]["@odata.id"])
        sys       = rf.get(syscol["Members"][0]["@odata.id"])
        sys_odata = sys.get("@odata.id")
        oem_data  = _get_oem(sys)

        inventory = {}

        add_item = _make_add_item(inventory)

        # CPU
        cpu_model = cpu_sockets = cpu_cores = cpu_threads = None
        ps = sys.get("ProcessorSummary") or {}
        cpu_model   = _pick(ps, ["Model"])
        cpu_sockets = _to_int(ps.get("Count"))
        cpu_cores   = _to_int(ps.get("CoreCount"))
        cpu_threads = _to_int(ps.get("ThreadCount"))

        procs_link = (sys.get("Processors") or {}).get("@odata.id") \
                     if isinstance(sys.get("Processors"), dict) else None
        if procs_link:
            models, sockets, cores, threads = [], 0, 0, 0
            for m in rf.get(procs_link).get("Members", []):
                p = rf.get(m["@odata.id"])
                if (p.get("Status") or {}).get("State") == "Absent": continue
                sockets += 1
                if p.get("Model"): models.append(p["Model"])
                cores   += _to_int(p.get("TotalCores"))   or 0
                threads += _to_int(p.get("TotalThreads")) or 0
                add_item(
                    name=name_cpu(p),
                    manufacturer=p.get("Manufacturer"),
                    part_number=None,
                    serial=_pick(p, ["SerialNumber"]),
                    description=f"Model={p.get('Model')} Cores={p.get('TotalCores')} Threads={p.get('TotalThreads')}",
                    role_id=get_or_create_inventory_role("CPU"))
            cpu_sockets = cpu_sockets or (sockets or None)
            cpu_cores   = cpu_cores   or (cores   or None)
            cpu_threads = cpu_threads or (threads or None)
            if models and not cpu_model: cpu_model = max(set(models), key=models.count)

        # RAM
        ram_gib = None
        ms = sys.get("MemorySummary") or {}
        if ms.get("TotalSystemMemoryGiB") is not None:
            try: ram_gib = int(round(float(ms["TotalSystemMemoryGiB"])))
            except Exception: pass

        mem_link = (sys.get("Memory") or {}).get("@odata.id") \
                   if isinstance(sys.get("Memory"), dict) else None
        if mem_link:
            total_mib = 0
            for m in rf.get(mem_link).get("Members", []):
                mm = rf.get(m["@odata.id"])
                if (mm.get("Status") or {}).get("State") == "Absent": continue
                cap = _to_int(mm.get("CapacityMiB"))
                if cap: total_mib += cap
                add_item(
                    name=name_ram(mm),
                    manufacturer=mm.get("Manufacturer"),
                    part_number=_pick(mm, ["PartNumber","PartNumberString"]),
                    serial=_pick(mm, ["SerialNumber","SerialNumberString"]),
                    description=f"Model={mm.get('Model')} CapacityMiB={mm.get('CapacityMiB')} "
                                f"SpeedMHz={mm.get('OperatingSpeedMhz')} Type={mm.get('MemoryDeviceType')}",
                    role_id=get_or_create_inventory_role("Memory"))
            if ram_gib is None and total_mib:
                ram_gib = int(round(total_mib / 1024))
        else:
            # Gen9 : iLO 4 lacks Redfish Memory link - use JSON API
            gen9_gib = _collect_gen9_memory(host, add_item)
            if gen9_gib is not None:
                ram_gib = gen9_gib

        # Storage (Redfish)
        disk_total_bytes = 0
        drive_idx = 0

        stor_link = (sys.get("Storage") or {}).get("@odata.id") \
                    if isinstance(sys.get("Storage"), dict) else None
        if not stor_link:
            try:
                cu = _chassis_url(sys)
                if cu:
                    ch = rf.get(cu)
                    stor_link = (ch.get("Storage") or {}).get("@odata.id") \
                                if isinstance(ch.get("Storage"), dict) else None
            except Exception: pass

        if stor_link:
            for sm in rf.get(stor_link).get("Members", []):
                stor = rf.get(sm["@odata.id"])
                cr = stor.get("StorageControllers") or stor.get("Controllers")
                ctrls = []
                if isinstance(cr, list): ctrls = cr
                elif isinstance(cr, dict):
                    cl = cr.get("@odata.id") or cr.get("href")
                    if cl:
                        for m2 in (rf.get(cl).get("Members") or []):
                            u = m2.get("@odata.id") or m2.get("href")
                            if u:
                                try: ctrls.append(rf.get(u))
                                except Exception: pass
                for ctrl in ctrls:
                    if not isinstance(ctrl, dict): continue
                    if (ctrl.get("Status") or {}).get("State") == "Absent": continue
                    add_item(
                        name=f"Controller-{_get_location(ctrl) or 'CTRL'}",
                        manufacturer=ctrl.get("Manufacturer"),
                        part_number=_pick(ctrl, ["PartNumber","SKU","SparePartNumber","ProductId"]),
                        serial=_pick(ctrl, ["SerialNumber"]),
                        description=f"Model={_pick(ctrl,['Model','ProductName','Name'])} "
                                    f"Firmware={_pick(ctrl,['FirmwareVersion','Version'])}",
                        role_id=get_or_create_inventory_role("Controller"))
                for d in (stor.get("Drives") or []):
                    drv = rf.get(d["@odata.id"])
                    if not isinstance(drv, dict): continue
                    if (drv.get("Status") or {}).get("State") == "Absent": continue
                    cap = _capacity_to_bytes(drv)
                    if cap: disk_total_bytes += cap
                    role_id = get_or_create_inventory_role("SSD") if is_ssd(drv) \
                          else get_or_create_inventory_role("HDD")
                    add_item(
                        name=name_disk(drv),
                        manufacturer=drv.get("Manufacturer"),
                        part_number=_pick(drv, ["PartNumber","Model"]),
                        serial=_pick(drv, ["SerialNumber"]),
                        description=f"Model={drv.get('Model')} Capacity={drv.get('CapacityBytes')} "
                                    f"MediaType={drv.get('MediaType')} Protocol={drv.get('Protocol')}",
                        role_id=role_id)
                    drive_idx += 1

        # HPE SmartStorage fallback (Gen9) — only when Redfish yielded no drives
        if drive_idx == 0:
            sl_obj = (oem_data.get("Links") or {}).get("SmartStorage") or {} \
                     if isinstance(oem_data.get("Links"), dict) else {}
            smart_url = sl_obj.get("@odata.id") or sl_obj.get("href") \
                        if isinstance(sl_obj, dict) else None
            if not smart_url and sys_odata:
                smart_url = sys_odata.rstrip("/") + "/SmartStorage/"
            if smart_url:
                try:
                    smart = rf.get(smart_url)
                    ac_obj = (smart.get("Links") or {}).get("ArrayControllers") or {}
                    cl = ac_obj.get("@odata.id") or ac_obj.get("href") \
                         or smart_url.rstrip("/") + "/ArrayControllers/"
                    for cm in rf.get(cl).get("Members", []):
                        ctrl = rf.get(cm["@odata.id"])
                        add_item(
                            name=f"Controller-{_get_location(ctrl) or 'CTRL'}",
                            manufacturer=ctrl.get("Manufacturer"),
                            part_number=_pick(ctrl, ["PartNumber","SKU","SparePartNumber","ProductId"]),
                            serial=_pick(ctrl, ["SerialNumber"]),
                            description=f"Model={_pick(ctrl,['Model','ProductName','Name'])} "
                                        f"Firmware={_pick(ctrl,['FirmwareVersion','Version'])}",
                            role_id=get_or_create_inventory_role("Controller"))
                        pd_info = ctrl.get("PhysicalDrives") or (ctrl.get("Links") or {}).get("PhysicalDrives") or {}
                        if isinstance(pd_info, dict):
                            pu = pd_info.get("@odata.id") or pd_info.get("href")
                            members = rf.get(pu).get("Members") or [] if pu else []
                        elif isinstance(pd_info, list): members = pd_info
                        else: members = []
                        for pdm in members:
                            u = pdm.get("@odata.id") or pdm.get("href")
                            if not u: continue
                            drv = rf.get(u)
                            cap = _capacity_to_bytes(drv)
                            if cap: disk_total_bytes += cap
                            role_id = get_or_create_inventory_role("SSD") \
                                      if is_ssd(drv) else get_or_create_inventory_role("HDD")
                            add_item(
                                name=name_disk(drv),
                                manufacturer=drv.get("Manufacturer"),
                                part_number=drv.get("PartNumber") or drv.get("Model"),
                                serial=drv.get("SerialNumber"),
                                description=f"Model={drv.get('Model')} CapacityGB={drv.get('CapacityGB')} "
                                            f"MediaType={drv.get('MediaType')}",
                                role_id=role_id)
                            drive_idx += 1
                except Exception as exc:
                    log("DEBUG", f"  SmartStorage fallback skipped on {host}: {exc}")

        # Power Supplies
        try:
            cu = _chassis_url(sys)
            if cu:
                chassis = rf.get(cu)
                pl = (chassis.get("Power") or {}).get("@odata.id") \
                     if isinstance(chassis.get("Power"), dict) else None
                if pl:
                    for psu in rf.get(pl).get("PowerSupplies", []):
                        if not isinstance(psu, dict): continue
                        if (psu.get("Status") or {}).get("State") == "Absent": continue
                        add_item(
                            name=name_psu(psu),
                            manufacturer=psu.get("Manufacturer"),
                            part_number=_pick(psu, ["PartNumber","SparePartNumber","Model"]),
                            serial=_pick(psu, ["SerialNumber"]),
                            description=f"Model={_pick(psu,['Model','Name'])} "
                                        f"LineInputVoltage={psu.get('LineInputVoltage')} "
                                        f"PowerCapacityW={psu.get('PowerCapacityWatts')}",
                            role_id=get_or_create_inventory_role("PSU"))
        except Exception as exc:
            log("DEBUG", f"  PSU collection skipped on {host}: {exc}")

        # Battery Gen9
        for bat in (oem_data.get("Battery") or []):
            if not isinstance(bat, dict): continue
            if not bat.get("SerialNumber"): continue
            idx = bat.get("Index") or "1"
            add_item(
                name=f"Battery {idx}",
                manufacturer="HPE",
                part_number=bat.get("Model") or bat.get("Spare"),
                serial=bat["SerialNumber"],
                description=f"Model={bat.get('ProductName')} "
                            f"FirmwareVersion={bat.get('FirmwareVersion')} "
                            f"Condition={bat.get('Condition')}",
                role_id=get_or_create_inventory_role("Battery"))

        # Battery Gen10
        try:
            cu = _chassis_url(sys)
            if cu:
                chassis_hpe = _get_oem(rf.get(cu)) or {}
                for bat in (chassis_hpe.get("SmartStorageBattery") or []):
                    if not isinstance(bat, dict): continue
                    if not bat.get("SerialNumber"): continue
                    idx = bat.get("Index") or "1"
                    add_item(
                        name=f"Battery {idx}",
                        manufacturer="HPE",
                        part_number=bat.get("Model") or bat.get("SparePartNumber"),
                        serial=bat["SerialNumber"],
                        description=f"Model={bat.get('ProductName','Smart Storage Battery')} "
                                    f"FirmwareVersion={bat.get('FirmwareVersion')} "
                                    f"MaximumCapWatts={bat.get('MaximumCapWatts')} "
                                    f"ChargeLevel={bat.get('ChargeLevelPercent')}%",
                        role_id=get_or_create_inventory_role("Battery"))
        except Exception as exc:
            log("DEBUG", f"  Battery (Gen10) collection skipped on {host}: {exc}")

        # Network Adapters
        try:
            uefi_to_pci = {}
            try:
                pci_col = rf.get(sys_odata.rstrip("/") + "/PCIDevices/")
                items = pci_col.get("Items") or []
                if not items:
                    for m in (pci_col.get("Members") or []):
                        if "Name" in m: items.append(m)
                        else:
                            try: items.append(rf.get(m["@odata.id"]))
                            except Exception: pass
                for item in items:
                    if isinstance(item, dict) and item.get("UEFIDevicePath"):
                        uefi_to_pci[item["UEFIDevicePath"]] = item
            except Exception: pass

            for m in (rf.get(sys_odata.rstrip("/") + "/NetworkAdapters/").get("Members") or []):
                try:
                    adapter = rf.get(m["@odata.id"])
                    if not isinstance(adapter, dict): continue
                    serial = adapter.get("SerialNumber")
                    if not serial: continue
                    ports = adapter.get("PhysicalPorts") or []
                    pci_info = None
                    for port in ports:
                        pp = port.get("UEFIDevicePath")
                        if pp and pp in uefi_to_pci: pci_info = uefi_to_pci[pp]; break
                    if not pci_info:
                        ap = adapter.get("UEFIDevicePath")
                        if ap and ap in uefi_to_pci: pci_info = uefi_to_pci[ap]
                    aname = adapter.get("Name") or "NIC"
                    fw = (adapter.get("Firmware") or {}).get("Current", {}).get("VersionString")
                    macs = " ".join(p.get("MacAddress","") for p in ports[:2] if p.get("MacAddress"))
                    add_item(
                        name=name_nic(aname, pci_info),
                        manufacturer="HPE",
                        part_number=adapter.get("PartNumber"),
                        serial=serial,
                        description=f"Model={aname} FW={fw} MACs={macs}",
                        role_id=get_or_create_inventory_role("NIC"))
                except Exception: pass
        except Exception as exc:
            log("DEBUG", f"  NIC collection skipped on {host}: {exc}")

        # PCIe FRUs Gen10 (with real SerialNumber)
        try:
            pci_link = None
            pl_obj = (oem_data.get("Links") or {}).get("PCIDevices") or {} \
                     if isinstance(oem_data.get("Links"), dict) else {}
            pci_link = pl_obj.get("@odata.id") or pl_obj.get("href") \
                       if isinstance(pl_obj, dict) else None
            if not pci_link:
                try:
                    cu = _chassis_url(sys)
                    if cu:
                        ch = rf.get(cu)
                        pcie = ch.get("PCIeDevices") or {}
                        pci_link = pcie.get("@odata.id") or pcie.get("href") \
                                   if isinstance(pcie, dict) else None
                except Exception: pass
            if pci_link:
                for m in (rf.get(pci_link).get("Members") or []):
                    try:
                        dev = rf.get(m["@odata.id"])
                        serial = dev.get("SerialNumber") if isinstance(dev, dict) else None
                        if not serial: continue
                        dname = dev.get("ProductName") or dev.get("Name") or "PCIe"
                        role_id = get_or_create_inventory_role("HBA") \
                                  if any(k in dname for k in ("HBA","FC","Fibre")) \
                                  else get_or_create_inventory_role("NIC")
                        add_item(
                            name=dname[:64],
                            manufacturer=dev.get("Manufacturer") or sys.get("Manufacturer"),
                            part_number=dev.get("ProductPartNumber") or dev.get("PartNumber"),
                            serial=serial,
                            description=f"ProductVersion={dev.get('ProductVersion')} "
                                        f"FirmwareVersion={dev.get('FirmwareVersion')}",
                            role_id=role_id)
                    except Exception: pass
        except Exception as exc:
            log("DEBUG", f"  PCIe FRU collection skipped on {host}: {exc}")

        # HBA collection (Gen9 iLO4 / Gen10+ iLO5)
        # iLO4 does NOT expose HBA serial numbers — use PCI slot + subsystem ID
        # as a stable pseudo-serial. Extract model from the Name field.
        try:
            pci_col = rf.get(sys_odata.rstrip("/") + "/PCIDevices/")
            pci_items = pci_col.get("Items") or []
            if not pci_items:
                for m in (pci_col.get("Members") or []):
                    if "Name" in m: pci_items.append(m)
                    else:
                        try: pci_items.append(rf.get(m["@odata.id"]))
                        except Exception: pass

            for item in pci_items:
                if not isinstance(item, dict): continue
                device_location = item.get("DeviceLocation") or ""
                name_str        = item.get("Name") or ""
                structured_name = item.get("StructuredName") or ""
                device_type     = item.get("DeviceType") or ""

                if "Embedded" in device_location or "LOM" in device_location: continue
                if device_type in ("SATA Controller",): continue

                is_hba = any(k in name_str for k in
                             ("HBA","FC","Fibre","Emulex","QLogic","Brocade","SN1000","SN1200"))
                if not is_hba: continue
                if not structured_name: continue

                # Extract model from Name: "HPE SN1000Q 16Gb 1P FC HBA - FC"
                # -> model = "SN1000Q", part = "16Gb 1P FC HBA"
                model = None
                part = None
                if " - " in name_str:
                    model_part, _ = name_str.split(" - ", 1)
                    # "HPE SN1000Q 16Gb 1P FC HBA" -> model="SN1000Q", part="16Gb 1P FC HBA"
                    parts = model_part.split(" ", 1)
                    if len(parts) == 2 and parts[0] == "HPE":
                        model = parts[1]
                        part = model_part[len("HPE "):]
                    else:
                        model = model_part
                else:
                    model = name_str

                subsystem_id  = item.get("SubsystemDeviceID") or "0"
                vendor_id     = item.get("VendorID") or "0"
                pseudo_serial = f"{structured_name}-{subsystem_id}"

                already = any(device_location.replace("PCI-E ","").replace(" ","") in v.get("name","")
                              for s, v in inventory.items() if not s.startswith("PCI."))
                if already: continue

                fw_version = None
                item_uefi  = item.get("UEFIDevicePath") or ""
                try:
                    fw_inv = rf.get(sys_odata.rstrip("/") + "/FirmwareInventory/")
                    for key, entries in (fw_inv.get("Current") or {}).items():
                        if not isinstance(entries, list): continue
                        for entry in entries:
                            if item_uefi and item_uefi in (entry.get("UEFIDevicePaths") or []):
                                fw_version = entry.get("VersionString"); break
                        if fw_version: break
                except Exception: pass

                # Vendor from VendorID (common FC HBA vendors)
                vendor_map = {
                    "4215": "Emulex", "4319": "QLogic", "5520": "Brocade",
                    "4156": "Emulex", "4318": "QLogic",
                }
                vendor = vendor_map.get(str(vendor_id), sys.get("Manufacturer") or "HPE")

                add_item(
                    name=name_hba(name_str, device_location),
                    manufacturer=vendor,
                    part_number=part or model,
                    serial=pseudo_serial,
                    description=f"Model={model or name_str} Slot={device_location} "
                                f"FW={fw_version} VendorID={vendor_id} "
                                f"(pseudo-serial: iLO4 does not expose HBA serial)",
                    role_id=get_or_create_inventory_role("HBA"))
        except Exception as exc:
            log("DEBUG", f"  HBA pseudo-serial collection skipped on {host}: {exc}")

        disk_total_gib = gib_from_bytes(disk_total_bytes) if disk_total_bytes else None
        # Live power draw (best-effort; None when the BMC doesn't report it)
        power_watts = None
        try:
            power_watts = _read_power_watts(rf, sys_odata)
            if power_watts:
                log("INFO", f"  redfish power: {power_watts}W")
        except Exception as exc:
            log("DEBUG", f"  redfish power read failed on {host}: {exc}")
        ilo_firmware = None
        try:
            ilo_firmware = _read_bmc_firmware(rf)
        except Exception as exc:
            log("DEBUG", f"  redfish iLO firmware read failed on {host}: {exc}")
        return {
            "summary": {
                "model":          sys.get("Model"),
                "serial":         sys.get("SerialNumber"),
                "power_state":    sys.get("PowerState"),
                "bios_version":   sys.get("BiosVersion"),
                "ilo_firmware":   ilo_firmware,
                "cpu_model":      cpu_model,
                "cpu_sockets":    cpu_sockets,
                "cpu_cores":      cpu_cores,
                "cpu_threads":    cpu_threads,
                "ram_gib":        ram_gib,
                "disk_total_gib": disk_total_gib,
                "power_watts":    power_watts,
            },
            "inventory": inventory,
        }
    finally:
        rf.logout()
