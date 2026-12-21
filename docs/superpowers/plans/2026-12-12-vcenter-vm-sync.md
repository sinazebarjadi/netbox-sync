# vCenter → NetBox VM Sync Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Sync all VirtualMachines from configured vCenters into NetBox virtualization (Cluster, VirtualMachine, VMInterface, VirtualDisk, IPAddress) with full custom-field fidelity.

**Architecture:** A new `netbox_sync/collectors/vcenter.py` connects to each vCenter via pyVmomi (read-only), extracts complete VM inventory (identity, compute, per-NIC MAC/IP/port-group, per-VMDK disk/datastore/thin, custom attributes). A new `netbox_sync/vcenter_sync.py` writes to NetBox: one Cluster per vCenter ESXi cluster (type VMware), one VirtualMachine per VM (site resolved from Datacenter name), VMInterfaces + IPAddresses, VirtualDisks, and `vc_*` custom fields. Wired into the existing `sync_all_to_netbox.py` run behind a config flag.

**Tech Stack:** Python 3.12, pyVmomi 9.x, pynetbox, python-dotenv (matches existing netbox_sync patterns).

> ⚠️ **Sanitization note:** This is a public repo. Real vCenter hostnames, IPs, site names and credentials live ONLY in the server's `.env` (gitignored). All examples here use RFC5737 placeholder IPs (`192.0.2.x`/`198.51.100.x`/`203.0.113.x`) and `*.example.com` hosts.

## Verified vCenter data (from live pull, values sanitized)

Multiple vCenters across the organization, all reachable from the NetBox server via a read-only vCenter account. Each vCenter hosts one or more Datacenters; Datacenter names map to NetBox sites. Roughly **430 VMs** total across all vCenters/sites.

Per-VM fields confirmed present: uuid, instanceUuid, annotation, folder, numCPU, memoryMB, powerState, guestFullName, guestId, hw version, guest.hostName, guest.ipAddress, tools version/status, ESXi host, cluster, datastore(s), per-NIC {label, mac, port-group, connected, ips[]}, per-VMDK {label, sizeKB, thin, datastore, fileName}, custom attributes {Environment, Service-Owner, ...}.

**Datacenter → NetBox Site mapping** (strip trailing `-DC`, then a spelling map for the few names that differ from the NetBox site name; everything else falls through to `resolve_site()`). All target sites already exist in NetBox.

## Global Constraints

- Follow existing netbox_sync patterns: `config.py` env loading, `log(level,msg)`, `_get_or_create` helpers in `netbox.py`, per-family `collectors/<name>.py` + writer functions, config flag gating.
- vCenter access is READ-ONLY; never power/modify VMs.
- pyVmomi added to `requirements.txt`; on a host without PyPI access install offline via wheel.
- SSL verification disabled (self-signed vCenter certs) via `ssl.CERT_NONE` context.
- Credentials from env: `VCENTER_USER`, `VCENTER_PASS`, and a list `VCENTERS` of `name=host` pairs. Use a dedicated read-only vCenter service account.
- Disk/memory integers: NetBox `VirtualMachine.memory` is MB, `disk`/`VirtualDisk.size` is GB.
- Cluster `type` = get_or_create ClusterType "VMware". Cluster has NO site field — site lives on the VirtualMachine.
- **Cluster name = vCenter ESXi cluster name**; standalone hosts (no cluster) fall back to the Datacenter name.
- **VM identity = `vc_uuid` custom field** (stable across cluster/host moves) — not `name+cluster`, which changes and would create duplicates.

## Review Focus

- VM with no VMware Tools → guest.hostName/ipAddress None: VM still created, primary_ip4 left unset.
- Powered-off VM → status "offline", still synced.
- VM in a Datacenter whose name doesn't map → site resolves via `resolve_site()` fallback to SITE_UNKNOWN.
- Re-run idempotency: second sync updates in place, creates nothing new, no duplicate IPs (match on `vc_uuid`).
- NIC with no MAC / disconnected NIC → VMInterface still created, marked disabled, no IP.
- VM whose cluster changes between runs → updated in place (matched by `vc_uuid`), not duplicated.

---

### Task 1: vCenter config + connection helper

**Files:**
- Modify: `netbox_sync/config.py` (append vCenter env block)
- Create: `netbox_sync/collectors/vcenter.py` (connection + low-level fetch)
- Test: `tests/test_vcenter_config.py`

**Interfaces:**
- Consumes: existing `os.getenv`, `log` in config.py
- Produces:
  - `VCENTERS: list[tuple[str,str]]` — [(name, host)] from env `VCENTERS="hq=vcenter-hq.example.com,dr=vcenter-dr.example.com"`
  - `VCENTER_USER`, `VCENTER_PASS`, `VCENTER_SYNC_ENABLED: bool`
  - `connect(host: str) -> vim.ServiceInstance` — SmartConnect with CERT_NONE, pool timeout 15
  - `iter_dc_vms(si) -> Iterator[(datacenter_name, vim.VirtualMachine)]` — container view, destroyed after

- [ ] **Step 1: Write failing test** `tests/test_vcenter_config.py` (placeholder hosts)

```python
def test_vcenters_parsed_from_env(monkeypatch):
    monkeypatch.setenv("VCENTERS", "hq=vcenter-hq.example.com,dr=vcenter-dr.example.com")
    monkeypatch.setenv("VCENTER_USER", "u")
    monkeypatch.setenv("VCENTER_PASS", "p")
    import importlib, netbox_sync.config as c
    importlib.reload(c)
    assert c.VCENTERS == [("hq", "vcenter-hq.example.com"), ("dr", "vcenter-dr.example.com")]
    assert c.VCENTER_SYNC_ENABLED is True

def test_vcenters_disabled_when_empty(monkeypatch):
    monkeypatch.delenv("VCENTERS", raising=False)
    import importlib, netbox_sync.config as c
    importlib.reload(c)
    assert c.VCENTER_SYNC_ENABLED is False
```

- [ ] **Step 2: Run test, verify FAIL** (`pytest tests/test_vcenter_config.py -v`)
- [ ] **Step 3: Implement** env block in `config.py`; `connect`/`iter_dc_vms` in `collectors/vcenter.py`.
- [ ] **Step 4: Run test, verify PASS**
- [ ] **Step 5: Commit** `feat(vcenter): add vCenter config parsing + pyVmomi connect helper`

---

### Task 2: VM data extraction (normalize to plain dicts)

**Files:**
- Modify: `netbox_sync/collectors/vcenter.py`
- Test: `tests/test_vcenter_collect.py`

**Interfaces:**
- Consumes: `connect`, `iter_dc_vms` from Task 1
- Produces: `extract_vm(vm, datacenter, vcenter) -> dict` with keys:
  `{name, uuid, instance_uuid, annotation, folder, vcpus, memory_mb, power, guest_os, guest_id, hw_version, hostname, primary_ip, tools_version, host, cluster, datacenter, vcenter, datastores:[str], nics:[{label,mac,network,connected,ips:[str]}], disks:[{label,size_gb,thin,datastore,file}], attrs:{...}}`
  and `collect_all() -> dict[str, list[dict]]` mapping vcenter-name → [extract_vm(...)]

- [ ] **Step 1: Write failing test** with a fake vim VM (duck-typed + real vim device classes for isinstance) verifying every field incl. NIC list, disk list, attrs, and missing-guest handling.
- [ ] **Step 2: Run, verify FAIL**
- [ ] **Step 3: Implement** `extract_vm` (split `VirtualEthernetCard` vs `VirtualDisk`; map custom attrs key→name via `availableField`). Implement `collect_all`.
- [ ] **Step 4: Run, verify PASS**
- [ ] **Step 5: Commit** `feat(vcenter): extract full VM inventory to plain dicts`

---

### Task 3: NetBox writer — clusters, platforms, VMs

**Files:**
- Create: `netbox_sync/vcenter_sync.py`
- Test: `tests/test_vcenter_sync.py`

**Interfaces:**
- Consumes: `extract_vm` dicts; `_get_or_create`, `get_netbox` from `netbox.py`; `resolve_site` from `utils.py`
- Produces:
  - `dc_to_site(dc_name) -> str` — strip `-DC`, apply spelling map, else `resolve_site` fallback
  - `ensure_cluster(v) -> id` — name = ESXi cluster (fallback Datacenter)
  - `ensure_platform(api, guest_os) -> id|None`
  - `sync_vm(v) -> {id, created}` — status/vcpus/memory/disk/platform/site/cluster/comments + all `vc_*` CFs; **identity = vc_uuid CF**

- [ ] **Step 1: Write failing tests** for `dc_to_site` mappings and `sync_vm` (active/offline status, correct site, CFs set, cluster-move-no-duplicate via vc_uuid).
- [ ] **Step 2: Run, verify FAIL**
- [ ] **Step 3: Implement** `vcenter_sync.py`. Cluster create lookup uses `type_id`. CF names: `vc_uuid, vc_instance_uuid, vc_hostname, vc_environment, vc_owner, vc_host, vc_cluster, vc_datastore, vc_folder, vc_tools_version, vc_hw_version, vc_guest_id, vc_vcenter`.
- [ ] **Step 4: Run, verify PASS**
- [ ] **Step 5: Commit** `feat(vcenter): write clusters/platforms/VMs into NetBox`

---

### Task 4: NetBox writer — interfaces, IPs, disks

**Files:**
- Modify: `netbox_sync/vcenter_sync.py`
- Test: `tests/test_vcenter_sync_net.py`

**Interfaces:**
- Produces:
  - `_sync_interfaces(api, vm_id, v)` — VMInterface per NIC (mac, enabled=connected, CF vc_network/vc_connected); IPAddress per IPv4 (skip link-local/IPv6), assign to iface; first IPv4 → primary_ip4
  - `_sync_disks(api, vm_id, disks)` — VirtualDisk per VMDK (size GB, CF vc_thin/vc_ds_name/vc_file)

- [ ] **Step 1: Write failing tests** — interfaces with MAC + vc_network; IPv4 assigned; first → primary; disconnected → disabled; link-local/None skipped; disks GB with CFs.
- [ ] **Step 2: Run, verify FAIL**
- [ ] **Step 3: Implement** both; IP as /32; `assigned_object_type="virtualization.vminterface"`; skip reassigning an IP that is already the VM's primary.
- [ ] **Step 4: Run, verify PASS**
- [ ] **Step 5: Commit** `feat(vcenter): sync VM interfaces, IPs and disks`

---

### Task 5: Orchestration + wire into main run

**Files:**
- Modify: `netbox_sync/vcenter_sync.py` (`sync_vcenter_all()`)
- Modify: `netbox_sync/sync.py` (call from run_sync behind flag)
- Modify: `requirements.txt` (`pyVmomi>=9.0`)
- Test: `tests/test_vcenter_orchestration.py`

**Interfaces:**
- Produces: `sync_vcenter_all() -> dict` summary `{vcenter: {vms, created, updated}}`; returns `{}` when `VCENTER_SYNC_ENABLED` is False.

- [ ] **Step 1: Write failing test** — fake `collect_all` + fake `sync_vm`; assert per-vCenter summary + disabled no-op.
- [ ] **Step 2: Run, verify FAIL**
- [ ] **Step 3: Implement** `sync_vcenter_all`; wire into `run_sync` under `if VCENTER_SYNC_ENABLED:`; add pyVmomi to requirements.txt.
- [ ] **Step 4: Run, verify PASS**; then full `pytest tests/ -q` → all green.
- [ ] **Step 5: Commit** `feat(vcenter): orchestrate full sync, wire into run`

---

## Self-Review notes

- Spec coverage: config(1) ✓ extract(2) ✓ cluster/platform/VM(3) ✓ iface/IP/disk(4) ✓ orchestrate/wire(5) ✓.
- Non-obvious decisions pinned: Datacenter→site spelling map (Task 3), cluster-name = ESXi cluster (Task 3), identity = vc_uuid (Task 3/4), cluster create uses `type_id` (Task 3).

---

## ✅ EXECUTION STATUS (2026-12-12) — COMPLETE

All 5 tasks implemented + deployed. Full ~430-VM sync launched; runs nightly via the existing daily sync entry point.

**Live-verified:**
- Task 1 config: `VCENTERS`/`VCENTER_USER`/`VCENTER_PASS` from `.env`; `VCENTER_SYNC_ENABLED` gates the run. ✓
- Task 2 collect: `collect_all()` pulled all VMs across all configured vCenters with full NIC/disk/attr detail. ✓
- Task 3+4 writer: sample VMs synced live — site/cluster/platform/IP/CFs all correct. ✓
- Task 5 orchestration: `sync_vcenter_all()` wired into `run_sync()` under `VCENTER_SYNC_ENABLED`. ✓

**Key fixes found during live testing (beyond unit tests):**
1. Cluster create: lookup must use `type_id` (not `type`) — `400 Bad Request` otherwise.
2. **Cluster name = vCenter ESXi cluster**, NOT the Datacenter (user decision); standalone hosts fall back to Datacenter name.
3. **VM identity = `vc_uuid` CF** — a VM whose cluster changes must be *updated*, not duplicated. `RecordSet.filter()` needs `list()` before indexing.
4. Reassigning an IP that is a VM's `primary_ip` is rejected by NetBox — reuse the existing assigned IP when present.
5. Disk units: NetBox `disk`/`VirtualDisk.size` are GB (a one-time MB-seeded row showed a huge "GB" value — corrected on re-sync).

**Credentials:** a vCenter account in the server's `.env` (gitignored); to be replaced by a dedicated read-only service account. `.env.example` documents placeholders only.
