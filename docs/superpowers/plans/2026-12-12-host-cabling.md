# Host Cabling (Ethernet + FC) from vCenter Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Cable each physical ESXi host to its ToR switch port (Ethernet, via MAC table) and its SAN switch FC port (FC, via port-WWN) using vCenter host adapter data.

**Architecture:** vCenter host collection gains NIC (`vmnic`) + FC HBA (`vmhba`) extraction. A new `netbox_sync/host_cabling.py` module resolves each vCenter host to its NetBox `dcim.Device`, ensures per-vmnic / per-vmhba interfaces, and reconciles two cable kinds â€” Ethernet via the in-memory Cisco MAC map, FC via the WWN already written into SAN-switch interface descriptions. Wired into the nightly `run_sync()` once, after the Cisco + SAN passes (so both evidence sources are fresh).

**Tech Stack:** Python 3.12, pyVmomi, pynetbox.

**Spec:** `docs/superpowers/specs/2026-12-12-host-cabling-design.md`

> âš ï¸ Sanitized: no real hostnames/IPs/WWNs in committed code/tests â€” placeholders only.

## Global Constraints

- Follow existing netbox_sync patterns: `log(level,msg)`, `get_netbox()`, collector returns plain dicts, writer in a dedicated module.
- vCenter read-only; hostâ†’device match is best-effort by normalized short hostname (strip domain), never creates a Device.
- Cable reconciliation **keep-on-absence** + **marker-scoped**: markers `netbox-sync: mac-table host` and `netbox-sync: fc host`; manual (unmarked) cables never touched; never delete on absence.
- Gate behind `VCENTER_SYNC_ENABLED` and a new `HOST_CABLING_ENABLED` config flag (default true when vCenter on).
- WWN normalized to colon-separated lowercase; MAC normalized lowercase.

## Review Focus

- vCenter host with no matching NetBox device â†’ skip with WARN, do not create a device.
- Host NIC MAC absent from all switch MAC tables â†’ no Ethernet cable, existing marked cable left (keep-on-absence).
- Host HBA WWN absent from all SAN interface descriptions â†’ no FC cable this run.
- MAC/WWN matches a port that is a trunk/uplink â†’ Ethernet matcher must only accept access ports (reuse build_mac_map which already excludes trunks/uplinks).
- Manual cable already on the host interface or switch port â†’ leave untouched, log DEBUG.

---

### Task 1: Extend vCenter host collection with NICs + FC HBAs

**Files:**
- Modify: `netbox_sync/collectors/vcenter.py` (add `collect_host_adapters`)
- Test: `tests/test_vcenter_host_adapters.py`

**Interfaces:**
- Consumes: existing `connect(host) -> vim.ServiceInstance`, `VCENTERS` from config.
- Produces:
  - `extract_host_adapters(host: vim.HostSystem, vcenter: str) -> dict` â†’ `{host_name, host_serial, vcenter, nics:[{name,mac,driver,speed_mb}], fc_hbas:[{name,port_wwn,node_wwn,speed}]}`
  - `collect_host_adapters() -> list[dict]` across all VCENTERS.
  - WWN â†’ colon-separated lowercase 16-hex string (e.g. `50:00:00:00:00:00:00:01`); MAC lowercase.

- [ ] **Step 1: Write the failing test** â€” fake HostSystem (duck-typed, real vim host adapter classes for isinstance) with 2 `FibreChannelHba` + 1 `PhysicalNic`; assert nics + fc_hbas keys, WWN colon-lowercase, MAC lowercase.

- [ ] **Step 2: Run test, verify FAIL** (`pytest tests/test_vcenter_host_adapters.py -v`)

- [ ] **Step 3: Implement** `extract_host_adapters` (iterate `configManager.networkSystem.networkInfo.pnic` for `vim.host.PhysicalNic`; `configManager.storageSystem.storageDeviceInfo.hostBusAdapter` for `vim.host.FibreChannelHba`) and `collect_host_adapters` (container view over `vim.HostSystem`, destroyed after).

- [ ] **Step 4: Run test, verify PASS**

- [ ] **Step 5: Commit** `feat(vcenter): collect host physical NICs and FC HBAs`

---

### Task 2: Host cabling module â€” resolve host, ensure interfaces, reconcile cables

**Files:**
- Create: `netbox_sync/host_cabling.py`
- Test: `tests/test_host_cabling.py`

**Interfaces:**
- Consumes: `collect_host_adapters()` dicts (Task 1); `get_netbox()`; Cisco `build_mac_map` output `{mac:(switch_ip,port,vid)}`; `switch_by_ip` `{ip:{dev_id,name}}`; SAN interface descriptions (read via api).
- Produces:
  - `sync_host_cabling(host_adapters, mac_map=None, switch_by_ip=None) -> dict` summary `{hosts, eth_cables, fc_cables, skipped}`.
  - `_resolve_host_device(api, host_name) -> device|None` (normalized short-name match).
  - `_ensure_host_interface(api, dev_id, name, mac=None, wwn=None, kind="eth"|"fc", speed_mb=None) -> iface_id`.
  - `_sync_eth_cable(api, dev, iface_id, mac, mac_map, switch_by_ip)` â€” marker `netbox-sync: mac-table host`.
  - `_sync_fc_cable(api, dev, iface_id, wwn)` â€” finds SAN interface by WWN-in-description; marker `netbox-sync: fc host`.

- [ ] **Step 1: Write failing tests** (FakeNetBox pattern from test_vcenter_sync):
  - `_resolve_host_device`: `esxi-103.example.com` matches device `esxi-103`; unknown host â†’ None.
  - `_ensure_host_interface`: creates vmnic with MAC, vmhba with WWN; idempotent on re-run.
  - `_sync_fc_cable`: given a SAN interface whose description holds the host WWN, a cable is created between host iface and that SAN iface; absent WWN â†’ no cable.
  - `_sync_eth_cable`: MAC in mac_map â†’ cable to switch access port; MAC absent â†’ none.

- [ ] **Step 2: Run, verify FAIL**

- [ ] **Step 3: Implement** `host_cabling.py`. Reuse the keep-on-absence + marker + manual-cable-protection logic pattern from `sync_camera_cable` (cisco.py) generalized to host interfaces.

- [ ] **Step 4: Run, verify PASS**

- [ ] **Step 5: Commit** `feat(host-cabling): resolve hosts, ensure vmnic/vmhba interfaces, reconcile eth+FC cables`

---

### Task 3: Config flag + wire into nightly run_sync

**Files:**
- Modify: `netbox_sync/config.py` (`HOST_CABLING_ENABLED`)
- Modify: `netbox_sync/sync.py` (collect host adapters; call `sync_host_cabling` after Cisco+SAN passes)
- Modify: `.env.example` (document flag)
- Test: `tests/test_host_cabling_orchestration.py`

**Interfaces:**
- Consumes: `sync_host_cabling` (Task 2), `collect_host_adapters` (Task 1), Cisco pass `mac_map`/`switch_by_ip`, `VCENTER_SYNC_ENABLED`.
- Produces: `HOST_CABLING_ENABLED: bool` in config; nightly runs host cabling when both vCenter + flag on.

- [ ] **Step 1: Write failing test** â€” fake `collect_host_adapters` + `sync_host_cabling`; assert `sync_host_cabling` called with mac_map/switch_by_ip when enabled, and NOT called when `HOST_CABLING_ENABLED` False.

- [ ] **Step 2: Run, verify FAIL**

- [ ] **Step 3: Implement** config flag; in `run_sync`, after the Cisco pass (where `mac_map`/`switch_by_ip` exist) and SAN pass, collect host adapters once and call `sync_host_cabling(...)`. Wrap in try/except â†’ ERROR log, never abort run. Add `.env.example` doc.

- [ ] **Step 4: Run test PASS; then full `pytest tests/ -q` all green.**

- [ ] **Step 5: Commit** `feat(host-cabling): wire into nightly run behind HOST_CABLING_ENABLED`

---

## Self-Review notes
- Spec coverage: host NIC/FC collect(1) âœ“ interfaces+cables(2) âœ“ nightly wiring(3) âœ“.
- Non-obvious decisions pinned: hostâ†’device by short-name (Task 2), markers (Global), keep-on-absence (Global), WWN/MAC normalization (Task 1), FC match via interface description WWN (Task 2), runs after Cisco+SAN passes (Task 3).
- SAN ordering note: SAN pass precedes Cisco pass in run_sync; host cabling must run AFTER both, so it is invoked at the end of the Cisco pass region using the SAN-refreshed interface descriptions + Cisco mac_map.
