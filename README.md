<div align="center">

# 🛰️ NetBox Infrastructure Sync & Control Center

**Automated infrastructure discovery, VMware vCenter virtualization & cabling, ManageEngine AssetExplorer enrichment, passive CVE vulnerability intelligence, native NetBox 4.5.1 Control Center, AI Chat, and read-only MCP.**

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![NetBox](https://img.shields.io/badge/netbox-4.5.1-blueviolet)
![Device families](https://img.shields.io/badge/device%20families-13%2BvCenter%2BME-orange)

</div>

---

## 🎯 Overview

All synchronization workflows run through the **NetBox Plugin & Control Center** (`netbox_sync_plugin`) on a dedicated NetBox RQ worker (`netbox_sync_plugin.sync`), executing each run in an isolated subprocess under a shared `RedisExecutionLock`. Standalone CLI scripts have been retired.

| Component | Purpose |
|---|---|
| **`netbox_sync_plugin`** | Operations dashboard, run modes (Full pipeline, Discovery only, AssetExplorer only, Single-device sync), passive Vulnerability Intelligence & triage, native recurring scheduling, object-based Control Center catalogs, Fernet-encrypted write-only credentials, authenticated vulnerability proxy, read-only worker connection tests, and inventory health checks |
| **`netbox_sync`** | Core discovery, reconciliation, IPAM, host/attachment/iLO cabling, vCenter VM sync, power utilization, AssetExplorer enrichment, passive CVE correlation (`netbox_sync/vuln`), and change-log recording |
| **`netbox_sync_mcp`** | Separate GET-only FastMCP service (`netbox-sync-mcp`) using a dedicated read-only `MCP_NETBOX_TOKEN` |
| **`netbox_chat`** | NetBox AI Chat plugin and filterable infrastructure change-log (`ChangeRecord`) |

---

## 🔍 Supported Discovery & Enrichment

Every collector family is opt-in and managed through **Control Center → Collector profiles** and **General settings**:

- **Servers**: HPE ProLiant Gen8–Gen11 via Redfish (iLO 4/5) + Gen9 iLO 4 JSON DIMM memory + iLO/BMC OOB cabling
- **Storage**: HPE MSA 2040/2050/2060 via XML API
- **SAN Switches**: Brocade / HPE B-Series via Fabric OS SSH CLI
- **LAN Switches & Routers**: Cisco Catalyst (IOS / IOS-XE) via Netmiko SSH (ports, VLANs, broadcast-domain VLAN groups, SVIs, CDP/LLDP cables, MAC-table camera/attachment/host cabling) & MikroTik RouterOS (API/SSH firmware & interface sync)
- **Firewalls & WAFs**: FortiGate (REST + SSH extras + HA + NAT/services), FortiWeb (REST), Cisco FTD via FMC (REST)
- **Wireless**: Ruckus ZoneDirector (SSH, HA merging via `RUCKUS_HA_MAP`) & UniFi OS consoles (HTTPS session API, multi-site APs with `wap_firmware` & WLANs)
- **NVRs & Cameras**: Hikvision (ISAPI + direct `cam_firmware` fallback), Dahua (CGI), Uniview (LAPI)
- **Virtualization & Host Cabling**: VMware vCenter (`pyVmomi` read-only VM/NIC/disk sync, ESXi vmnic Ethernet + FC HBA cabling)
- **ManageEngine AssetExplorer**: Asset Tag enrichment on serial/name/suffix match, offline `Inventory` stock, and component inventory items (`Warehouse-Stock-HQ` lifecycle)

---

## 🧩 Operations & Control Center

See **[docs/netbox-sync-plugin.md](docs/netbox-sync-plugin.md)** for full installation, worker setup, RBAC permissions, Fernet key rotation, connection tests, and read-only MCP setup.

- **Operations (`/plugins/netbox-sync/operations/`)**: Trigger **Full pipeline**, **Discovery only**, **AssetExplorer only**, or **Single-device sync** (by IPv4 and optional family), cancel active runs, inspect run history/issues, and monitor current managed-inventory health.
- **Vulnerabilities (`/plugins/netbox-sync/vulnerabilities/`)**: Passive, zero-touch CVE correlation against CISA KEV, NIST NVD API v2.0, and vendor/OS feeds with Findings Explorer, vendor filters, Detail & Triage drawer, independent recurring scheduling, feed probes, NetBox Device/VM CVE panels, and read-only REST API (`/api/plugins/netbox-sync/vulnerabilities/`).
- **Control Center (`/plugins/netbox-sync/settings/...`)**: Superuser-only object catalogs for Credentials, Collector profiles (including multi-vCenter and MikroTik), Mappings (site keywords, site networks, Ruckus HA groups, default roles, power overrides), General settings (including Vulnerability Check Proxy, vCenter & host cabling), Connection tests, and immutable Revision history.

---

The main wheel installs the synchronization engine, operations plugin and MCP service. Install [NetBox Chat](netbox_chat/README.md) separately if you use chat or its change history. Extract release archives outside the checkout.

## ✅ Tests

```bash
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest tests/ -q
```

---

## 🗂️ Project Layout

```text
netbox_sync/                 # Core discovery, vCenter, host cabling, IPAM, AE sync, worker & pipeline
netbox_sync_plugin/          # NetBox 4.5.1 plugin (Operations, Control Center, jobs, migrations, templates)
netbox_sync_mcp/             # Read-only MCP server (GET-only)
netbox_chat/                 # NetBox AI Chat plugin & ChangeRecord UI
acceptance/                  # Disposable NetBox 4.5.1 Docker + Playwright acceptance suite
docs/                        # Plugin deployment guide, specs, and plans
tests/                       # Unit, integration, plugin, and MCP test suites
```
