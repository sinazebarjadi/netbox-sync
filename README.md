<div align="center">

# 🛰️ NetBox Infrastructure Toolkit

**Complete solution for network infrastructure management — automated discovery, AI-powered assistance, and seamless synchronization.**

[![Python](https://img.shields.io/badge/python-3.10%2B-blue?logo=python&logoColor=white)](https://python.org)
[![NetBox](https://img.shields.io/badge/netbox-4.x-blueviolet?logo=netbox)](https://netbox.dev)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-316%20passing-brightgreen)](tests/)
[![Device Families](https://img.shields.io/badge/device%20families-10%2B-orange)]()

</div>

---

## 📋 Table of Contents

- [Overview](#-overview)
- [Components](#-components)
- [Quick Start](#-quick-start)
- [Architecture](#-architecture)
- [Features](#-features)
- [Documentation](#-documentation)
- [Safety & Security](#-safety--security)
- [Testing](#-testing)
- [Project Structure](#-project-structure)
- [Contributing](#-contributing)
- [License](#-license)

---

## 🎯 Overview

This repository contains a complete toolkit for managing network infrastructure with NetBox as the central source of truth. It combines automated discovery, AI-powered assistance, and enterprise asset management integration.

```mermaid
flowchart TB
    subgraph Input["📥 Data Sources"]
        A[Live Network<br/>IP Ranges]
        B[ManageEngine<br/>AssetExplorer]
        C[User Queries<br/>AI Chat]
    end

    subgraph Processing["⚙️ Processing"]
        D[Discovery Engine<br/>sync_all_to_netbox.py]
        E[Enrichment Engine<br/>sync_assetexplorer.py]
        F[AI Assistant<br/>netbox_chat plugin]
    end

    subgraph Output["📤 NetBox"]
        G[(Devices<br/>Interfaces<br/>VLANs<br/>IPAM<br/>Cables<br/>Inventory)]
    end

    A --> D
    B --> E
    C --> F
    D --> G
    E --> G
    F --> G
```

---

## 🧩 Components

<table>
<tr>
<td width="50%">

### 🔄 NetBox Infrastructure Sync
**Automated discovery & reconciliation**

Scans your network, identifies devices via native protocols, and reconciles NetBox to match reality.

**Key capabilities:**
- 🔌 10+ device families (Servers, Storage, Switches, Firewalls, Wireless, NVRs, Cameras)
- 🧩 Component-level inventory (CPU, RAM, disks, PSUs, NICs, SFPs)
- 🏢 ManageEngine AssetExplorer integration
- 🕸️ Topology-aware cabling (CDP/LLDP)
- 🛡️ Safety-first design (never deletes, never overwrites)

[📖 Sync Documentation →](docs/sync-guide.md)

</td>
<td width="50%">

### 🤖 NetBox AI Chat Plugin
**AI-powered assistant inside NetBox**

Chat with your network infrastructure using natural language — Persian or English.

**Key capabilities:**
- 💬 Beautiful chat UI inside NetBox
- 🔐 Per-user encrypted API keys
- 🛠️ 24 NetBox query tools
- 🌐 Persian (RTL) + English (LTR)
- 🔒 Permission-aware queries
- 📝 Persistent chat history

[📖 Plugin Documentation →](netbox_chat/README.md)

</td>
</tr>
</table>

---

## 🚀 Quick Start

### Prerequisites

| Requirement | Version |
|-------------|---------|
| Python | 3.10+ |
| NetBox | 4.x |
| OS | Linux (recommended) / Windows |

### Option A: Infrastructure Sync

```bash
# 1. Clone repository
git clone https://github.com/sinazebarjadi/netbox-sync.git
cd netbox-sync

# 2. Setup virtual environment
python3 -m venv .venv
source .venv/bin/activate  # Linux/Mac
# .venv\Scripts\activate   # Windows

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure
cp .env.example .env
# Edit .env with your settings

# 5. Run discovery
python sync_all_to_netbox.py
```

### Option B: AI Chat Plugin

```bash
# 1. Copy plugin to NetBox
cp -r netbox_chat /opt/netbox/netbox/netbox/plugins/

# 2. Enable plugin
echo "PLUGINS = ['netbox_chat']" >> /opt/netbox/netbox/netbox/configuration.py

# 3. Run migrations
cd /opt/netbox/netbox
/opt/netbox/venv/bin/python manage.py migrate

# 4. Restart NetBox
sudo systemctl restart netbox
```

---

## 🏗️ Architecture

### High-Level Design

```mermaid
flowchart LR
    subgraph Discovery["🔍 Discovery"]
        A1[IP Ranges] --> A2[Protocol Detection]
        A2 --> A3[Device APIs]
        A3 --> A4[Data Normalization]
    end

    subgraph Enrichment["🏢 Enrichment"]
        B1[AssetExplorer API] --> B2[Serial Matching]
        B2 --> B3[Asset Tag Update]
        B2 --> B4[Offline Device Creation]
    end

    subgraph AI["🤖 AI Chat"]
        C1[User Query] --> C2[LLM Processing]
        C2 --> C3[Tool Selection]
        C3 --> C4[NetBox ORM Query]
        C4 --> C5[Permission Check]
        C5 --> C6[Response Formatting]
    end

    subgraph NetBox["📦 NetBox"]
        D[(PostgreSQL)]
        E[DCIM]
        F[IPAM]
        G[Virtualization]
    end

    Discovery --> NetBox
    Enrichment --> NetBox
    AI --> NetBox
```

### Data Flow

```
┌─────────────────┐     ┌──────────────────┐     ┌─────────────────┐
│   Live Network  │────▶│  Discovery Engine │────▶│  Device Data    │
│  (IP Ranges)    │     │  (Multi-threaded) │     │  Normalization  │
└─────────────────┘     └──────────────────┘     └────────┬────────┘
                                                          │
┌─────────────────┐     ┌──────────────────┐             │
│  ManageEngine   │────▶│ Enrichment Engine │─────────────┤
│  AssetExplorer  │     │  (Serial Match)   │             │
└─────────────────┘     └──────────────────┘             │
                                                         ▼
┌─────────────────┐     ┌──────────────────┐     ┌─────────────────┐
│   User Query    │────▶│   AI Assistant   │────▶│  NetBox ORM     │
│  (Persian/EN)   │     │  (Tool Calling)  │     │  (restrict())   │
└─────────────────┘     └──────────────────┘     └─────────────────┘
```

---

## ✨ Features

### 🔄 Infrastructure Sync

| Feature | Description |
|---------|-------------|
| **Multi-Protocol Discovery** | Redfish, XML API, SSH CLI, REST, ISAPI/CGI/LAPI |
| **vCenter VM Sync** | Read-only pyVmomi pull of all VMs → NetBox `VirtualMachine`/`VMInterface`/`VirtualDisk` with full `vc_*` custom fields (UUID, host, datastore, port-group, snapshot owner/env) |
| **Device Families** | 10+ types: Servers, Storage, SAN/LAN Switches, Firewalls, Wireless, NVRs, Cameras, Virtual Machines |
| **Component Inventory** | CPUs, RAM, disks, PSUs, NICs, HBAs, SFPs, FC ports, NVR HDDs |
| **Topology Mapping** | CDP/LLDP inter-switch cables, camera↔switch cables from MAC tables |
| **IPAM Automation** | Prefixes, host IPs, NAT, services |
| **VLAN Management** | Broadcast-domain VLAN groups |
| **Custom Fields** | 76 auto-created fields for device metadata |
| **Idempotency** | Zero unnecessary writes on repeated runs |
| **Safety Locks** | PID-based lockfile prevents concurrent runs |

### 🏢 ManageEngine Integration

| Feature | Description |
|---------|-------------|
| **Asset Tag Sync** | Enriches existing devices by serial match |
| **Offline Stock** | Creates `Inventory` status devices for warehouse assets |
| **Department Tracking** | Syncs department and location fields |
| **Component Linking** | Attaches modules to parent devices |
| **Source Protection** | Never overwrites live automation data |

### 🤖 AI Chat Plugin

| Feature | Description |
|---------|-------------|
| **24 Query Tools** | Devices, racks, IPs, VLANs, cables, power, sites, prefixes, VRFs |
| **Bilingual UI** | Persian (RTL) + English (LTR) with auto-detection |
| **Encrypted Storage** | Fernet encryption for API keys (PBKDF2 from SECRET_KEY) |
| **Permission-Aware** | `Model.objects.restrict(user, 'view')` on all queries |
| **Chat History** | Persistent per-user history with clear option |
| **Theme Support** | Works with NetBox light/dark themes |
| **Quick Actions** | Pre-built buttons for common queries |

---

## 📚 Documentation

| Document | Description |
|----------|-------------|
| [Sync Configuration](docs/sync-guide.md) | Complete `.env` reference |
| [Device Support](docs/device-support.md) | Supported models & protocols |
| [AI Chat Setup](netbox_chat/README.md) | Plugin installation & usage |
| [API Reference](docs/api-reference.md) | Tool parameters & responses |
| [Troubleshooting](docs/troubleshooting.md) | Common issues & solutions |
| [Development](docs/development.md) | Contributing & testing |

---

## 🔒 Safety & Security

### Safety Guarantees

| Rule | Implementation |
|------|----------------|
| **Never deletes devices** | Offline devices marked `offline`/`inventory` |
| **Never overwrites ME data** | AssetExplorer never touches live automation |
| **Strict idempotency** | Repeated runs perform zero unnecessary writes |
| **Collision protection** | Ambiguous serials fall back to safe matching |
| **Anti-flapping** | Devices must miss multiple scans before offline |

### Security Features

| Feature | Description |
|---------|-------------|
| **Encrypted API Keys** | Fernet (AES-128) with PBKDF2 key derivation |
| **Per-User Isolation** | Users see only their own keys and history |
| **Permission Enforcement** | All AI queries respect NetBox permissions |
| **No Admin Access** | Even superusers cannot view user API keys |
| **Audit Logging** | All sync operations logged with timestamps |

---

## 🧪 Testing

```bash
# Install dev dependencies
pip install -r requirements-dev.txt

# Run all tests
python -m pytest tests/ -v

# Run with coverage
python -m pytest tests/ --cov=netbox_sync --cov-report=html

# Run specific test file
python -m pytest tests/test_collectors.py -v
```

**Test Coverage:**
- ✅ 288 tests passing
- ✅ All offline (fixtures from real devices)
- ✅ NetBox reconciliation with in-memory fakes
- ✅ Multi-vendor protocol coverage

---

## 📁 Project Structure

```
netbox-sync/
│
├── 🔄 SYNC ENGINE
│   ├── sync_all_to_netbox.py      # Live discovery entry point
│   ├── sync_assetexplorer.py      # ManageEngine sync entry
│   ├── sync_single_device.py      # Single device sync utility
│   ├── wipe_all_devices.py        # Clean inventory utility
│   └── run_daily_sync.sh          # Production daily wrapper
│
├── 📦 CORE LIBRARY
│   └── netbox_sync/
│       ├── main.py                # Entry: config, lockfile, exit codes
│       ├── config.py              # .env loading, ranges, validation
│       ├── scanner.py             # Thread-pooled device probing
│       ├── sync.py                # Orchestration: reconciliation, sweeps
│       ├── assetexplorer_sync.py  # ManageEngine sync logic
│       ├── netbox.py              # NetBox API helpers
│       ├── ipam.py                # Prefixes, IPs, NAT, services
│       ├── models.py              # Vendor model aliases
│       ├── utils.py               # Range expansion, port checks
│       └── collectors/
│           ├── redfish.py         # HPE servers (iLO 4/5)
│           ├── msa.py             # HPE MSA storage
│           ├── brocade.py         # SAN switches
│           ├── cisco.py           # Catalyst switches
│           ├── fortigate.py       # FortiGate firewalls
│           ├── ruckus.py          # Ruckus wireless
│           ├── unifi.py           # UniFi wireless
│           ├── hikvision.py       # Hikvision NVRs/cameras
│           ├── dahua.py           # Dahua NVRs/cameras
│           ├── unv.py             # Uniview NVRs/cameras
│           └── assetexplorer.py   # ManageEngine API
│
├── 🤖 AI CHAT PLUGIN
│   └── netbox_chat/
│       ├── __init__.py            # Plugin config + logging
│       ├── admin.py               # Django admin (hidden)
│       ├── api.py                 # 24 tools + AI integration
│       ├── fields.py              # EncryptedCharField (Fernet)
│       ├── models.py              # UserAIConfig + ChatMessage
│       ├── navigation.py          # NetBox menu items
│       ├── skills_prompt.py       # AI system prompts
│       ├── urls.py                # URL routes
│       ├── views.py               # Settings + chat pages
│       ├── migrations/
│       │   ├── 0001_initial.py
│       │   └── 0002_chatmessage.py
│       └── templates/netbox_chat/
│           ├── ai_settings.html   # Settings page
│           └── chat.html          # Chat interface
│
├── 🧪 TESTS
│   └── tests/
│       ├── conftest.py            # Fixtures & mocks
│       ├── test_collectors.py     # Device collector tests
│       ├── test_sync.py           # Sync logic tests
│       ├── test_netbox.py         # NetBox API tests
│       └── ...                    # 288 total tests
│
├── 📚 DOCUMENTATION
│   └── docs/
│       ├── sync-guide.md
│       ├── device-support.md
│       ├── api-reference.md
│       ├── troubleshooting.md
│       └── development.md
│
├── ⚙️ CONFIGURATION
│   ├── .env.example               # Template (no secrets)
│   ├── requirements.txt           # Production dependencies
│   ├── requirements-dev.txt       # Dev/test dependencies
│   └── .gitignore                 # Secrets & artifacts excluded
│
└── 📄 META
    ├── README.md                  # This file
    ├── LICENSE                    # MIT License
    └── netbox-mcp/                # MCP server (separate component)
```

---

## ⚙️ Configuration Reference

### Core Settings

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `NETBOX_URL` | ✅ | — | NetBox API endpoint |
| `NETBOX_TOKEN` | ✅ | — | NetBox API token |
| `NETBOX_VERIFY_TLS` | ❌ | `true` | Set `false` for self-signed certs |

### Device Credentials

| Variable | Protocol | Devices |
|----------|----------|---------|
| `REDFISH_USER/PASS` | Redfish | HPE ProLiant servers |
| `STORAGE_USER/PASS` | XML API | HPE MSA storage |
| `SWITCH_USER/PASS` | SSH | Brocade SAN switches |
| `CISCO_USER/PASS` | SSH | Cisco Catalyst switches |
| `FORTIGATE_USER/PASS` | REST/SSH | FortiGate firewalls |
| `RUCKUS_USER/PASS` | SSH | Ruckus ZoneDirector |
| `UNIFI_USER/PASS` | REST | UniFi consoles |
| `HIKVISION_USER/PASS` | ISAPI | Hikvision NVRs |
| `DAHUA_USER/PASS` | CGI | Dahua NVRs |
| `UNV_USER/PASS` | LAPI | Uniview NVRs |

### Scan Ranges (CIDR)

| Variable | Example |
|----------|---------|
| `BMC_RANGES` | `10.0.1.0/24,10.0.2.0/24` |
| `STORAGE_RANGES` | `10.0.10.0/24` |
| `SAN_RANGES` | `10.0.20.0/24` |
| `CISCO_RANGES` | `10.0.30.0/24` |
| `FORTIGATE_RANGES` | `10.0.40.0/24` |
| `RUCKUS_RANGES` | `10.0.50.0/24` |
| `UNIFI_RANGES` | `10.0.60.0/24` |
| `HIKVISION_RANGES` | `10.0.70.0/24` |
| `DAHUA_RANGES` | `10.0.80.0/24` |
| `UNV_RANGES` | `10.0.90.0/24` |

### ManageEngine

| Variable | Description |
|----------|-------------|
| `AE_URL` | AssetExplorer URL (e.g., `https://me.example.com`) |
| `AE_API_KEY` | Technician API key |

---

## 🚀 Running & Scheduling

### Manual Runs

```bash
# Live discovery only
python sync_all_to_netbox.py

# ManageEngine sync only
python sync_assetexplorer.py

# Single device sync
python sync_single_device.py --ip 10.0.1.10

# Wipe all devices (careful!)
python wipe_all_devices.py --confirm
```

### Automated Daily Pipeline

```bash
# Make executable
chmod +x run_daily_sync.sh

# Run pipeline
./run_daily_sync.sh
```

**Cron schedule:**
```cron
# Daily at midnight
0 0 * * * /path/to/netbox-sync/run_daily_sync.sh

# Log rotation (keep 30 days)
0 1 * * * find /path/to/netbox-sync/logs -name "*.log" -mtime +30 -delete
```

---

## 🤝 Contributing

We welcome contributions! Please follow these steps:

1. **Fork** the repository
2. **Create** a feature branch (`git checkout -b feature/amazing-feature`)
3. **Add tests** for new functionality
4. **Ensure** all tests pass (`pytest tests/`)
5. **Commit** with clear messages (`git commit -m 'feat: add amazing feature'`)
6. **Push** to your branch (`git push origin feature/amazing-feature`)
7. **Open** a Pull Request

### Development Setup

```bash
# Clone with submodules
git clone --recursive https://github.com/sinazebarjadi/netbox-sync.git

# Install dev dependencies
pip install -r requirements-dev.txt

# Install pre-commit hooks
pre-commit install

# Run linter
flake8 netbox_sync/ tests/

# Run type checker
mypy netbox_sync/
```

---

## 📄 License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

```
MIT License

Copyright (c) 2026 Sina Zebarjadi

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 🙏 Acknowledgments

- [NetBox](https://github.com/netbox-community/netbox) — The amazing network source of truth
- [ManageEngine](https://www.manageengine.com/products/asset-explorer/) — Asset management platform
- All device vendors for their API documentation

---

<div align="center">

**Made with ❤️ for network engineers**

[⭐ Star this repo](https://github.com/sinazebarjadi/netbox-sync) · [🐛 Report Bug](https://github.com/sinazebarjadi/netbox-sync/issues) · [💡 Request Feature](https://github.com/sinazebarjadi/netbox-sync/issues)

</div>
