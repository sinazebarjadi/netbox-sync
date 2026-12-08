<div align="center">

# 🛰️ NetBox Infrastructure Toolkit

**A complete toolkit for network infrastructure management — automated discovery, AI-powered chat, and seamless synchronization.**

[![Python](https://img.shields.io/badge/python-3.10%2B-blue?logo=python&logoColor=white)](https://python.org)
[![NetBox](https://img.shields.io/badge/netbox-4.x-blueviolet?logo=netbox)](https://netbox.dev)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

</div>

---

## 📦 What's Inside

<table>
<tr>
<td width="50%">

### 🔄 NetBox Infrastructure Sync
Automated discovery & reconciliation engine

- **10+ device families** — Servers, Storage, SAN/LAN switches, Firewalls, Wireless, NVRs, Cameras
- **Component-level inventory** — CPUs, RAM, disks, PSUs, NICs, SFPs, FC ports
- **ManageEngine integration** — Asset tag enrichment & offline stock import
- **Topology-aware** — CDP/LLDP cables, broadcast-domain VLANs
- **316 tests** — Fully offline with real device fixtures

</td>
<td width="50%">

### 🤖 NetBox AI Chat Plugin
AI-powered assistant inside NetBox UI

- **24 NetBox tools** — Devices, racks, IPs, VLANs, cables, power
- **Per-user API keys** — Encrypted storage, admin can't see others'
- **Persian + English** — Full RTL/LTR support
- **Permission-aware** — Respects NetBox user permissions
- **Chat history** — Persistent with clear option

</td>
</tr>
</table>

---

## 🚀 Quick Start

### Option 1: Infrastructure Sync

```bash
# 1. Setup
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# 2. Configure
cp .env.example .env
# Edit .env with your NetBox URL, tokens, and scan ranges

# 3. Run
python sync_all_to_netbox.py
```

### Option 2: AI Chat Plugin

```bash
# 1. Copy plugin
cp -r netbox_chat /opt/netbox/netbox/netbox/plugins/

# 2. Enable in configuration.py
PLUGINS = ['netbox_chat']

# 3. Migrate & restart
/opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py migrate
sudo systemctl restart netbox
```

---

## 📚 Documentation

| Document | Description |
|----------|-------------|
| [Sync Guide](docs/sync-guide.md) | Complete sync configuration |
| [AI Chat Guide](docs/ai-chat-guide.md) | Plugin setup & usage |
| [API Reference](docs/api-reference.md) | Available tools & endpoints |
| [Safety Guarantees](#️-safety-guarantees) | What the sync will never do |

---

## 🏗️ Architecture

```mermaid
flowchart TB
    subgraph Discovery["🔍 Live Discovery"]
        A[IP Ranges] --> B[Device APIs/SSH]
        B --> C[Interfaces, VLANs, Cables]
        C --> D[(NetBox)]
    end

    subgraph Enrichment["🏢 ManageEngine"]
        E[AssetExplorer API] --> F{Match by Serial?}
        F -->|Yes| G[Enrich Asset Tag]
        F -->|No| H[Create Offline Device]
        G --> D
        H --> D
    end

    subgraph AI["🤖 AI Chat"]
        I[User Question] --> J{AI Model}
        J --> K[NetBox ORM Query]
        K --> L[Permission Check]
        L --> M[Formatted Response]
    end

    D -.->|Data Source| AI
```

---

## 🔒 Safety Guarantees

| Rule | Description |
|------|-------------|
| **Never deletes devices** | Offline devices marked `offline`/`inventory`, never removed |
| **Never overwrites ME data** | AssetExplorer never touches live automation data |
| **Idempotent** | Repeated runs = zero unnecessary writes |
| **Permission-aware** | AI chat respects your NetBox permissions |
| **Encrypted secrets** | API keys stored with Fernet encryption |

---

## 🧪 Testing

```bash
pip install -r requirements-dev.txt
python -m pytest tests/ -v
```

**288 tests** — All offline, using fixtures from real devices.

---

## 📁 Project Layout

```
netbox-sync/
├── 🔄 sync_all_to_netbox.py      # Live discovery entry point
├── 🔄 sync_assetexplorer.py      # ManageEngine sync
├── 🤖 netbox_chat/               # AI Chat plugin
│   ├── api.py                    # 24 NetBox tools + AI integration
│   ├── models.py                 # Encrypted keys + chat history
│   ├── skills_prompt.py          # AI system prompts
│   └── templates/                # Chat UI
├── 📊 netbox_sync/               # Core sync library
│   ├── collectors/               # Device-specific scanners
│   └── ...
└── 🧪 tests/                     # 288 offline tests
```

---

## 🌐 Language Support

<div dir="rtl">

### مستندات فارسی

این پروژه شامل دو بخش اصلی است:

| بخش | توضیح |
|-----|-------|
| **همگام‌سازی زیرساخت** | اسکن خودکار شبکه و به‌روزرسانی NetBox |
| **چت هوش مصنوعی** | دستیار AI داخل رابط کاربری NetBox |

#### شروع سریع چت AI:
1. افزونه را در `plugins/` کپی کنید
2. `PLUGINS = ['netbox_chat']` را به `configuration.py` اضافه کنید
3. مهاجرت را اجرا و NetBox را ری‌استارت کنید
4. در منوی **AI Chat → AI Settings** کلید API خود را وارد کنید

</div>

---

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Add tests for new functionality
4. Submit a pull request

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.

---

<div align="center">

**Made with ❤️ for network engineers**

[Report Bug](https://github.com/sinazebarjadi/netbox-sync/issues) · [Request Feature](https://github.com/sinazebarjadi/netbox-sync/issues)

</div>
