<div align="center">

# 🤖 NetBox AI Chat Plugin

**AI-powered chat interface for querying network infrastructure directly inside NetBox.**

[![NetBox](https://img.shields.io/badge/netbox-4.x-blueviolet)](https://netbox.dev)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://python.org)
[![License](https://img.shields.io/badge/license-MIT-green)](../LICENSE)

</div>

---

## ✨ Features

| Feature | Description |
|---------|-------------|
| 💬 **Chat UI** | Beautiful chat interface inside NetBox |
| 🔐 **Encrypted Keys** | Per-user API key storage with Fernet encryption |
| 🛠️ **24 Tools** | Devices, racks, IPs, VLANs, cables, power, and more |
| 🌐 **Bilingual** | Persian (RTL) + English (LTR) support |
| 🔒 **Permission-Aware** | Respects NetBox user permissions via `restrict()` |
| 📝 **History** | Persistent chat history with clear option |
| 🎨 **Theme-Aware** | Works with light and dark NetBox themes |

---

## 🚀 Installation

### 1. Copy Plugin

```bash
cp -r netbox_chat /opt/netbox/netbox/netbox/plugins/
```

### 2. Enable Plugin

Edit `/opt/netbox/netbox/netbox/configuration.py`:

```python
PLUGINS = ['netbox_chat']
```

### 3. Run Migrations

```bash
cd /opt/netbox/netbox
/opt/netbox/venv/bin/python manage.py migrate
```

### 4. Restart NetBox

```bash
sudo systemctl restart netbox
```

---

## ⚙️ Configuration

### User Setup (One-Time)

1. Go to **AI Chat → AI Settings**
2. Enter your AI API key (e.g., `sk-...`)
3. Select model (default: `aion/auto`)
4. Click **Save**
5. Click **Test Connection** — should show ✅ green

### Admin Notes

- API keys are **encrypted** in the database
- **No admin** can view user API keys
- Each user sees only their own chat history

---

## 💡 Usage

### Example Queries

| Persian | English |
|---------|---------|
| `SRV-01 چیه؟` | `What is SRV-01?` |
| `41510112 رو پیدا کن` | `Find device 41510112` |
| `لیست rackها` | `List all racks` |
| `rack R16 چی داره؟` | `What's in rack R16?` |
| `IP آزاد تو 10.0.1.0/24` | `Find free IPs in 10.0.1.0/24` |
| `همه اطلاعات SW-01` | `Tell me everything about SW-01` |
| `VLAN 100 چیه؟` | `Show VLAN 100` |
| `کابل‌های SW-01` | `Show cables for SW-01` |

### Quick Actions

Pre-built buttons for common queries:
- 🖥️ Show Devices
- 🗄️ List Racks  
- 🔍 Find Free IPs
- 🏷️ Show VLANs
- 🏢 List Sites

---

## 🛠️ Available Tools

<details>
<summary><b>Click to expand all 24 tools</b></summary>

| Tool | Description |
|------|-------------|
| `netbox_get_device` | Quick device lookup by name/serial/asset tag/IP |
| `netbox_search_devices` | Search devices with filters |
| `netbox_device_full` | Complete device info (interfaces, cables, power) |
| `netbox_list_racks` | List all racks |
| `netbox_rack_inventory` | Devices in a specific rack |
| `netbox_rack_full` | Complete rack info (devices, power, cables) |
| `netbox_find_free_ips` | Available IPs in a prefix |
| `netbox_list_vlans` | List VLANs |
| `netbox_vlan_lookup` | VLAN details + prefixes |
| `netbox_list_sites` | List sites |
| `netbox_site_full` | Complete site info |
| `netbox_ip_lookup` | IP → device/interface mapping |
| `netbox_ip_full` | Complete IP context (prefix, VLAN, VRF) |
| `netbox_prefix_full` | Complete prefix info |
| `netbox_device_neighbors` | Connected devices via cables |
| `netbox_interface_details` | Device interfaces + IPs |
| `netbox_device_by_role` | Devices filtered by role |
| `netbox_list_cables` | Cable inventory |
| `netbox_trace_cable` | Trace cable path |
| `netbox_device_power` | Device power draw |
| `netbox_vrf_list` | List VRFs |
| `netbox_ipam_prefixes` | IPAM prefix list |
| `netbox_cable_inventory` | Cable queries |
| `netbox_power_check` | Power capacity checks |

</details>

---

## 🎨 UI Preview

```
┌─────────────────────────────────────────┐
│  🤖 NetBox AI Chat          [aion/auto] │
├─────────────────────────────────────────┤
│                                         │
│  ┌─────────────────────────────────┐    │
│  │ سلام! من دستیار هوش مصنوعی     │    │
│  │ NetBox هستم.                   │    │
│  │                                 │    │
│  │ Hello! I'm the NetBox AI        │    │
│  │ assistant.                      │    │
│  └─────────────────────────────────┘    │
│                                         │
│              ┌─────────────────────┐    │
│              │ rack R16 چی داره؟   │ 👤 │
│              └─────────────────────┘    │
│                                         │
│  ┌─────────────────────────────────┐    │
│  │ 📊 Rack R16 Inventory:          │    │
│  │                                 │    │
│  │ | U | Device    | Type   |     │    │
│  │ |---|-----------|--------|     │    │
│  │ |42 | sw-core-01| C9300  |     │    │
│  │                                 │    │
│  │ Total: 5 devices                │    │
│  └─────────────────────────────────┘    │
│                                         │
├─────────────────────────────────────────┤
│  📝 5 messages in history    [🗑️ Clear] │
│  ┌─────────────────────────────────┐    │
│  │ Type your question...      [➤] │    │
│  └─────────────────────────────────┘    │
└─────────────────────────────────────────┘
```

---

## 🔧 Troubleshooting

| Issue | Solution |
|-------|----------|
| "API key not configured" | Go to AI Settings and save your key |
| Test Connection ❌ | Check API key or network connectivity |
| Empty response | Ask again or click Clear History |
| Page not loading | Press `Ctrl+Shift+R` |
| Persian text wrong direction | Should auto-detect; report if broken |

---

## 📁 File Structure

```
netbox_chat/
├── __init__.py              # Plugin config + logging setup
├── admin.py                 # Django admin (hidden for security)
├── api.py                   # 24 tools + AI integration
├── fields.py                # EncryptedCharField (Fernet)
├── models.py                # UserAIConfig + ChatMessage
├── navigation.py            # NetBox menu items
├── skills_prompt.py         # AI system prompts
├── urls.py                  # URL routes
├── views.py                 # Settings + chat pages
├── migrations/
│   ├── 0001_initial.py
│   └── 0002_chatmessage.py
└── templates/netbox_chat/
    ├── ai_settings.html     # Settings page
    └── chat.html            # Chat interface
```

---

## 🔐 Security

- **Encryption**: API keys encrypted with Fernet (AES-128)
- **Key derivation**: PBKDF2 from Django `SECRET_KEY`
- **Permission-aware**: All queries use `Model.objects.restrict(user, 'view')`
- **No data leakage**: Admin cannot see user API keys or chat history

---

## 📄 License

MIT License — see [LICENSE](../LICENSE) for details.

---

<div align="center">

**Part of [NetBox Infrastructure Toolkit](https://github.com/sinazebarjadi/netbox-sync)**

</div>
