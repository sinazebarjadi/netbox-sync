from django.http import JsonResponse, StreamingHttpResponse
from django.views.decorators.http import require_http_methods
from django.contrib.auth.decorators import login_required
from django.views.decorators.csrf import csrf_exempt
import json
import logging
import re
import time
import requests

from .models import UserAIConfig
from .skills_prompt import get_system_prompt
from .utils import (StreamAccumulator, parse_sse_line, parse_tool_arguments,
                    interface_name_variants, decode_stream_line,
                    _declared_charset, repair_mojibake)
from .fastpath import is_lookup_token, format_device_card, permission_message

logger = logging.getLogger('netbox_chat')

# Keep context small so each AI round stays fast.
_HISTORY_LIMIT = 10
_HISTORY_CONTENT_MAX = 1200
_MAX_TOOL_ROUNDS = 5
# Reuse one HTTP connection pool for the provider instead of a new TLS
# handshake on every round.
_HTTP = requests.Session()
# A message that is only an identifier (serial, asset tag, IP, host name).
_BARE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/\-]{2,63}$")


def _snapp_headers(api_key):
    return {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }


SNAPP_BASE_URL = "https://ai.snapp.tech/v1"


# Tool definitions for Snapp AI
NETBOX_TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "netbox_get_device",
            "description": "Get full details of a device by name, serial, asset tag, inventory-item/module serial, or IP",
            "parameters": {
                "type": "object",
                "properties": {
                    "identifier": {
                        "type": "string",
                        "description": "Device name, serial number, asset tag, component serial, or IP address"
                    }
                },
                "required": ["identifier"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "netbox_search_devices",
            "description": ("Search devices by name, serial, asset tag, model substring, "
                            "or inventory-item/module serial; optional site/role filters"),
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "site": {"type": "string", "description": "Optional site name filter"},
                    "role": {"type": "string", "description": "Optional role slug/name filter"},
                    "limit": {"type": "integer", "default": 10}
                },
                "required": ["query"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "netbox_list_racks",
            "description": "List all racks, optionally filtered by site",
            "parameters": {
                "type": "object",
                "properties": {
                    "site": {"type": "string", "description": "Site name filter"}
                }
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "netbox_rack_inventory",
            "description": "Get all devices in a specific rack",
            "parameters": {
                "type": "object",
                "properties": {
                    "rack": {"type": "string", "description": "Rack name"}
                },
                "required": ["rack"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "netbox_find_free_ips",
            "description": "Find available IP addresses in a prefix",
            "parameters": {
                "type": "object",
                "properties": {
                    "prefix": {"type": "string", "description": "Prefix like 10.0.1.0/24"},
                    "count": {"type": "integer", "default": 5}
                },
                "required": ["prefix"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "netbox_list_vlans",
            "description": "List all VLANs or filter by site/group",
            "parameters": {
                "type": "object",
                "properties": {
                    "site": {"type": "string"},
                    "group": {"type": "string"}
                }
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "netbox_list_sites",
            "description": "List all sites in NetBox",
            "parameters": {
                "type": "object",
                "properties": {}
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "netbox_ip_lookup",
            "description": "Look up an IP address and find its device, interface, prefix",
            "parameters": {
                "type": "object",
                "properties": {
                    "ip": {"type": "string", "description": "IP address"}
                },
                "required": ["ip"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "netbox_vlan_lookup",
            "description": "Look up VLAN by ID or name",
            "parameters": {
                "type": "object",
                "properties": {
                    "vlan": {"type": "string", "description": "VLAN ID or name"}
                },
                "required": ["vlan"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "netbox_device_neighbors",
            "description": "Show directly connected devices via cables",
            "parameters": {
                "type": "object",
                "properties": {
                    "device": {"type": "string", "description": "Device name"}
                },
                "required": ["device"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "netbox_interface_details",
            "description": "Show all interfaces of a device with IPs",
            "parameters": {
                "type": "object",
                "properties": {
                    "device": {"type": "string", "description": "Device name"}
                },
                "required": ["device"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "netbox_prefix_full",
            "description": "Get complete prefix context including VLAN, VRF, available IPs",
            "parameters": {
                "type": "object",
                "properties": {
                    "prefix": {"type": "string", "description": "Prefix like 10.0.1.0/24"}
                },
                "required": ["prefix"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "netbox_site_full",
            "description": "Get site summary: status, racks, device counts by role, and prefixes",
            "parameters": {
                "type": "object",
                "properties": {
                    "site": {"type": "string", "description": "Site name"}
                },
                "required": ["site"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "netbox_device_by_role",
            "description": ("List devices filtered by role (slug or name) and/or site; "
                            "omit role to list every device at a site"),
            "parameters": {
                "type": "object",
                "properties": {
                    "role": {"type": "string", "description": "Role slug or name like server, switch, camera, access-point (optional if site or rack is given)"},
                    "site": {"type": "string", "description": "Optional site filter"},
                    "rack": {"type": "string", "description": "Optional rack name filter"}
                }
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "netbox_device_full",
            "description": "Get complete device context in one call: identity, interfaces, cables, and power",
            "parameters": {
                "type": "object",
                "properties": {
                    "identifier": {"type": "string", "description": "Device name, serial, asset tag, component serial, or IP"}
                },
                "required": ["identifier"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "netbox_rack_full",
            "description": "Get complete rack context in one call: devices and power feeds",
            "parameters": {
                "type": "object",
                "properties": {
                    "rack": {"type": "string", "description": "Rack name"},
                    "site": {"type": "string", "description": "Site name to disambiguate racks with the same name"}
                },
                "required": ["rack"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "netbox_ip_full",
            "description": "Get complete IP context in one call: device, interface, prefix, VLAN, and VRF",
            "parameters": {
                "type": "object",
                "properties": {
                    "ip": {"type": "string", "description": "IP address like 10.0.1.5"}
                },
                "required": ["ip"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "netbox_list_cables",
            "description": "List cables, optionally filtered by rack, device, or site",
            "parameters": {
                "type": "object",
                "properties": {
                    "rack": {"type": "string"},
                    "device": {"type": "string"},
                    "site": {"type": "string"},
                    "limit": {"type": "integer", "default": 50}
                }
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "netbox_trace_cable",
            "description": "Trace the cable from a device interface to the connected remote device/interface (short or long interface names accepted)",
            "parameters": {
                "type": "object",
                "properties": {
                    "device": {"type": "string"},
                    "interface": {"type": "string"}
                },
                "required": ["device", "interface"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "netbox_device_power",
            "description": "Get power draw of a device (PSUs, allocated/max watts)",
            "parameters": {
                "type": "object",
                "properties": {
                    "device": {"type": "string"}
                },
                "required": ["device"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "netbox_vrf_list",
            "description": "List VRFs (Virtual Routing and Forwarding instances)",
            "parameters": {
                "type": "object",
                "properties": {}
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "netbox_ipam_prefixes",
            "description": "List IPAM prefixes, optionally filtered by site, VRF, or VLAN",
            "parameters": {
                "type": "object",
                "properties": {
                    "site": {"type": "string"},
                    "vrf": {"type": "string"},
                    "vlan": {"type": "integer"},
                    "limit": {"type": "integer", "default": 50}
                }
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "netbox_list_vms",
            "description": "List virtual machines, optionally filtered by site, cluster, or status",
            "parameters": {
                "type": "object",
                "properties": {
                    "site": {"type": "string", "description": "Site name filter"},
                    "cluster": {"type": "string", "description": "Cluster name filter"},
                    "status": {"type": "string", "description": "Status filter (active/offline)"},
                    "limit": {"type": "integer", "default": 10}
                }
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "netbox_get_vm",
            "description": "Get full details of a virtual machine by name: compute, platform, IPs, disks, vCenter info",
            "parameters": {
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "VM name"}
                },
                "required": ["name"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "netbox_vm_full",
            "description": "Get complete VM context: compute, platform, interfaces with IPs, disks, and all vCenter custom fields in one call",
            "parameters": {
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "VM name"}
                },
                "required": ["name"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "netbox_list_clusters",
            "description": "List virtualization clusters with VM counts, optionally filtered by site",
            "parameters": {
                "type": "object",
                "properties": {
                    "site": {"type": "string", "description": "Site name filter"}
                }
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "netbox_search_vms",
            "description": "Search virtual machines by name, platform, comments, or IP substring",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "limit": {"type": "integer", "default": 10}
                },
                "required": ["query"]
            }
        }
    },
]


class NetBoxChatAPI:
    """Handle chat API interactions with Snapp AI."""

    def __init__(self, user):
        self.user = user
        self.config = user.ai_config
        self.base_url = SNAPP_BASE_URL

    def get_tools(self):
        return NETBOX_TOOLS

    # ------------------------------------------------------------------
    # NetBox ORM helpers (permission-aware via .restrict())
    # ------------------------------------------------------------------
    def _qs(self, model):
        """Return a queryset restricted to the user's object permissions."""
        return model.objects.restrict(self.user, 'view')

    @staticmethod
    def _denied(result, *stems):
        """Attach permission-denied stems to a tool result (deduplicated)."""
        if not isinstance(result, dict):
            return result
        current = list(result.get("permission_denied") or [])
        for stem in stems:
            if stem and stem not in current:
                current.append(stem)
        if current:
            result["permission_denied"] = current
        return result

    def _hidden(self, model, **filters):
        """True when matching data exists but the current user may not view it."""
        try:
            if not model.objects.filter(**filters).exists():
                return False
            return not self._qs(model).filter(**filters).exists()
        except Exception:
            return False

    @staticmethod
    def _brief(obj, fields):
        return {f: str(getattr(obj, f, '') or '') for f in fields}

    @staticmethod
    def _json_safe(value):
        """Convert Decimal and other non-serializable types to JSON-safe."""
        from decimal import Decimal
        if isinstance(value, Decimal):
            return float(value)
        if hasattr(value, 'isoformat'):  # datetime, date
            return value.isoformat()
        return str(value)

    def execute_tool(self, tool_name, arguments):
        """Execute a NetBox tool using Django ORM with user permissions."""
        handler = getattr(self, f"_tool_{tool_name}", None)
        if handler is None:
            return {"error": f"Unknown tool: {tool_name}"}
        try:
            result = handler(**arguments)
            # Ensure all values are JSON-serializable
            return json.loads(json.dumps(result, default=self._json_safe))
        except Exception as e:
            return {"error": f"{type(e).__name__}: {e}"}

    def _component_matches(self, query, limit=8):
        """Find devices via inventory-item/module serial, asset tag, or name.

        Component serials (disks, NICs, modules) live on InventoryItem/Module,
        not on Device, so a device-only search misses them.
        """
        from dcim.models import InventoryItem, Module
        from django.db.models import Q
        q = (query or "").strip()
        if len(q) < 3:
            return []
        out, seen = [], set()

        def _add(obj, kind):
            dev = getattr(obj, "device", None)
            if dev is None or dev.pk in seen:
                return
            seen.add(dev.pk)
            comp = getattr(obj, "name", None) or str(getattr(obj, "module_type", None) or "")
            out.append({
                "device": dev.name,
                "site": str(dev.site) if dev.site else None,
                "component_type": kind,
                "component": comp[:120],
                "serial": getattr(obj, "serial", None),
            })

        try:
            items = self._qs(InventoryItem).filter(
                Q(serial__icontains=q) | Q(asset_tag__icontains=q) |
                Q(name__icontains=q)
            ).select_related("device", "device__site")[:limit]
            for it in items:
                _add(it, "inventory_item")
        except Exception as e:
            logger.debug(f"inventory component search failed: {e}")
        try:
            mods = self._qs(Module).filter(
                Q(serial__icontains=q) | Q(asset_tag__icontains=q)
            ).select_related("device", "device__site")[:limit]
            for mod in mods:
                _add(mod, "module")
        except Exception as e:
            logger.debug(f"module component search failed: {e}")
        return out

    def _devices_for_components(self, matches, limit=10):
        from dcim.models import Device
        names = []
        for m in matches:
            if m["device"] not in names:
                names.append(m["device"])
        if not names:
            return []
        return list(self._qs(Device).select_related("site", "role", "device_type")
                    .filter(name__in=names)[:limit])

    def _tool_netbox_get_device(self, identifier, **kw):
        from dcim.models import Device
        qs = self._qs(Device).select_related('site', 'role', 'device_type', 'device_type__manufacturer')
        device = qs.filter(name__iexact=identifier).first() \
            or qs.filter(serial__iexact=identifier).first() \
            or qs.filter(asset_tag__iexact=identifier).first() \
            or qs.filter(name__icontains=identifier).first() \
            or qs.filter(serial__icontains=identifier).first() \
            or qs.filter(asset_tag__icontains=identifier).first()
        if not device:
            from ipam.models import IPAddress
            ip = self._qs(IPAddress).filter(address__istartswith=identifier).select_related(
                'assigned_object_type').first()
            if ip and ip.assigned_object:
                device = getattr(ip.assigned_object, 'device', None)
        if not device:
            component_matches = self._component_matches(identifier)
            for d in self._devices_for_components(component_matches):
                device = d
                break
        if not device:
            from dcim.models import Device as DevModel, InventoryItem
            denied = []
            if (self._hidden(DevModel, name__icontains=identifier) or
                    self._hidden(DevModel, serial__icontains=identifier) or
                    self._hidden(DevModel, asset_tag__icontains=identifier) or
                    self._hidden(DevModel, serial__iexact=identifier)):
                denied.append("dcim.device")
            if self._hidden(InventoryItem, serial__icontains=identifier):
                denied.append("dcim.inventoryitem")
            if self._hidden(IPAddress, address__istartswith=identifier):
                denied.append("ipam.ipaddress")
            result = {"error": f"Device not found: {identifier}"}
            return self._denied(result, *denied) if denied else result
        result = self._device_card(device)
        if component_matches:
            result["component_matches"] = component_matches
        return result

    def _tool_netbox_search_devices(self, query, limit=10, site=None, role=None, **kw):
        from dcim.models import Device
        from django.db.models import Q
        try:
            limit = max(1, min(int(limit or 10), 100))
        except Exception:
            limit = 10
        qs = self._qs(Device).select_related('site', 'role', 'device_type')
        qs = qs.filter(
            Q(name__icontains=query) | Q(serial__icontains=query) |
            Q(asset_tag__icontains=query) |
            Q(device_type__model__icontains=query)
        )
        if site:
            qs = qs.filter(site__name__icontains=site)
        if role:
            qs = qs.filter(Q(role__slug__iexact=role) | Q(role__name__iexact=role))
        total = qs.count()
        devices = list(qs[:limit])
        component_matches = []
        if total == 0:
            component_matches = self._component_matches(query)
            extra = self._devices_for_components(component_matches, limit=limit)
            listed = {d.pk for d in devices}
            devices.extend(d for d in extra if d.pk not in listed)
        result = {
            "count": total if total else len(devices),
            "showing": len(devices),
            "devices": [
                {"name": d.name, "site": str(d.site), "role": str(d.role) if d.role else None,
                 "type": str(d.device_type), "serial": d.serial, "asset_tag": d.asset_tag,
                 "status": d.get_status_display()}
                for d in devices
            ],
        }
        if total == 0 and not devices:
            from dcim.models import Device as DevModel, InventoryItem
            denied = []
            if (self._hidden(DevModel, name__icontains=query) or
                    self._hidden(DevModel, serial__icontains=query) or
                    self._hidden(DevModel, asset_tag__icontains=query)):
                denied.append("dcim.device")
            if self._hidden(InventoryItem, serial__icontains=query):
                denied.append("dcim.inventoryitem")
            if denied:
                return self._denied(result, *denied)
        if component_matches:
            result["component_matches"] = component_matches
        return result

    def _tool_netbox_list_racks(self, site=None, **kw):
        from dcim.models import Rack
        from django.db.models import Count
        qs = self._qs(Rack).select_related('site').annotate(_device_count=Count('devices'))
        if site:
            qs = qs.filter(site__name__icontains=site)
        count = qs.count()
        rows = [
            {"name": r.name, "site": str(r.site), "u_height": r.u_height,
             "devices": getattr(r, '_device_count', None)}
            for r in qs[:100]
        ]
        result = {"count": count, "racks": rows}
        if count == 0 and Rack.objects.exists():
            self._denied(result, "dcim.rack")
        return result

    def _tool_netbox_rack_inventory(self, rack, **kw):
        from dcim.models import Rack, Device
        rack_obj = self._qs(Rack).filter(name__iexact=rack).first() \
            or self._qs(Rack).filter(name__icontains=rack).first()
        if not rack_obj:
            denied = ["dcim.rack"] if self._hidden(Rack, name__iexact=rack) else []
            result = {"error": f"Rack not found: {rack}"}
            return self._denied(result, *denied) if denied else result
        devices = self._qs(Device).filter(rack=rack_obj).select_related(
            'role', 'device_type').order_by('-position')
        return {
            "rack": rack_obj.name, "site": str(rack_obj.site),
            "u_height": rack_obj.u_height, "device_count": devices.count(),
            "devices": [
                {"name": d.name, "position": d.position,
                 "face": (d.get_face_display() if hasattr(d, 'get_face_display') else None) or None,
                 "role": str(d.role) if d.role else None, "type": str(d.device_type),
                 "serial": d.serial, "status": d.get_status_display()}
                for d in devices
            ],
        }

    def _tool_netbox_find_free_ips(self, prefix, count=5, **kw):
        from ipam.models import Prefix, IPAddress
        import netaddr
        pfx = self._qs(Prefix).filter(prefix=prefix).first()
        if not pfx:
            return {"error": f"Prefix not found: {prefix}"}
        used = set(
            str(ip.address.ip)
            for ip in self._qs(IPAddress).filter(address__net_contained_or_equal=str(pfx.prefix))
        )
        free = []
        for ip in pfx.prefix.iter_hosts() if hasattr(pfx.prefix, 'iter_hosts') else netaddr.IPNetwork(str(pfx.prefix)).iter_hosts():
            ip_s = str(ip)
            if ip_s not in used:
                free.append(ip_s)
                if len(free) >= int(count):
                    break
        return {"prefix": str(pfx.prefix), "free_ips": free, "requested": int(count)}

    def _tool_netbox_list_vlans(self, site=None, group=None, **kw):
        from ipam.models import VLAN
        qs = self._qs(VLAN).select_related('site', 'group')
        if site:
            qs = qs.filter(site__name__icontains=site)
        if group:
            qs = qs.filter(group__name__icontains=group)
        count = qs.count()
        rows = [
            {"vid": v.vid, "name": v.name, "site": str(v.site) if v.site else None,
             "group": str(v.group) if v.group else None, "status": v.get_status_display()}
            for v in qs[:200]
        ]
        result = {"count": count, "vlans": rows}
        if count == 0 and VLAN.objects.exists():
            self._denied(result, "ipam.vlan")
        return result

    def _tool_netbox_list_sites(self, **kw):
        from dcim.models import Site
        qs = self._qs(Site)
        count = qs.count()
        rows = [
            {"name": s.name, "slug": s.slug, "status": s.get_status_display(),
             "region": str(s.region) if s.region else None,
             "description": (s.description or '')[:100]}
            for s in qs[:200]
        ]
        result = {"count": count, "sites": rows}
        if count == 0 and Site.objects.exists():
            self._denied(result, "dcim.site")
        return result

    def _tool_netbox_ip_lookup(self, ip, **kw):
        from ipam.models import IPAddress
        addr = ip if '/' in ip else f"{ip}/32"
        obj = self._qs(IPAddress).filter(address=addr).first() \
            or self._qs(IPAddress).filter(address__istartswith=ip).first()
        if not obj:
            denied = []
            if self._hidden(IPAddress, address=addr) or \
                    self._hidden(IPAddress, address__istartswith=ip):
                denied.append("ipam.ipaddress")
            result = {"error": f"IP not found: {ip}"}
            return self._denied(result, *denied) if denied else result
        assigned = obj.assigned_object
        device = getattr(assigned, 'device', None) or getattr(assigned, 'parent_object', None)
        return {
            "address": str(obj.address),
            "dns_name": obj.dns_name,
            "status": obj.get_status_display(),
            "description": (obj.description or '')[:200],
            "vrf": str(obj.vrf) if obj.vrf else None,
            "interface": str(assigned) if assigned else None,
            "device": str(device) if device else None,
        }

    def _tool_netbox_vlan_lookup(self, vlan, **kw):
        from ipam.models import VLAN
        qs = self._qs(VLAN).select_related('site', 'group')
        obj = qs.filter(vid=int(vlan)).first() if str(vlan).isdigit() else qs.filter(name__icontains=vlan).first()
        if not obj:
            filters = ({"vid": int(vlan)} if str(vlan).isdigit()
                       else {"name__icontains": vlan})
            denied = ["ipam.vlan"] if self._hidden(VLAN, **filters) else []
            result = {"error": f"VLAN not found: {vlan}"}
            return self._denied(result, *denied) if denied else result
        from ipam.models import Prefix
        prefixes = self._qs(Prefix).filter(vlan=obj)
        return {
            "vid": obj.vid, "name": obj.name,
            "site": str(obj.site) if obj.site else None,
            "group": str(obj.group) if obj.group else None,
            "status": obj.get_status_display(),
            "description": (obj.description or '')[:200],
            "prefixes": [str(p.prefix) for p in prefixes[:20]],
        }

    def _tool_netbox_device_neighbors(self, device, **kw):
        from dcim.models import Device, Interface
        dev = self._qs(Device).filter(name__iexact=device).first() \
            or self._qs(Device).filter(name__icontains=device).first()
        if not dev:
            return {"error": f"Device not found: {device}"}
        neighbors = []
        seen = set()
        ifaces = self._qs(Interface).filter(device=dev).exclude(
            cable__isnull=True).select_related('cable')[:200]
        for iface in ifaces:
            cable = iface.cable
            for term in cable.terminations.all():
                peer_dev = getattr(term, '_device', None)
                if peer_dev is None:
                    termination = getattr(term, 'termination', None)
                    peer_dev = getattr(termination, 'device', None)
                if not peer_dev or peer_dev.pk == dev.pk:
                    continue
                termination = getattr(term, 'termination', None)
                key = (iface.pk, cable.pk)
                if key in seen:
                    continue
                seen.add(key)
                neighbors.append({
                    "local_interface": iface.name,
                    "remote_device": peer_dev.name,
                    "remote_interface": getattr(termination, 'name', None) or str(termination),
                    "cable": cable.pk,
                    "description": (cable.description or '')[:120],
                })
        return {"device": dev.name, "neighbors": neighbors[:80]}

    def _tool_netbox_interface_details(self, device, **kw):
        from dcim.models import Device, Interface
        from ipam.models import IPAddress
        from django.contrib.contenttypes.models import ContentType
        dev = self._qs(Device).filter(name__iexact=device).first() \
            or self._qs(Device).filter(name__icontains=device).first()
        if not dev:
            return {"error": f"Device not found: {device}"}
        ct = ContentType.objects.get_for_model(Interface)
        qs = self._qs(Interface).filter(device=dev)
        total = qs.count()
        denied = False
        interfaces = []
        for i in qs[:200]:
            ips = [str(ip.address) for ip in self._qs(IPAddress).filter(
                assigned_object_type=ct, assigned_object_id=i.id)]
            try:
                if i.ip_addresses.count() > len(ips):
                    denied = True
            except Exception:
                pass
            interfaces.append(
                {"name": i.name, "type": i.get_type_display() if i.type else None,
                 "enabled": i.enabled, "description": (i.description or '')[:100],
                 "ips": ips})
        result = {"device": dev.name, "interface_count": total,
                  "interfaces": interfaces}
        if denied:
            self._denied(result, "ipam.ipaddress")
        return result

    def _tool_netbox_prefix_full(self, prefix, **kw):
        from ipam.models import Prefix, IPAddress
        pfx = self._qs(Prefix).filter(prefix=prefix).first()
        if not pfx:
            denied = ["ipam.prefix"] if self._hidden(Prefix, prefix=prefix) else []
            result = {"error": f"Prefix not found: {prefix}"}
            return self._denied(result, *denied) if denied else result
        ips = self._qs(IPAddress).filter(address__net_contained_or_equal=str(pfx.prefix))
        return {
            "prefix": str(pfx.prefix),
            "vlan": str(pfx.vlan) if getattr(pfx, 'vlan', None) else None,
            "vrf": str(pfx.vrf) if pfx.vrf else None,
            "site": self._prefix_site_name(pfx),
            "status": pfx.get_status_display(),
            "description": (pfx.description or '')[:200],
            "used_ips": ips.count(),
            "sample_ips": [str(i.address) for i in ips[:20]],
        }

    def _prefix_site_name(self, prefix):
        """Site name for a Prefix across NetBox versions (4.4 uses scope/_site)."""
        site = getattr(prefix, '_site', None)
        if site is not None:
            return str(site)
        scope = getattr(prefix, 'scope', None)
        if scope is not None and not hasattr(scope, 'all'):
            return str(scope)
        return None

    def _prefix_qs_for_site(self, site_obj):
        from ipam.models import Prefix
        qs = self._qs(Prefix)
        for lookup in ('_site', 'site'):
            try:
                return qs.filter(**{lookup: site_obj})
            except Exception:
                continue
        return qs.none()

    def _prefix_qs_for_site_name(self, qs, site_name):
        for lookup in ('_site', 'site'):
            try:
                return qs.filter(**{f'{lookup}__name__icontains': site_name})
            except Exception:
                continue
        return qs.none()

    def _tool_netbox_site_full(self, site, **kw):
        from dcim.models import Site, Rack, Device
        from django.db.models import Count
        s = self._qs(Site).filter(name__iexact=site).first() \
            or self._qs(Site).filter(name__icontains=site).first()
        if not s:
            denied = ["dcim.site"] if self._hidden(Site, name__icontains=site) else []
            result = {"error": f"Site not found: {site}"}
            return self._denied(result, *denied) if denied else result
        racks = self._qs(Rack).filter(site=s)
        devices = self._qs(Device).filter(site=s)
        role_rows = (devices.values('role__name')
                     .annotate(c=Count('id')).order_by('-c'))
        pfx_qs = self._prefix_qs_for_site(s)
        return {
            "name": s.name, "slug": s.slug, "status": s.get_status_display(),
            "region": str(s.region) if s.region else None,
            "description": (s.description or '')[:200],
            "rack_count": racks.count(),
            "racks": [r.name for r in racks[:50]],
            "device_count": devices.count(),
            "devices_by_role": [
                {"role": row['role__name'] or "Unknown", "count": row['c']}
                for row in role_rows
            ],
            "prefix_count": pfx_qs.count(),
            "prefixes": [str(p.prefix) for p in pfx_qs[:30]],
        }

    def _tool_netbox_device_by_role(self, role=None, site=None, rack=None, **kw):
        from dcim.models import Device
        from django.db.models import Q
        if not (role or site or rack):
            return {"error": "Provide role and/or site (or rack) to list devices"}
        qs = self._qs(Device).select_related(
            'site', 'role', 'device_type', 'rack', 'primary_ip4')
        if role:
            role_s = str(role).strip()
            qs = qs.filter(Q(role__slug__iexact=role_s) | Q(role__name__iexact=role_s))
        if site:
            qs = qs.filter(site__name__icontains=site)
        if rack:
            qs = qs.filter(rack__name__iexact=rack)
        total = qs.count()
        devices = list(qs[:100])
        result = {
            "count": total,
            "showing": len(devices),
            "devices": [
                {"name": d.name, "site": str(d.site),
                 "role": str(d.role) if d.role else None,
                 "model": str(d.device_type), "serial": d.serial,
                 "rack": str(d.rack) if d.rack else None, "position": d.position,
                 "primary_ip4": str(d.primary_ip4) if d.primary_ip4 else None,
                 "status": d.get_status_display()}
                for d in devices
            ],
        }
        if role and total == 0:
            result["note"] = (f"No devices with role '{role}'"
                              + (f" at site '{site}'" if site else ""))
        return result

    # ------------------------------------------------------------------
    # Composite tools
    # ------------------------------------------------------------------
    def _resolve_device(self, identifier):
        """Find a device by name/serial/asset_tag/IP/component serial. Returns Device or None."""
        from dcim.models import Device
        qs = self._qs(Device).select_related('site', 'role', 'device_type', 'device_type__manufacturer')
        device = qs.filter(name__iexact=identifier).first() \
            or qs.filter(serial__iexact=identifier).first() \
            or qs.filter(asset_tag__iexact=identifier).first() \
            or qs.filter(name__icontains=identifier).first() \
            or qs.filter(serial__icontains=identifier).first() \
            or qs.filter(asset_tag__icontains=identifier).first()
        if not device:
            from ipam.models import IPAddress
            ip = self._qs(IPAddress).filter(address__istartswith=identifier).first()
            if ip and ip.assigned_object:
                device = getattr(ip.assigned_object, 'device', None)
        if not device:
            component_matches = self._component_matches(identifier)
            for d in self._devices_for_components(component_matches):
                device = d
                break
        return device

    def _device_card(self, device):
        return {
            "name": device.name,
            "site": str(device.site),
            "role": str(device.role) if device.role else None,
            "device_type": str(device.device_type),
            "manufacturer": str(device.device_type.manufacturer),
            "serial": device.serial,
            "asset_tag": device.asset_tag,
            "status": device.get_status_display(),
            "position": device.position,
            "rack": str(device.rack) if device.rack else None,
            "primary_ip4": str(device.primary_ip4) if device.primary_ip4 else None,
            "primary_ip6": str(device.primary_ip6) if device.primary_ip6 else None,
            "comments": device.comments[:500] if device.comments else None,
        }

    def _device_interfaces(self, device, limit=150):
        from dcim.models import Interface
        from ipam.models import IPAddress
        from django.contrib.contenttypes.models import ContentType
        ct = ContentType.objects.get_for_model(Interface)
        qs = self._qs(Interface).filter(device=device)
        total = qs.count()
        out, denied = [], False
        for i in qs[:limit]:
            ips = [str(ip.address) for ip in self._qs(IPAddress).filter(
                assigned_object_type=ct, assigned_object_id=i.id)]
            try:
                if i.ip_addresses.count() > len(ips):
                    denied = True
            except Exception:
                pass
            mac = getattr(i, 'mac_address', None)
            out.append({
                "name": i.name,
                "type": i.type,
                "enabled": i.enabled,
                "mac": str(mac) if mac else None,
                "ips": ips,
                "description": (i.description or '')[:100],
            })
        return out, total, denied

    def _cable_end_label(self, term):
        """Human label for one CableTermination: 'Device:iface' or fallback."""
        dev = getattr(term, '_device', None)
        if dev is not None:
            return f"{dev.name}:{getattr(term.termination, 'name', '?') if term.termination else '?'}"
        return str(term.termination) if term.termination else "?"

    def _device_cables(self, device):
        from dcim.models.cables import CableTermination
        terms = self._qs(CableTermination).filter(_device=device).select_related('cable')[:50]
        out = []
        seen = set()
        for t in terms:
            c = t.cable
            if c.pk in seen:
                continue
            seen.add(c.pk)
            ends = [self._cable_end_label(x) for x in c.terminations.all()]
            out.append({
                "id": c.pk,
                "a_end": ends[0] if ends else "?",
                "b_end": ends[1] if len(ends) > 1 else "?",
                "type": c.get_type_display() if c.type else None,
                "status": c.get_status_display(),
                "description": (c.description or '')[:120],
            })
        return out

    def _device_power_ports(self, device):
        from dcim.models import PowerPort
        ports = self._qs(PowerPort).filter(device=device)
        out = []
        for p in ports:
            out.append({
                "name": p.name,
                "allocated_watts": p.allocated_draw,
                "max_watts": p.maximum_draw,
            })
        return out

    def _tool_netbox_device_full(self, identifier, **kw):
        device = self._resolve_device(identifier)
        if not device:
            return {"error": f"Device not found: {identifier}"}
        result = self._device_card(device)
        interfaces, iface_total, ip_denied = self._device_interfaces(device)
        result["interface_count"] = iface_total
        result["interfaces"] = interfaces
        result["cables"] = self._device_cables(device)
        result["power"] = self._device_power_ports(device)
        if ip_denied:
            self._denied(result, "ipam.ipaddress")
        return result

    def _tool_netbox_rack_full(self, rack, site=None, **kw):
        from dcim.models import Rack, PowerFeed
        qs = self._qs(Rack).select_related('site').filter(name__iexact=rack)
        if site:
            qs = qs.filter(site__name__icontains=site)
        r = qs.first() or qs.filter(name__icontains=rack).first()
        if not r:
            denied = ["dcim.rack"] if self._hidden(Rack, name__iexact=rack) else []
            result = {"error": f"Rack not found: {rack}"}
            return self._denied(result, *denied) if denied else result
        devices = self._qs(r.devices.model).filter(rack=r).select_related('role', 'device_type').order_by('-position')
        feeds = self._qs(PowerFeed).filter(rack=r)
        return {
            "name": r.name,
            "site": str(r.site),
            "status": r.get_status_display(),
            "u_height": r.u_height,
            "devices": [
                {"u": d.position, "name": d.name, "type": str(d.device_type),
                 "role": str(d.role) if d.role else None, "status": d.get_status_display()}
                for d in devices
            ],
            "power_feeds": [
                {"name": f.name, "supply": f.get_supply_display(), "voltage": f.voltage,
                 "amperage": f.amperage, "max_utilization": f.max_utilization}
                for f in feeds
            ],
        }

    def _tool_netbox_ip_full(self, ip, **kw):
        from ipam.models import IPAddress, Prefix
        addr = self._qs(IPAddress).filter(address__istartswith=ip).select_related('vrf').first()
        if not addr:
            denied = ["ipam.ipaddress"] if (
                self._hidden(IPAddress, address__istartswith=ip)) else []
            result = {"error": f"IP not found: {ip}"}
            return self._denied(result, *denied) if denied else result
        result = {
            "address": str(addr.address),
            "status": addr.get_status_display(),
            "dns_name": addr.dns_name,
            "description": (addr.description or '')[:200],
            "vrf": str(addr.vrf) if addr.vrf else None,
        }
        assigned = addr.assigned_object
        if assigned is not None:
            device = getattr(assigned, 'device', None)
            vm = getattr(assigned, 'virtual_machine', None)
            result["interface"] = getattr(assigned, 'name', None)
            if device:
                result["device"] = {"name": device.name, "site": str(device.site),
                                    "model": str(device.device_type)}
            elif vm:
                result["virtual_machine"] = {"name": vm.name, "site": str(vm.site) if vm.site else None}
        candidates = list(self._qs(Prefix).filter(
            prefix__net_contains_or_equals=str(addr.address.ip)).select_related('vlan', '_site'))
        if candidates:
            try:
                prefix = max(candidates, key=lambda p: p.prefix.prefixlen)
            except Exception:
                prefix = candidates[0]
            result["prefix"] = str(prefix.prefix)
            result["site"] = self._prefix_site_name(prefix)
            vlan = getattr(prefix, 'vlan', None)
            if vlan:
                result["vlan"] = {"vid": vlan.vid, "name": vlan.name}
        return result

    def _tool_netbox_list_cables(self, rack=None, device=None, site=None, limit=50, **kw):
        from dcim.models.cables import CableTermination
        terms = self._qs(CableTermination).select_related('cable', '_device')
        if device:
            terms = terms.filter(_device__name__icontains=device)
        if rack:
            terms = terms.filter(_device__rack__name__iexact=rack)
        if site:
            terms = terms.filter(_device__site__name__icontains=site)
        out = []
        seen = set()
        for t in terms[:int(limit) * 2]:
            c = t.cable
            if c.pk in seen:
                continue
            seen.add(c.pk)
            ends = [self._cable_end_label(x) for x in c.terminations.all()]
            out.append({
                "id": c.pk,
                "a_end": ends[0] if ends else "?",
                "b_end": ends[1] if len(ends) > 1 else "?",
                "type": c.get_type_display() if c.type else None,
                "status": c.get_status_display(),
                "description": (c.description or '')[:120],
            })
            if len(out) >= int(limit):
                break
        return {"count": len(out), "cables": out}

    def _find_interface(self, device, interface):
        from dcim.models import Interface
        qs = self._qs(Interface).filter(device=device)
        iface = qs.filter(name__iexact=(interface or "").strip()).first()
        if iface:
            return iface
        variants = interface_name_variants(interface)
        if variants:
            iface = qs.filter(name__in=variants).first()
            if iface:
                return iface
        return qs.filter(name__icontains=(interface or "").strip()).first()

    def _tool_netbox_trace_cable(self, device, interface, **kw):
        from dcim.models import Device, Interface, Cable
        dev = self._qs(Device).filter(name__iexact=device).first() \
            or self._qs(Device).filter(name__icontains=device).first()
        if not dev:
            return {"error": f"Device not found: {device}"}
        iface = self._find_interface(dev, interface)
        if not iface:
            return {"error": f"Interface not found: {device}:{interface}"}
        path = iface.trace()
        if not path:
            return {"device": dev.name, "interface": iface.name, "path": [],
                    "remote": None, "note": "No cable connected"}
        hops = []
        remote = None
        for segment in path:
            groups = segment if isinstance(segment, (list, tuple)) else [segment]
            for group in groups:
                items = group if isinstance(group, (list, tuple)) else [group]
                for item in items:
                    if isinstance(item, Cable):
                        hops.append({"cable_id": item.pk,
                                     "status": item.get_status_display(),
                                     "description": (item.description or '')[:120]})
                    elif isinstance(item, Interface):
                        if item.pk == iface.pk:
                            continue
                        peer_dev = getattr(item, 'device', None)
                        remote = {
                            "device": peer_dev.name if peer_dev else None,
                            "interface": item.name,
                            "site": str(peer_dev.site) if getattr(peer_dev, 'site', None) else None,
                        }
                    elif hasattr(item, 'device') and getattr(item, 'device', None) is not None:
                        if getattr(item, 'pk', None) != iface.pk:
                            peer_dev = item.device
                            remote = {"device": peer_dev.name,
                                      "interface": getattr(item, 'name', str(item)),
                                      "site": str(peer_dev.site) if getattr(peer_dev, 'site', None) else None}
        return {"device": dev.name, "interface": iface.name, "path": hops, "remote": remote}

    def _tool_netbox_device_power(self, device, **kw):
        d = self._resolve_device(device)
        if not d:
            return {"error": f"Device not found: {device}"}
        power = self._device_power_ports(d)
        if not power:
            return {"device": d.name, "power": [], "note": "No power information for this device"}
        return {"device": d.name, "rack": str(d.rack) if d.rack else None, "power": power}

    def _tool_netbox_vrf_list(self, **kw):
        from ipam.models import VRF
        vrfs = self._qs(VRF).all()
        return {"count": vrfs.count(), "vrfs": [
            {"name": v.name, "rd": v.rd, "description": (v.description or '')[:100]}
            for v in vrfs
        ]}

    def _tool_netbox_ipam_prefixes(self, site=None, vrf=None, vlan=None, limit=50, **kw):
        from ipam.models import Prefix
        qs = self._qs(Prefix).select_related('vrf', 'vlan', '_site')
        if site:
            qs = self._prefix_qs_for_site_name(qs, site)
        if vrf:
            qs = qs.filter(vrf__name__icontains=vrf)
        if vlan:
            try:
                qs = qs.filter(vlan__vid=int(vlan))
            except (TypeError, ValueError):
                return {"error": f"VLAN must be a number: {vlan}"}
        prefixes = list(qs[:int(limit)])
        return {"count": len(prefixes), "prefixes": [
            {"prefix": str(p.prefix), "site": self._prefix_site_name(p),
             "vrf": str(p.vrf) if p.vrf else None,
             "vlan": p.vlan.vid if p.vlan else None,
             "status": p.get_status_display(),
             "description": (p.description or '')[:100]}
            for p in prefixes
        ]}
    
    # ------------------------------------------------------------------
    # Virtualization (VMs, clusters)
    # ------------------------------------------------------------------
    def _vm_card(self, vm):
        cf = vm.custom_field_data or {}
        return {
            "name": vm.name,
            "status": vm.get_status_display(),
            "site": str(vm.site) if vm.site else None,
            "cluster": str(vm.cluster) if vm.cluster else None,
            "role": str(vm.role) if vm.role else None,
            "platform": str(vm.platform) if vm.platform else None,
            "vcpus": vm.vcpus,
            "memory_mb": vm.memory,
            "disk_gb": vm.disk,
            "primary_ip4": str(vm.primary_ip4) if vm.primary_ip4 else None,
            "vc_hostname": cf.get("vc_hostname"),
            "vc_host": cf.get("vc_host"),
            "vc_environment": cf.get("vc_environment"),
            "vc_owner": cf.get("vc_owner"),
            "vc_datastore": cf.get("vc_datastore"),
            "vc_folder": cf.get("vc_folder"),
            "vc_vcenter": cf.get("vc_vcenter"),
            "comments": vm.comments[:300] if vm.comments else None,
        }

    def _resolve_vm(self, name):
        from virtualization.models import VirtualMachine
        qs = self._qs(VirtualMachine).select_related('site', 'cluster', 'platform', 'role')
        return qs.filter(name__iexact=name).first() \
            or qs.filter(name__icontains=name).first()

    def _tool_netbox_list_vms(self, site=None, cluster=None, status=None, limit=10, **kw):
        from virtualization.models import VirtualMachine
        qs = self._qs(VirtualMachine).select_related('site', 'cluster', 'platform')
        if site:
            qs = qs.filter(site__name__icontains=site)
        if cluster:
            qs = qs.filter(cluster__name__icontains=cluster)
        if status:
            qs = qs.filter(status__iexact=status)
        vms = list(qs[:int(limit)])
        return {"count": qs.count(), "showing": len(vms), "vms": [
            {"name": v.name, "site": str(v.site) if v.site else None,
             "cluster": str(v.cluster) if v.cluster else None,
             "status": v.get_status_display(),
             "vcpus": v.vcpus, "memory_mb": v.memory,
             "primary_ip4": str(v.primary_ip4) if v.primary_ip4 else None,
             "platform": str(v.platform) if v.platform else None}
            for v in vms
        ]}

    def _tool_netbox_get_vm(self, name, **kw):
        vm = self._resolve_vm(name)
        if not vm:
            denied = (["virtualization.virtualmachine"]
                      if self._hidden(VirtualMachine, name__iexact=name) else [])
            result = {"error": f"VM not found: {name}"}
            return self._denied(result, *denied) if denied else result
        return self._vm_card(vm)

    def _tool_netbox_vm_full(self, name, **kw):
        vm = self._resolve_vm(name)
        if not vm:
            denied = (["virtualization.virtualmachine"]
                      if self._hidden(VirtualMachine, name__iexact=name) else [])
            result = {"error": f"VM not found: {name}"}
            return self._denied(result, *denied) if denied else result
        card = self._vm_card(vm)
        from ipam.models import IPAddress
        from django.contrib.contenttypes.models import ContentType
        from virtualization.models import VMInterface
        ct = ContentType.objects.get_for_model(VMInterface)
        denied = False
        ifaces = []
        for it in vm.interfaces.all():
            ips = [str(ip.address) for ip in self._qs(IPAddress).filter(
                assigned_object_type=ct, assigned_object_id=it.id)]
            try:
                if it.ip_addresses.count() > len(ips):
                    denied = True
            except Exception:
                pass
            ifaces.append({
                "name": it.name, "mac": str(it.mac_address) if it.mac_address else None,
                "enabled": it.enabled, "ips": ips,
                "network": (it.custom_field_data or {}).get("vc_network"),
            })
        disks = [{"name": d.name, "size_gb": d.size,
                  "thin": (d.custom_field_data or {}).get("vc_thin"),
                  "datastore": (d.custom_field_data or {}).get("vc_ds_name")}
                 for d in vm.virtualdisks.all()]
        card["interfaces"] = ifaces
        card["disks"] = disks
        return card

    def _tool_netbox_list_clusters(self, site=None, **kw):
        from virtualization.models import Cluster
        qs = self._qs(Cluster).select_related('type')
        clusters = list(qs)
        if site:
            clusters = [c for c in clusters
                        if c.virtual_machines.filter(site__name__icontains=site).exists()]
        return {"count": len(clusters), "clusters": [
            {"name": c.name, "type": str(c.type) if c.type else None,
             "vm_count": c.virtual_machines.count()}
            for c in clusters
        ]}

    def _tool_netbox_search_vms(self, query, limit=10, **kw):
        from virtualization.models import VirtualMachine
        from django.db.models import Q
        try:
            limit = max(1, min(int(limit or 10), 100))
        except Exception:
            limit = 10
        qs = self._qs(VirtualMachine).select_related('site', 'cluster', 'platform').filter(
            Q(name__icontains=query) |
            Q(platform__name__icontains=query) |
            Q(comments__icontains=query) |
            Q(primary_ip4__address__icontains=query)
        )
        total = qs.count()
        vms = list(qs[:limit])
        return {"count": total, "showing": len(vms), "vms": [
            {"name": v.name, "site": str(v.site) if v.site else None,
             "cluster": str(v.cluster) if v.cluster else None,
             "status": v.get_status_display(),
             "primary_ip4": str(v.primary_ip4) if v.primary_ip4 else None,
             "platform": str(v.platform) if v.platform else None}
            for v in vms
        ]}

    def _save_message(self, role, content, tool_calls=None, session=None):
        """Save a chat message to history, attached to a session."""
        from .models import ChatMessage
        msg = ChatMessage.objects.create(
            user=self.user,
            role=role,
            content=content,
            tool_calls=tool_calls,
            session=session
        )
        if session is not None:
            # Touch session so it floats to the top of the list
            session.save(update_fields=['updated_at'])
        return msg

    def _get_history(self, session=None, limit=_HISTORY_LIMIT):
        """Get recent chat history for context, scoped to a session.

        Long assistant answers are truncated: keeping 20 full (multi-KB) table
        answers in context made every new question slower without helping.
        """
        from .models import ChatMessage
        qs = ChatMessage.objects.filter(user=self.user, role__in=('user', 'assistant'))
        if session is not None:
            qs = qs.filter(session=session)
        messages = list(qs.order_by('-created_at')[:limit])
        out = []
        for m in reversed(messages):
            content = m.content or ""
            if len(content) > _HISTORY_CONTENT_MAX:
                content = content[:_HISTORY_CONTENT_MAX] + " …"
            out.append({"role": m.role,
                        "content": repair_mojibake(content)})
        return out

    # ------------------------------------------------------------------
    # AI request helpers
    # ------------------------------------------------------------------
    def _chat_prepare(self, message, session=None, history=None):
        """Create/resolve the session, build messages, save the user message.

        For a bare identifier message (e.g. ``node-01``, ``12345678``,
        ``10.0.0.1``) the device lookup is executed up front and injected
        as a tool result. That guarantees the lookup really happens (models
        sometimes answer "not found" without calling a tool) and lets the
        model answer in a single AI round instead of two.
        """
        if session is None:
            from .models import ChatSession
            session = ChatSession.objects.create(
                user=self.user, title=message[:60]
            )
        messages = [{"role": "system", "content": get_system_prompt()}]
        if history is None:
            history = self._get_history(session=session, limit=_HISTORY_LIMIT)
        messages.extend(history)
        messages.append({"role": "user", "content": message})
        self._save_message("user", message, session=session)

        tool_results, tool_calls_trace, tool_cache = [], [], {}
        token = (message or "").strip()
        if _BARE_ID_RE.match(token):
            result = self.execute_tool("netbox_get_device", {"identifier": token})
            call_id = "prefetch_get_device"
            messages.append({
                "role": "assistant", "content": "",
                "tool_calls": [{"id": call_id, "type": "function",
                                "function": {"name": "netbox_get_device",
                                             "arguments": json.dumps({"identifier": token})}}],
            })
            tr = {"tool_call_id": call_id, "role": "tool",
                  "content": json.dumps(result, default=self._json_safe)}
            messages.append(tr)
            tool_results.append(tr)
            args = {"identifier": token}
            tool_cache[("netbox_get_device", json.dumps(args, sort_keys=True))] = result
            tool_calls_trace.append({"name": "netbox_get_device", "arguments": args,
                                     "prefetch": True})
            logger.info(f"Prefetched netbox_get_device for bare identifier: {token} "
                        f"(found={isinstance(result, dict) and 'error' not in result})")
        return session, messages, tool_results, tool_calls_trace, tool_cache

    def _completion_payload(self, messages, allow_tools=True, stream=False):
        payload = {
            "model": self.config.model,
            "messages": messages,
            "max_tokens": 4096,
        }
        if allow_tools:
            payload["tools"] = self.get_tools()
            payload["tool_choice"] = "auto"
        if stream:
            payload["stream"] = True
        return payload

    def _assistant_tool_message(self, msg, tool_calls):
        """Clean assistant message for the next round (only standard fields)."""
        return {
            "role": "assistant",
            "content": (msg.get("content") or ""),
            "tool_calls": [
                {"id": tc.get("id") or f"call_{i}", "type": "function",
                 "function": {"name": tc["function"]["name"],
                              "arguments": tc["function"].get("arguments") or "{}"}}
                for i, tc in enumerate(tool_calls)
            ],
        }

    def _execute_tool_call(self, tool_call, cache=None):
        """Execute one tool call; returns (result, log entry). Dedupes repeats."""
        fn = tool_call.get("function") or {}
        name = fn.get("name") or ""
        args = parse_tool_arguments(fn.get("arguments"))
        key = (name, json.dumps(args, sort_keys=True, default=str))
        if cache is not None and key in cache:
            logger.info(f"Reusing identical tool result: {name} {args}")
            return cache[key], {"name": name, "arguments": args, "cached": True}
        logger.info(f"Executing tool: {name} with args: {args}")
        result = self.execute_tool(name, args)
        logger.info(f"Tool result: {str(result)[:200]}")
        if cache is not None:
            cache[key] = result
        return result, {"name": name, "arguments": args}

    def _fallback_content(self, tool_results):
        """Human-readable reply built from tool results when the model is empty."""
        if not tool_results:
            return ("پاسخی از سرویس هوش مصنوعی دریافت نشد. لطفاً دوباره تلاش کنید.\n"
                    "No response from the AI service.")
        tool_outputs = []
        for tr in tool_results:
            try:
                data = json.loads(tr["content"])
                if isinstance(data, dict) and "error" in data:
                    tool_outputs.append(f"Error: {data['error']}")
                else:
                    tool_outputs.append(f"```json\n{json.dumps(data, indent=2, ensure_ascii=False)}\n```")
            except Exception:
                tool_outputs.append((tr.get("content") or "")[:500])
        if len(tool_results) == 1:
            try:
                result_data = json.loads(tool_results[0]["content"])
            except Exception:
                result_data = {}
            if isinstance(result_data, dict) and "error" in result_data:
                msg = f"متأسفانه اطلاعاتی پیدا نشد: {result_data['error']}"
                if result_data.get("permission_denied"):
                    msg += "\n\n" + permission_message(result_data["permission_denied"])
                return msg
            return ("نتایج جستجو:\n```json\n"
                    f"{json.dumps(result_data, indent=2, ensure_ascii=False)}\n```")
        return "نتایج:\n" + "\n---\n".join(tool_outputs)

    def _fast_lookup(self, message, tool_results):
        """Instant answer for a bare identifier when the prefetch found it.

        Safe: only a successful get_device result (or an explicit permission
        denial) short-circuits the LLM; anything else falls through to AI.
        """
        if not is_lookup_token(message) or len(tool_results) != 1:
            return None
        try:
            data = json.loads(tool_results[0].get("content") or "{}")
        except Exception:
            return None
        if not isinstance(data, dict):
            return None
        if data.get("name") or data.get("permission_denied"):
            return format_device_card(data)
        return None

    def chat(self, message, session=None, history=None):
        """Send chat message to Snapp AI with multi-round tool calling."""
        if not self.config.has_api_key:
            return {"error": "API key not configured"}

        logger.info(f"Chat request from {self.user.username} (session={getattr(session, 'id', None)}): {message[:100]}")
        session, messages, tool_results, tool_calls_trace, tool_cache = \
            self._chat_prepare(message, session=session, history=history)

        fast = self._fast_lookup(message, tool_results)
        if fast:
            logger.info("Fast lookup answered without an AI round-trip")
            self._save_message("assistant", fast,
                               tool_calls=tool_calls_trace or None, session=session)
            return {"response": fast, "session_id": session.id,
                    "session_title": session.title}

        try:
            rounds = 0
            final_content = ""
            while True:
                allow_tools = rounds < _MAX_TOOL_ROUNDS
                payload = self._completion_payload(messages, allow_tools=allow_tools)
                logger.info("Sending request to Snapp AI...")
                t0 = time.perf_counter()
                response = _HTTP.post(
                    f"{self.base_url}/chat/completions",
                    headers=_snapp_headers(self.config.api_key),
                    json=payload,
                    timeout=(5, 90),
                )
                logger.info(f"Snapp AI response: {response.status_code} "
                            f"({time.perf_counter() - t0:.2f}s)")
                if response.status_code != 200:
                    logger.error(f"AI API error: {response.status_code} - {response.text[:200]}")
                    return {"error": f"AI API error: {response.status_code} - {response.text[:200]}"}
                data = response.json()
                choices = data.get("choices") or [{}]
                assistant_message = choices[0].get("message") or {}
                logger.info(f"Assistant message: {str(assistant_message)[:500]}")
                raw_calls = assistant_message.get("tool_calls") or []
                if raw_calls and allow_tools:
                    messages.append(self._assistant_tool_message(assistant_message, raw_calls))
                    for tc in raw_calls:
                        result, entry = self._execute_tool_call(tc, tool_cache)
                        tool_calls_trace.append(entry)
                        tr = {
                            "tool_call_id": tc.get("id") or f"call_{len(tool_results)}",
                            "role": "tool",
                            "content": json.dumps(result, default=self._json_safe),
                        }
                        tool_results.append(tr)
                        messages.append(tr)
                    rounds += 1
                    continue
                final_content = (assistant_message.get("content") or "").strip()
                break

            logger.info(f"Final content: {final_content[:200]}")
            if not final_content:
                logger.warning("AI returned empty content, generating from tool results")
                final_content = self._fallback_content(tool_results)

            self._save_message("assistant", final_content,
                               tool_calls=tool_calls_trace or None, session=session)
            return {"response": final_content, "session_id": session.id,
                    "session_title": session.title}

        except requests.exceptions.Timeout:
            logger.error("Request to Snapp AI timed out")
            return {"error": "Request to AI service timed out (90s)"}
        except requests.exceptions.ConnectionError as e:
            logger.error(f"Connection error: {e}")
            return {"error": f"Cannot connect to AI service: {e}"}
        except Exception as e:
            logger.exception("Unexpected error in chat")
            return {"error": f"Unexpected error: {str(e)}"}

    def chat_stream(self, message, session=None, history=None):
        """Yield event dicts for one chat turn using server-sent events.

        Events: status {message}, token {text}, done {response, session_id,
        session_title}, error {error}.
        """
        if not self.config.has_api_key:
            yield {"type": "error", "error": "API key not configured"}
            return
        logger.info(f"Chat stream from {self.user.username} (session={getattr(session, 'id', None)}): {message[:100]}")
        call_count = 0
        try:
            session, messages, tool_results, tool_calls_trace, tool_cache = \
                self._chat_prepare(message, session=session, history=history)
        except Exception as e:
            logger.exception("Unexpected error preparing chat")
            yield {"type": "error", "error": f"Unexpected error: {e}"}
            return

        fast = self._fast_lookup(message, tool_results)
        if fast:
            logger.info("Fast lookup answered without an AI round-trip")
            self._save_message("assistant", fast,
                               tool_calls=tool_calls_trace or None, session=session)
            yield {"type": "token", "text": fast}
            yield {"type": "done", "response": fast,
                   "session_id": session.id, "session_title": session.title}
            return
        try:
            rounds = 0
            final_content = ""
            while True:
                allow_tools = rounds < _MAX_TOOL_ROUNDS
                payload = self._completion_payload(messages, allow_tools=allow_tools,
                                                   stream=True)
                acc = StreamAccumulator()
                call_count += 1
                round_started = time.perf_counter()
                with _HTTP.post(
                    f"{self.base_url}/chat/completions",
                    headers=_snapp_headers(self.config.api_key),
                    json=payload,
                    timeout=(5, 90),
                    stream=True,
                ) as response:
                    logger.info(f"Snapp AI stream response: {response.status_code} "
                                f"(content-type: {response.headers.get('Content-Type')!r}, "
                                f"encoding: {getattr(response, 'encoding', None)!r})")
                    logger.info(f"  round {call_count}: headers after "
                                f"{time.perf_counter() - round_started:.2f}s")
                    if response.status_code != 200:
                        logger.error(f"AI API error: {response.status_code}")
                        yield {"type": "error",
                               "error": f"AI API error: {response.status_code}"}
                        return
                    charset = (_declared_charset(response.headers.get("Content-Type"))
                               or getattr(response, "encoding", None))
                    for line in response.iter_lines(decode_unicode=False):
                        chunk = parse_sse_line(decode_stream_line(line, charset))
                        if chunk is None:
                            continue
                        text = acc.feed(chunk)
                        if text:
                            yield {"type": "token", "text": text}
                    logger.info(f"  round {call_count}: stream finished after "
                                f"{time.perf_counter() - round_started:.2f}s "
                                f"({len(acc.content)} chars)")

                tool_calls = acc.tool_calls()
                if tool_calls and allow_tools:
                    assistant_msg = {"role": "assistant", "content": acc.content or "",
                                     "tool_calls": tool_calls}
                    messages.append(self._assistant_tool_message(assistant_msg, tool_calls))
                    for tc in tool_calls:
                        name = tc["function"]["name"]
                        yield {"type": "status", "message": f"🔎 {name}…"}
                        result, entry = self._execute_tool_call(tc, tool_cache)
                        tool_calls_trace.append(entry)
                        tr = {
                            "tool_call_id": tc.get("id") or f"call_{len(tool_results)}",
                            "role": "tool",
                            "content": json.dumps(result, default=self._json_safe),
                        }
                        tool_results.append(tr)
                        messages.append(tr)
                    rounds += 1
                    continue
                final_content = acc.content.strip()
                break

            logger.info(f"Final content: {final_content[:200]}")
            if not final_content:
                logger.warning("AI returned empty content, generating from tool results")
                final_content = self._fallback_content(tool_results)
                yield {"type": "token", "text": final_content}

            self._save_message("assistant", final_content,
                               tool_calls=tool_calls_trace or None, session=session)
            yield {"type": "done", "response": final_content,
                   "session_id": session.id, "session_title": session.title}

        except requests.exceptions.Timeout:
            logger.error("Request to Snapp AI timed out")
            yield {"type": "error", "error": "Request to AI service timed out (90s)"}
        except requests.exceptions.ConnectionError as e:
            logger.error(f"Connection error: {e}")
            yield {"type": "error", "error": f"Cannot connect to AI service: {e}"}
        except Exception as e:
            logger.exception("Unexpected error in chat stream")
            yield {"type": "error", "error": f"Unexpected error: {str(e)}"}


@login_required
@csrf_exempt
@require_http_methods(["POST"])
def chat_api(request):
    """API endpoint for chat (JSON, or SSE events when stream=true)."""
    try:
        data = json.loads(request.body)
    except json.JSONDecodeError:
        return JsonResponse({"error": "Invalid JSON"}, status=400)

    try:
        message = (data.get("message") or "").strip()
        session_id = data.get("session_id")

        if not message:
            return JsonResponse({"error": "Message is required"}, status=400)

        # Resolve session (must belong to this user)
        session = None
        if session_id:
            from .models import ChatSession
            try:
                session = ChatSession.objects.get(id=session_id, user=request.user)
            except ChatSession.DoesNotExist:
                return JsonResponse({"error": "Session not found"}, status=404)

        api = NetBoxChatAPI(request.user)
        if data.get("stream"):
            def _events():
                for event in api.chat_stream(message, session=session):
                    yield f"data: {json.dumps(event, ensure_ascii=False)}\n\n"

            response = StreamingHttpResponse(_events(), content_type="text/event-stream")
            response["Cache-Control"] = "no-cache"
            response["X-Accel-Buffering"] = "no"
            return response

        result = api.chat(message, session=session)
        if "error" in result:
            return JsonResponse(result, status=400)
        return JsonResponse(result)

    except Exception as e:
        return JsonResponse({"error": str(e)}, status=500)


# ---------- Session management APIs ----------

def _session_dict(s):
    cached = getattr(s, '_prefetched_objects_cache', {}) or {}
    if 'messages' in cached:
        msgs = list(cached['messages'])
        last_msg = msgs[-1] if msgs else None
        count = len(msgs)
    else:
        last_msg = s.messages.order_by('-created_at').first()
        count = s.messages.count()
    return {
        "id": s.id,
        "title": s.title,
        "created_at": s.created_at.isoformat(),
        "updated_at": s.updated_at.isoformat(),
        "message_count": count,
        "last_message": (repair_mojibake(last_msg.content)[:80] if last_msg else ""),
    }


@login_required
@require_http_methods(["GET"])
def sessions_api(request):
    """List all chat sessions for the current user."""
    from .models import ChatSession
    sessions = ChatSession.objects.filter(user=request.user).prefetch_related('messages')
    return JsonResponse({"sessions": [_session_dict(s) for s in sessions]})


@login_required
@require_http_methods(["GET"])
def session_messages_api(request, session_id):
    """Get all messages of a session (must belong to the user)."""
    from .models import ChatSession
    try:
        session = ChatSession.objects.get(id=session_id, user=request.user)
    except ChatSession.DoesNotExist:
        return JsonResponse({"error": "Session not found"}, status=404)
    messages = session.messages.order_by('created_at')
    return JsonResponse({
        "session": _session_dict(session),
        "messages": [
            {"role": m.role, "content": repair_mojibake(m.content),
             "created_at": m.created_at.isoformat()}
            for m in messages
        ]
    })


@login_required
@require_http_methods(["POST"])
def session_rename_api(request, session_id):
    """Rename a session."""
    from .models import ChatSession
    try:
        session = ChatSession.objects.get(id=session_id, user=request.user)
    except ChatSession.DoesNotExist:
        return JsonResponse({"error": "Session not found"}, status=404)
    try:
        data = json.loads(request.body)
    except json.JSONDecodeError:
        return JsonResponse({"error": "Invalid JSON"}, status=400)
    title = (data.get("title") or "").strip()[:200]
    if not title:
        return JsonResponse({"error": "Title is required"}, status=400)
    session.title = title
    session.save(update_fields=['title', 'updated_at'])
    return JsonResponse({"ok": True, "session": _session_dict(session)})


@login_required
@require_http_methods(["POST"])
def session_delete_api(request, session_id):
    """Delete a session and its messages."""
    from .models import ChatSession
    try:
        session = ChatSession.objects.get(id=session_id, user=request.user)
    except ChatSession.DoesNotExist:
        return JsonResponse({"error": "Session not found"}, status=404)
    session.delete()
    return JsonResponse({"ok": True})


@login_required
@require_http_methods(["GET"])
def history_api(request):
    """Get chat history for the current user."""
    from .models import ChatMessage
    messages = ChatMessage.objects.filter(user=request.user).order_by('created_at')[:50]
    return JsonResponse({
        "messages": [
            {"role": m.role, "content": repair_mojibake(m.content),
             "created_at": m.created_at.isoformat()}
            for m in messages
        ]
    })


@login_required
@require_http_methods(["POST"])
def clear_history_api(request):
    """Clear chat history for the current user."""
    from .models import ChatMessage
    ChatMessage.objects.filter(user=request.user).delete()
    return JsonResponse({"ok": True})


@login_required
@require_http_methods(["POST"])
def test_connection_api(request):
    """Server-side test of the user's Snapp-AI API key.

    Done on the server (not from the browser) so it works on the
    offline production server and avoids CORS issues.
    """
    config = getattr(request.user, 'ai_config', None)
    if not config or not config.has_api_key:
        return JsonResponse({"ok": False, "error": "API key not configured"}, status=400)

    try:
        resp = requests.get(
            f"{SNAPP_BASE_URL}/models",
            headers=_snapp_headers(config.api_key),
            timeout=20,
        )
        if resp.status_code == 200:
            models = [m.get("id", "?") for m in resp.json().get("data", [])]
            return JsonResponse({"ok": True, "models": models})
        return JsonResponse(
            {"ok": False, "error": f"HTTP {resp.status_code}: {resp.text[:200]}"},
            status=200,  # HTTP 200 so the UI shows the message, not a generic error
        )
    except requests.exceptions.Timeout:
        return JsonResponse({"ok": False, "error": "Request timed out (20s)"})
    except Exception as e:
        return JsonResponse({"ok": False, "error": f"{type(e).__name__}: {e}"})
