from django.http import JsonResponse
from django.views.decorators.http import require_http_methods
from django.contrib.auth.decorators import login_required
from django.views.decorators.csrf import csrf_exempt
import json
import logging
import requests

from .models import UserAIConfig
from .skills_prompt import get_system_prompt

logger = logging.getLogger('netbox_chat')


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
            "description": "Get full details of a device by name, serial, or IP",
            "parameters": {
                "type": "object",
                "properties": {
                    "identifier": {
                        "type": "string",
                        "description": "Device name, serial number, or IP address"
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
            "description": "Search devices by name, serial, or model substring",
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
            "description": "Get complete site context including racks, devices, prefixes",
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
            "description": "List devices filtered by role slug (lowercase-with-hyphens, e.g. server, camera, access-point)",
            "parameters": {
                "type": "object",
                "properties": {
                    "role": {"type": "string", "description": "Role slug like server, camera, access-point"},
                    "site": {"type": "string", "description": "Optional site filter"}
                },
                "required": ["role"]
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
                    "identifier": {"type": "string", "description": "Device name, serial, asset tag, or IP"}
                },
                "required": ["identifier"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "netbox_rack_full",
            "description": "Get complete rack context in one call: devices, power feeds, and cables",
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
            "description": "Trace the cable from a device interface to the connected remote device/interface",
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
            "description": "Search virtual machines by name, IP, or guest-OS substring",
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
            return {"error": f"Device not found: {identifier}"}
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

    def _tool_netbox_search_devices(self, query, limit=10, **kw):
        from dcim.models import Device
        from django.db.models import Q
        qs = self._qs(Device).select_related('site', 'role', 'device_type').filter(
            Q(name__icontains=query) | Q(serial__icontains=query) |
            Q(asset_tag__icontains=query) |
            Q(device_type__model__icontains=query)
        )[:int(limit)]
        return {"count": qs.count(), "devices": [
            {"name": d.name, "site": str(d.site), "role": str(d.role) if d.role else None,
             "type": str(d.device_type), "serial": d.serial, "asset_tag": d.asset_tag,
             "status": d.get_status_display()}
            for d in qs
        ]}

    def _tool_netbox_list_racks(self, site=None, **kw):
        from dcim.models import Rack
        qs = self._qs(Rack).select_related('site')
        if site:
            qs = qs.filter(site__name__icontains=site)
        return {"count": qs.count(), "racks": [
            {"name": r.name, "site": str(r.site), "u_height": r.u_height,
             "devices": getattr(r, 'device_count', None) if hasattr(r, 'device_count') else None}
            for r in qs[:100]
        ]}

    def _tool_netbox_rack_inventory(self, rack, **kw):
        from dcim.models import Rack, Device
        rack_obj = self._qs(Rack).filter(name__iexact=rack).first() \
            or self._qs(Rack).filter(name__icontains=rack).first()
        if not rack_obj:
            return {"error": f"Rack not found: {rack}"}
        devices = self._qs(Device).filter(rack=rack_obj).select_related(
            'role', 'device_type').order_by('-position')
        return {
            "rack": rack_obj.name, "site": str(rack_obj.site),
            "u_height": rack_obj.u_height, "device_count": devices.count(),
            "devices": [
                {"name": d.name, "position": d.position, "face": d.face,
                 "role": str(d.role) if d.role else None, "type": str(d.device_type),
                 "status": d.get_status_display()}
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
        return {"count": qs.count(), "vlans": [
            {"vid": v.vid, "name": v.name, "site": str(v.site) if v.site else None,
             "group": str(v.group) if v.group else None, "status": v.get_status_display()}
            for v in qs[:200]
        ]}

    def _tool_netbox_list_sites(self, **kw):
        from dcim.models import Site
        qs = self._qs(Site)
        return {"count": qs.count(), "sites": [
            {"name": s.name, "slug": s.slug, "status": s.get_status_display(),
             "region": str(s.region) if s.region else None,
             "description": (s.description or '')[:100]}
            for s in qs[:200]
        ]}

    def _tool_netbox_ip_lookup(self, ip, **kw):
        from ipam.models import IPAddress
        addr = ip if '/' in ip else f"{ip}/32"
        obj = self._qs(IPAddress).filter(address=addr).first() \
            or self._qs(IPAddress).filter(address__istartswith=ip).first()
        if not obj:
            return {"error": f"IP not found: {ip}"}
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
            return {"error": f"VLAN not found: {vlan}"}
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
        from dcim.models import Device, Cable
        dev = self._qs(Device).filter(name__iexact=device).first() \
            or self._qs(Device).filter(name__icontains=device).first()
        if not dev:
            return {"error": f"Device not found: {device}"}
        neighbors = []
        for iface in dev.interfaces.all():
            cable = getattr(iface, 'cable', None)
            if cable:
                for term in cable.b_terminations.all() + cable.a_terminations.all():
                    peer_dev = getattr(term, 'device', None)
                    if peer_dev and peer_dev.pk != dev.pk:
                        neighbors.append({
                            "local_interface": iface.name,
                            "remote_device": peer_dev.name,
                            "remote_interface": str(term),
                            "cable": str(cable),
                        })
        return {"device": dev.name, "neighbors": neighbors[:50]}

    def _tool_netbox_interface_details(self, device, **kw):
        from dcim.models import Device
        dev = self._qs(Device).filter(name__iexact=device).first() \
            or self._qs(Device).filter(name__icontains=device).first()
        if not dev:
            return {"error": f"Device not found: {device}"}
        return {
            "device": dev.name,
            "interfaces": [
                {"name": i.name, "type": i.get_type_display() if i.type else None,
                 "enabled": i.enabled, "description": (i.description or '')[:100],
                 "ips": [str(ip.address) for ip in i.ip_addresses.all()]}
                for i in dev.interfaces.all()[:100]
            ],
        }

    def _tool_netbox_prefix_full(self, prefix, **kw):
        from ipam.models import Prefix, IPAddress
        pfx = self._qs(Prefix).filter(prefix=prefix).first()
        if not pfx:
            return {"error": f"Prefix not found: {prefix}"}
        ips = self._qs(IPAddress).filter(address__net_contained_or_equal=str(pfx.prefix))
        utilization = getattr(pfx, 'get_utilization', lambda: None)
        return {
            "prefix": str(pfx.prefix),
            "vlan": str(pfx.vlan) if pfx.vlan else None,
            "vrf": str(pfx.vrf) if pfx.vrf else None,
            "site": str(pfx.site) if pfx.site else None,
            "status": pfx.get_status_display(),
            "description": (pfx.description or '')[:200],
            "used_ips": ips.count(),
            "sample_ips": [str(i.address) for i in ips[:20]],
        }

    def _tool_netbox_site_full(self, site, **kw):
        from dcim.models import Site, Rack, Device
        s = self._qs(Site).filter(name__iexact=site).first() \
            or self._qs(Site).filter(name__icontains=site).first()
        if not s:
            return {"error": f"Site not found: {site}"}
        racks = self._qs(Rack).filter(site=s)
        devices = self._qs(Device).filter(site=s)
        return {
            "name": s.name, "slug": s.slug, "status": s.get_status_display(),
            "region": str(s.region) if s.region else None,
            "description": (s.description or '')[:200],
            "rack_count": racks.count(), "device_count": devices.count(),
            "racks": [r.name for r in racks[:50]],
        }

    def _tool_netbox_device_by_role(self, role, site=None, **kw):
        from dcim.models import Device
        qs = self._qs(Device).select_related('site', 'role').filter(role__slug=role)
        if site:
            qs = qs.filter(site__name__icontains=site)
        return {"count": qs.count(), "devices": [
            {"name": d.name, "site": str(d.site), "status": d.get_status_display()}
            for d in qs[:100]
        ]}

    # ------------------------------------------------------------------
    # Composite tools
    # ------------------------------------------------------------------
    def _resolve_device(self, identifier):
        """Find a device by name/serial/asset_tag/IP. Returns Device or None."""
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

    def _device_interfaces(self, device):
        from dcim.models import Interface
        ifaces = self._qs(Interface).filter(device=device)
        out = []
        for i in ifaces:
            ips = [str(ip.address) for ip in i.ip_addresses.all()]
            out.append({
                "name": i.name,
                "type": i.type,
                "enabled": i.enabled,
                "mac": str(i.mac_address) if i.mac_address else None,
                "ips": ips,
                "description": (i.description or '')[:100],
            })
        return out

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
        result["interfaces"] = self._device_interfaces(device)
        result["cables"] = self._device_cables(device)
        result["power"] = self._device_power_ports(device)
        return result

    def _tool_netbox_rack_full(self, rack, site=None, **kw):
        from dcim.models import Rack, PowerFeed
        qs = self._qs(Rack).select_related('site').filter(name__iexact=rack)
        if site:
            qs = qs.filter(site__name__icontains=site)
        r = qs.first() or qs.filter(name__icontains=rack).first()
        if not r:
            return {"error": f"Rack not found: {rack}"}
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
            return {"error": f"IP not found: {ip}"}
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
            result["interface"] = getattr(assigned, 'name', None)
            if device:
                result["device"] = {"name": device.name, "site": str(device.site),
                                    "model": str(device.device_type)}
        prefix = self._qs(Prefix).filter(prefix__net_contains_or_equals=str(addr.address.ip)).order_by('-prefix__prefix_length').first()
        if prefix:
            result["prefix"] = str(prefix.prefix)
            result["site"] = str(prefix.site) if prefix.site else None
            if prefix.vlan:
                result["vlan"] = {"vid": prefix.vlan.vid, "name": prefix.vlan.name}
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
            })
            if len(out) >= int(limit):
                break
        return {"count": len(out), "cables": out}

    def _tool_netbox_trace_cable(self, device, interface, **kw):
        from dcim.models import Interface
        iface = self._qs(Interface).filter(device__name__iexact=device, name__iexact=interface).first()
        if not iface:
            return {"error": f"Interface not found: {device}:{interface}"}
        path = iface.trace()
        if not path:
            return {"device": device, "interface": interface, "cable": None,
                    "remote": None, "note": "No cable connected"}
        hops = []
        remote = None
        for segment in path:
            for item in segment:
                if hasattr(item, 'pk') and item.__class__.__name__ == 'Cable':
                    hops.append({"cable_id": item.pk, "status": item.get_status_display()})
                elif hasattr(item, 'device') and item.device is not None:
                    d = item.device
                    if not (d.name.lower() == device.lower() and item.name.lower() == interface.lower()):
                        remote = {"device": d.name, "interface": item.name, "site": str(d.site)}
        return {"device": device, "interface": interface, "path": hops, "remote": remote}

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
            qs = qs.filter(_site__name__icontains=site)
        if vrf:
            qs = qs.filter(vrf__name__icontains=vrf)
        if vlan:
            qs = qs.filter(vlan__vid=int(vlan))
        prefixes = list(qs[:int(limit)])
        return {"count": len(prefixes), "prefixes": [
            {"prefix": str(p.prefix), "site": str(p.site) if p.site else None,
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
            return {"error": f"VM not found: {name}"}
        return self._vm_card(vm)

    def _tool_netbox_vm_full(self, name, **kw):
        vm = self._resolve_vm(name)
        if not vm:
            return {"error": f"VM not found: {name}"}
        card = self._vm_card(vm)
        ifaces = []
        for it in vm.interfaces.all():
            ips = [str(ip.address) for ip in it.ip_addresses.all()]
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
        qs = self._qs(VirtualMachine).select_related('site', 'cluster', 'platform').filter(
            Q(name__icontains=query) |
            Q(platform__name__icontains=query) |
            Q(comments__icontains=query)
        )[:int(limit)]
        vms = list(qs)
        return {"count": len(vms), "vms": [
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

    def _get_history(self, session=None, limit=20):
        """Get recent chat history for context, scoped to a session."""
        from .models import ChatMessage
        qs = ChatMessage.objects.filter(user=self.user)
        if session is not None:
            qs = qs.filter(session=session)
        messages = qs.order_by('-created_at')[:limit]
        return [
            {"role": m.role, "content": m.content}
            for m in reversed(messages)
        ]

    def chat(self, message, session=None, history=None):
        """Send chat message to Snapp AI with tool calling and history."""
        if not self.config.has_api_key:
            return {"error": "API key not configured"}

        logger.info(f"Chat request from {self.user.username} (session={getattr(session, 'id', None)}): {message[:100]}")

        # Auto-create a session if none was given
        if session is None:
            from .models import ChatSession
            session = ChatSession.objects.create(
                user=self.user,
                title=message[:60]
            )

        # Build messages with history
        messages = [{"role": "system", "content": get_system_prompt()}]

        # Use provided history or load from DB
        if history is None:
            history = self._get_history(session=session, limit=20)
        messages.extend(history)

        messages.append({"role": "user", "content": message})

        # Save user message
        self._save_message("user", message, session=session)

        try:
            logger.info("Sending request to Snapp AI...")
            response = requests.post(
                f"{self.base_url}/chat/completions",
                headers={
                    "Authorization": f"Bearer {self.config.api_key}",
                    "Content-Type": "application/json"
                },
                json={
                    "model": self.config.model,
                    "messages": messages,
                    "tools": self.get_tools(),
                    "tool_choice": "auto",
                    "max_tokens": 4096
                },
                timeout=90
            )
            logger.info(f"Snapp AI response: {response.status_code}")

            if response.status_code != 200:
                logger.error(f"AI API error: {response.status_code} - {response.text[:200]}")
                return {"error": f"AI API error: {response.status_code} - {response.text[:200]}"}

            data = response.json()
            assistant_message = data["choices"][0]["message"]
            logger.info(f"Assistant message: {assistant_message}")

            # Check for tool calls
            if assistant_message.get("tool_calls"):
                tool_results = []
                for tool_call in assistant_message["tool_calls"]:
                    tool_name = tool_call["function"]["name"]
                    arguments = json.loads(tool_call["function"]["arguments"])
                    logger.info(f"Executing tool: {tool_name} with args: {arguments}")
                    result = self.execute_tool(tool_name, arguments)
                    logger.info(f"Tool result: {str(result)[:200]}")
                    tool_results.append({
                        "tool_call_id": tool_call["id"],
                        "role": "tool",
                        "content": json.dumps(result)
                    })

                # Send tool results back
                messages.append(assistant_message)
                messages.extend(tool_results)

                logger.info("Sending tool results back to AI...")
                # Get final response
                response2 = requests.post(
                    f"{self.base_url}/chat/completions",
                    headers={
                        "Authorization": f"Bearer {self.config.api_key}",
                        "Content-Type": "application/json"
                    },
                    json={
                        "model": self.config.model,
                        "messages": messages,
                        "max_tokens": 4096
                    },
                    timeout=90
                )
                logger.info(f"Final response: {response2.status_code}")

                if response2.status_code == 200:
                    final = response2.json()
                    final_content = final["choices"][0]["message"].get("content", "")
                    logger.info(f"Final content: {final_content[:200]}")

                    # If AI returned empty content, generate from tool results
                    if not final_content or not final_content.strip():
                        logger.warning("AI returned empty content, generating from tool results")
                        tool_outputs = []
                        for tr in tool_results:
                            try:
                                data = json.loads(tr["content"])
                                if isinstance(data, dict) and "error" in data:
                                    tool_outputs.append(f"Error: {data['error']}")
                                else:
                                    tool_outputs.append(json.dumps(data, indent=2, ensure_ascii=False))
                            except:
                                tool_outputs.append(tr["content"][:500])

                        # Build a simple response from tool data
                        if len(tool_results) == 1:
                            result_data = json.loads(tool_results[0]["content"])
                            if "error" in result_data:
                                final_content = f"متأسفانه اطلاعاتی پیدا نشد: {result_data['error']}"
                            else:
                                final_content = f"نتایج جستجو:\n```json\n{json.dumps(result_data, indent=2, ensure_ascii=False)}\n```"
                        else:
                            final_content = "نتایج:\n" + "\n---\n".join(tool_outputs)

                    # Save assistant response
                    self._save_message("assistant", final_content, tool_calls=assistant_message.get("tool_calls"), session=session)

                    return {"response": final_content, "session_id": session.id, "session_title": session.title}
                else:
                    logger.error(f"Final response error: {response2.status_code} - {response2.text[:200]}")
                    return {"error": f"Failed to get final response: {response2.status_code}"}
            else:
                # Save direct response
                self._save_message("assistant", assistant_message["content"], session=session)
                logger.info(f"Direct response: {assistant_message['content'][:200]}")
                return {"response": assistant_message["content"], "session_id": session.id, "session_title": session.title}

        except requests.exceptions.Timeout:
            logger.error("Request to Snapp AI timed out")
            return {"error": "Request to AI service timed out (90s)"}
        except requests.exceptions.ConnectionError as e:
            logger.error(f"Connection error: {e}")
            return {"error": f"Cannot connect to AI service: {e}"}
        except Exception as e:
            logger.exception("Unexpected error in chat")
            return {"error": f"Unexpected error: {str(e)}"}


@login_required
@csrf_exempt
@require_http_methods(["POST"])
def chat_api(request):
    """API endpoint for chat."""
    try:
        data = json.loads(request.body)
        message = data.get("message", "").strip()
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
        result = api.chat(message, session=session)

        if "error" in result:
            return JsonResponse(result, status=400)

        return JsonResponse(result)

    except json.JSONDecodeError:
        return JsonResponse({"error": "Invalid JSON"}, status=400)
    except Exception as e:
        return JsonResponse({"error": str(e)}, status=500)


# ---------- Session management APIs ----------

def _session_dict(s):
    last_msg = s.messages.order_by('-created_at').first()
    return {
        "id": s.id,
        "title": s.title,
        "created_at": s.created_at.isoformat(),
        "updated_at": s.updated_at.isoformat(),
        "message_count": s.messages.count(),
        "last_message": (last_msg.content[:80] if last_msg else ""),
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
            {"role": m.role, "content": m.content, "created_at": m.created_at.isoformat()}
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
            {"role": m.role, "content": m.content, "created_at": m.created_at.isoformat()}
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
