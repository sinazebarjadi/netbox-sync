"""NetBox Device and VM detail page right-column CVE badge extensions."""
try:
    from netbox.plugins import PluginTemplateExtension
except ImportError:
    class PluginTemplateExtension:
        """Isolated-test fallback when NetBox framework is absent."""
        context = {}

        def render(self, template_name, extra_context=None):
            from django.template.loader import render_to_string
            ctx = dict(self.context)
            if extra_context:
                ctx.update(extra_context)
            return render_to_string(template_name, ctx)


import re

from .vuln_access import can_view_findings, visible_findings

_OXIDIZED_PLATFORMS = frozenset({
    "Cisco IOS",
    "Cisco IOS-XE",
    "FortiOS",
    "FortiWeb",
    "Brocade Fabric OS",
})


def _oxidized_group(site_name):
    return re.sub(r"[^A-Za-z0-9._-]+", "-", (site_name or "Default").strip()).strip("-") or "Default"


def _render_oxidized_panel(extension):
    request = extension.context.get("request")
    user = getattr(request, "user", None)
    obj = extension.context.get("object")
    if obj is None or not getattr(obj, "pk", None) or user is None or not user.is_authenticated:
        return ""
    platform_name = getattr(getattr(obj, "platform", None), "name", "") or ""
    if platform_name not in _OXIDIZED_PLATFORMS:
        return ""
    name = re.sub(r"[\t\r\n]+", "-", (getattr(obj, "name", "") or "").strip())
    if not name:
        return ""
    group = _oxidized_group(getattr(getattr(obj, "site", None), "name", ""))
    return extension.render(
        "netbox_sync_plugin/inc/device_oxidized_panel.html",
        extra_context={
            "oxidized_group": group,
            "oxidized_name": name,
            "oxidized_node_full": f"{group}/{name}",
        },
    )


def _render_panel(extension, object_kind):
    request = extension.context.get("request")
    obj = extension.context.get("object")
    if obj is None or not getattr(obj, "pk", None) or not can_view_findings(getattr(request, "user", None)):
        return ""
    try:
        findings = list(
            visible_findings(request.user).select_related("advisory")
            .filter(
                object_kind=object_kind,
                netbox_object_id=obj.pk,
                status__in=("open", "acknowledged"),
            )
            .order_by("-advisory__is_kev", "-advisory__cvss_score", "advisory__cve_id")[:15]
        )
    except Exception:
        return ""
    return extension.render(
        "netbox_sync_plugin/inc/device_vulnerabilities_panel.html",
        extra_context={
            "vuln_findings": findings,
            "vuln_object_name": getattr(obj, "name", "") or "",
        },
    )


class DeviceVulnerabilityExtension(PluginTemplateExtension):
    models = ("dcim.device",)

    def right_page(self):
        return _render_panel(self, "device")


class VirtualMachineVulnerabilityExtension(PluginTemplateExtension):
    models = ("virtualization.virtualmachine",)

    def right_page(self):
        return _render_panel(self, "vm")


class DeviceOxidizedExtension(PluginTemplateExtension):
    models = ("dcim.device",)

    def right_page(self):
        return _render_oxidized_panel(self)


template_extensions = [
    DeviceVulnerabilityExtension,
    DeviceOxidizedExtension,
    VirtualMachineVulnerabilityExtension,
]
