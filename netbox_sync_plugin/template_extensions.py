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


from .vuln_access import can_view_findings, visible_findings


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


template_extensions = [
    DeviceVulnerabilityExtension,
    VirtualMachineVulnerabilityExtension,
]
