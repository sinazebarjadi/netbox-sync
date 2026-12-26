"""Shared UI shell context for the unified 6-tab NetBox Sync Control Center."""
from django.urls import NoReverseMatch, reverse
from django.utils import timezone


def _plugin_url(name, *args):
    try:
        return reverse("plugins:netbox_sync_plugin:" + name, args=args or None)
    except NoReverseMatch:
        return reverse(name, args=args or None)


def control_center_context(request, *, active_tab, audit_subtab="probes"):
    """Build safe header, badge, and 6-tab navigation metadata for Control Center views."""
    user = getattr(request, "user", None)
    is_superuser = bool(getattr(user, "is_superuser", False))
    try:
        can_view_ops = bool(user and user.is_authenticated and user.has_perm("netbox_sync_plugin.view_syncrun"))
    except Exception:
        can_view_ops = False

    sources_count = None
    creds_count = None
    vuln_open_count = None
    active_rev = None
    worker_status = "idle"
    worker_label = "Idle"

    from .vuln_access import can_view_findings, visible_findings
    can_view_vulns = can_view_findings(user)
    try:
        count = visible_findings(user).filter(status="open").count() if can_view_vulns else 0
        vuln_open_count = count if count > 0 else None
    except Exception:
        pass

    if is_superuser:
        try:
            from .models import SyncCollectorProfile, SyncConfigurationRevision, SyncConfigurationState, SyncCredential
            sources_count = SyncCollectorProfile.objects.count()
            creds_count = SyncCredential.objects.exclude(name__in=()).count()
            state = SyncConfigurationState.objects.filter(key="default").select_related("current_revision").first()
            if state and state.current_revision_id:
                active_rev = state.current_revision.number
            else:
                latest = SyncConfigurationRevision.objects.filter(status="active").order_by("-number").first()
                if latest:
                    active_rev = latest.number
        except Exception:
            pass

    try:
        from .models import SyncRun, SyncState
        running = SyncRun.objects.filter(status__in=("queued", "running")).exists()
        if running:
            worker_status = "running"
            worker_label = "Busy"
        else:
            op_state = SyncState.objects.first()
            hb = getattr(op_state, "last_heartbeat", None)
            if hb is not None and timezone.now() - hb <= timezone.timedelta(minutes=10):
                worker_status = "ready"
                worker_label = "Ready"
    except Exception:
        pass

    tabs = []
    if can_view_ops or is_superuser:
        tabs.append({
            "key": "operations",
            "label": "Operations",
            "url": _plugin_url("operations"),
            "active": active_tab == "operations",
            "badge": None,
        })
    if can_view_vulns:
        tabs.append({
            "key": "vulnerabilities",
            "label": "Vulnerabilities",
            "url": _plugin_url("vulnerabilities"),
            "active": active_tab == "vulnerabilities",
            "badge": vuln_open_count,
        })
    if is_superuser:
        tabs.extend([
            {
                "key": "sources",
                "label": "Sources",
                "url": _plugin_url("collectors"),
                "active": active_tab == "sources",
                "badge": sources_count,
            },
            {
                "key": "credentials",
                "label": "Credentials",
                "url": _plugin_url("credentials"),
                "active": active_tab == "credentials",
                "badge": creds_count,
            },
            {
                "key": "settings",
                "label": "Settings",
                "url": _plugin_url("general_settings"),
                "active": active_tab == "settings",
                "badge": None,
            },
            {
                "key": "mappings",
                "label": "Mappings",
                "url": _plugin_url("mappings"),
                "active": active_tab == "mappings",
                "badge": None,
            },
            {
                "key": "audit",
                "label": "Diagnostics & Audit",
                "url": _plugin_url("connection_tests"),
                "active": active_tab == "audit",
                "badge": None,
            },
        ])

    return {
        "cc_tabs": tabs,
        "cc_active_tab": active_tab,
        "cc_audit_subtab": audit_subtab,
        "cc_is_superuser": is_superuser,
        "cc_worker_status": worker_status,
        "cc_worker_label": worker_label,
        "cc_revision_number": active_rev,
        "cc_probes_url": _plugin_url("connection_tests") if is_superuser else "",
        "cc_history_url": _plugin_url("configuration_history") if is_superuser else "",
    }
