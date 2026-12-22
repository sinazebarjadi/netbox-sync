"""Vulnerabilities Intelligence & Correlation views, triage, and passive feed management."""
from django.contrib import messages
from django.core.exceptions import ValidationError
from django.core.paginator import Paginator
from django.db.models import Case, Count, IntegerField, Q, Value, When
from django.http import HttpResponseRedirect, JsonResponse
from django.shortcuts import get_object_or_404
from django.urls import NoReverseMatch, reverse
from django.utils import timezone
from django.utils.decorators import method_decorator
from django.views import View
from django.views.decorators.csrf import ensure_csrf_cookie
from django.views.generic import FormView, TemplateView

from netbox_sync.report import sanitize_text
from netbox_sync.vuln.feeds import DEFAULT_FEED_URLS
from .configuration_views import SuperuserRequiredMixin
from .constants import QUEUE_NAME
from .models import (
    DeviceVulnerability, VulnerabilityAdvisory, VulnerabilityScanRun,
    VulnerabilitySource,
)
from .ui_context import control_center_context
from .views import ContentTypePermissionRequiredMixin, _notify
from .vuln_forms import VulnerabilityScheduleForm, VulnerabilitySourceForm
from .vuln_models import VULN_FINDING_STATUS_CHOICES, VULN_PROVIDER_CREDENTIAL_KINDS
from .vuln_services import VulnerabilityService


def _vuln_url(name="vulnerabilities", *args):
    try:
        return reverse("plugins:netbox_sync_plugin:" + name, args=args or None)
    except NoReverseMatch:
        return reverse(name, args=args or None)


def _severity_order_expr():
    return Case(
        When(advisory__is_kev=True, then=Value(0)),
        When(advisory__severity="critical", then=Value(1)),
        When(advisory__severity="high", then=Value(2)),
        When(advisory__severity="medium", then=Value(3)),
        When(advisory__severity="low", then=Value(4)),
        default=Value(5),
        output_field=IntegerField(),
    )


def _safe_redirect_target(request, fallback):
    candidate = str(request.POST.get("next") or "").strip()
    if candidate.startswith("/") and not candidate.startswith("//"):
        return candidate
    return fallback


class VulnerabilityViewerMixin(ContentTypePermissionRequiredMixin):
    """Allow read-only operators (view_syncrun or view_devicevulnerability) and superusers."""

    def get_required_permission(self):
        return "netbox_sync_plugin.view_devicevulnerability"

    def has_permission(self):
        user = self.request.user
        if not user.is_authenticated:
            return False
        return bool(
            user.is_superuser
            or user.has_perm("netbox_sync_plugin.view_devicevulnerability")
            or user.has_perm("netbox_sync_plugin.view_syncrun")
        )


@method_decorator(ensure_csrf_cookie, name="dispatch")
class VulnerabilitiesView(VulnerabilityViewerMixin, TemplateView):
    """Main Vulnerabilities tab with KPI strip, filters, findings table, and scan schedule."""

    template_name = "netbox_sync_plugin/vulnerabilities.html"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        state = VulnerabilityService.get_state()
        service = VulnerabilityService()
        active_scan = service.has_active_scan()
        next_scan = service.next_scheduled_scan(state)

        sev = str(self.request.GET.get("severity") or "").strip().lower()
        status = str(self.request.GET.get("status") or "open").strip().lower()
        vendor = str(self.request.GET.get("vendor") or "").strip().lower()
        kev_only = str(self.request.GET.get("kev") or "").strip() == "1"
        query = str(self.request.GET.get("q") or "").strip()

        findings_qs = DeviceVulnerability.objects.select_related("advisory", "source")
        if status and status != "all":
            findings_qs = findings_qs.filter(status=status)
        if sev in ("critical", "high", "medium", "low"):
            findings_qs = findings_qs.filter(advisory__severity=sev)
        if vendor:
            findings_qs = findings_qs.filter(vendor__iexact=vendor)
        if kev_only:
            findings_qs = findings_qs.filter(advisory__is_kev=True)
        if query:
            findings_qs = findings_qs.filter(
                Q(device_name__icontains=query)
                | Q(advisory__cve_id__icontains=query)
                | Q(advisory__summary__icontains=query)
                | Q(vendor__icontains=query)
                | Q(model_name__icontains=query)
                | Q(site_name__icontains=query)
                | Q(detected_version__icontains=query)
            )
        ordered_qs = findings_qs.annotate(_sev_rank=_severity_order_expr()).order_by(
            "_sev_rank", "-advisory__cvss_score", "device_name", "advisory__cve_id"
        )
        paginator = Paginator(ordered_qs, 50)
        page_obj = paginator.get_page(self.request.GET.get("page") or 1)
        findings = list(page_obj.object_list)

        open_qs = DeviceVulnerability.objects.filter(status="open")
        open_total = open_qs.count()
        critical_count = open_qs.filter(advisory__severity="critical").count()
        high_count = open_qs.filter(advisory__severity="high").count()
        kev_count = open_qs.filter(advisory__is_kev=True).count()
        affected_assets = (
            open_qs.values("object_kind", "netbox_object_id").distinct().count()
        )
        vendor_breakdown = list(
            open_qs.exclude(vendor="")
            .values("vendor")
            .annotate(total=Count("id"))
            .order_by("-total", "vendor")
        )
        try:
            from .services import SyncService
            blocked_by_sync = SyncService().has_active_run()
        except Exception:
            blocked_by_sync = None
        sources = list(VulnerabilitySource.objects.select_related("credential").all())
        enabled_feeds = sum(1 for src in sources if src.enabled)
        recent_scans = list(
            VulnerabilityScanRun.objects.order_by("-queued_at", "-pk")[:10]
        )
        user = self.request.user
        is_superuser = bool(getattr(user, "is_superuser", False))
        can_run_scan = is_superuser or user.has_perm("netbox_sync_plugin.run_vulnerabilityscan")
        can_triage = is_superuser or user.has_perm("netbox_sync_plugin.triage_devicevulnerability")

        schedule_form = VulnerabilityScheduleForm(
            initial={
                "schedule_enabled": state.schedule_enabled,
                "interval_minutes": state.interval_minutes,
                "min_confidence": state.min_confidence,
                "retention_runs": state.retention_runs,
            }
        )

        context.update(control_center_context(self.request, active_tab="vulnerabilities"))
        requested_vtab = str(self.request.GET.get("vtab") or "findings").strip().lower()
        if requested_vtab not in ("findings", "feeds", "history"):
            requested_vtab = "findings"
        if requested_vtab == "feeds" and not is_superuser:
            requested_vtab = "findings"
        latest_scan = recent_scans[0] if recent_scans else None
        context.update({
            "state": state,
            "active_scan": active_scan,
            "latest_scan": latest_scan,
            "next_scan_at": next_scan,
            "open_total": open_total,
            "critical_count": critical_count,
            "high_count": high_count,
            "kev_count": kev_count,
            "affected_assets_count": affected_assets,
            "advisory_count": VulnerabilityAdvisory.objects.count(),
            "sources": sources,
            "enabled_feeds_count": enabled_feeds,
            "total_feeds_count": len(sources),
            "findings": findings,
            "page_obj": page_obj,
            "vendor_breakdown": vendor_breakdown,
            "blocked_by_sync": blocked_by_sync,
            "recent_scans": recent_scans,
            "filter_severity": sev,
            "filter_status": status,
            "filter_vendor": vendor,
            "filter_kev": kev_only,
            "filter_q": query,
            "triage_statuses": VULN_FINDING_STATUS_CHOICES,
            "can_run_scan": can_run_scan,
            "can_triage": can_triage,
            "is_superuser": is_superuser,
            "active_vtab": requested_vtab,
            "schedule_form": schedule_form,
            "scan_action": _vuln_url("vulnerability_scan"),
            "schedule_action": _vuln_url("vulnerability_schedule"),
            "feeds_url": _vuln_url("vulnerability_feeds") if is_superuser else "",
            "add_feed_url": _vuln_url("vulnerability_feed_add") if is_superuser else "",
            "vulnerabilities_url": _vuln_url("vulnerabilities"),
            "status_poll_url": _vuln_url("vulnerabilities_status"),
        })
        return context


class VulnerabilitiesStatusView(VulnerabilityViewerMixin, View):
    """Lightweight JSON polling endpoint while a vulnerability scan is queued/running."""

    http_method_names = ["get", "head", "options"]

    def get(self, request):
        active = VulnerabilityService().has_active_scan()
        latest = VulnerabilityScanRun.objects.order_by("-queued_at", "-pk").first()
        open_qs = DeviceVulnerability.objects.filter(status="open")
        return JsonResponse({
            "has_active": active is not None,
            "active_scan": (
                {
                    "id": active.pk,
                    "status": active.status,
                    "trigger": active.trigger,
                    "summary": sanitize_text(active.summary or ""),
                }
                if active
                else None
            ),
            "latest_scan": (
                {
                    "id": latest.pk,
                    "status": latest.status,
                    "summary": sanitize_text(latest.summary or ""),
                    "finished_at": latest.finished_at.isoformat() if latest.finished_at else None,
                }
                if latest
                else None
            ),
            "open_total": open_qs.count(),
            "critical_count": open_qs.filter(advisory__severity="critical").count(),
            "high_count": open_qs.filter(advisory__severity="high").count(),
            "kev_count": open_qs.filter(advisory__is_kev=True).count(),
        })


class RunVulnerabilityScanView(ContentTypePermissionRequiredMixin, View):
    """Enqueue an independent worker vulnerability scan via confirmed POST."""

    http_method_names = ["post", "options"]

    def get_required_permission(self):
        return "netbox_sync_plugin.run_vulnerabilityscan"

    def post(self, request):
        if request.POST.get("confirm") != "yes":
            _notify(request, messages.ERROR, "Confirmation is required to run a vulnerability scan.")
            return HttpResponseRedirect(_vuln_url("vulnerabilities"))


class CancelVulnerabilityScanView(ContentTypePermissionRequiredMixin, View):
    """Cancel one queued VulnerabilityScanRun via confirmed POST."""

    http_method_names = ["post", "options"]

    def get_required_permission(self):
        return "netbox_sync_plugin.run_vulnerabilityscan"

    def post(self, request, scan_id):
        fallback = _vuln_url("vulnerabilities")
        if request.POST.get("confirm") != "yes":
            _notify(request, messages.ERROR, "Confirmation is required to cancel a vulnerability scan.")
            return HttpResponseRedirect(_safe_redirect_target(request, fallback))
        try:
            scan = VulnerabilityService().cancel_queued_scan(
                scan_id, requester=request.user, confirm=True
            )
        except ValidationError as exc:
            _notify(request, messages.ERROR, "; ".join(exc.messages))
            return HttpResponseRedirect(_safe_redirect_target(request, fallback))
        if scan is None:
            _notify(request, messages.ERROR, "Vulnerability scan was not found.")
        elif scan.status == "cancelled":
            _notify(request, messages.SUCCESS, f"Queued Vulnerability Scan #{scan.pk} cancelled.")
        else:
            _notify(request, messages.INFO, f"Vulnerability Scan #{scan.pk} is {scan.status}.")
        return HttpResponseRedirect(_safe_redirect_target(request, fallback))
        try:
            scan = VulnerabilityService().enqueue_manual(requester=request.user, confirm=True)
        except ValidationError as exc:
            _notify(request, messages.ERROR, "; ".join(exc.messages))
            return HttpResponseRedirect(_vuln_url("vulnerabilities"))


class CancelVulnerabilityScanView(ContentTypePermissionRequiredMixin, View):
    """Cancel one queued VulnerabilityScanRun via confirmed POST."""

    http_method_names = ["post", "options"]

    def get_required_permission(self):
        return "netbox_sync_plugin.run_vulnerabilityscan"

    def post(self, request, scan_id):
        fallback = _vuln_url("vulnerabilities")
        if request.POST.get("confirm") != "yes":
            _notify(request, messages.ERROR, "Confirmation is required to cancel a vulnerability scan.")
            return HttpResponseRedirect(_safe_redirect_target(request, fallback))
        try:
            scan = VulnerabilityService().cancel_queued_scan(
                scan_id, requester=request.user, confirm=True
            )
        except ValidationError as exc:
            _notify(request, messages.ERROR, "; ".join(exc.messages))
            return HttpResponseRedirect(_safe_redirect_target(request, fallback))
        if scan is None:
            _notify(request, messages.ERROR, "Vulnerability scan was not found.")
        elif scan.status == "cancelled":
            _notify(request, messages.SUCCESS, f"Queued Vulnerability Scan #{scan.pk} cancelled.")
        else:
            _notify(request, messages.INFO, f"Vulnerability Scan #{scan.pk} is {scan.status}.")
        return HttpResponseRedirect(_safe_redirect_target(request, fallback))
        if scan.status == "failed":
            _notify(request, messages.ERROR, scan.summary or "Vulnerability scan failed to queue.")
        elif getattr(scan, "newly_enqueued", False):
            _notify(request, messages.SUCCESS, f"Vulnerability Scan #{scan.pk} queued in worker.")
        else:
            _notify(request, messages.INFO, f"Vulnerability Scan #{scan.pk} is already active.")
        return HttpResponseRedirect(_vuln_url("vulnerabilities"))


class CancelVulnerabilityScanView(ContentTypePermissionRequiredMixin, View):
    """Cancel one queued VulnerabilityScanRun via confirmed POST."""

    http_method_names = ["post", "options"]

    def get_required_permission(self):
        return "netbox_sync_plugin.run_vulnerabilityscan"

    def post(self, request, scan_id):
        fallback = _vuln_url("vulnerabilities")
        if request.POST.get("confirm") != "yes":
            _notify(request, messages.ERROR, "Confirmation is required to cancel a vulnerability scan.")
            return HttpResponseRedirect(_safe_redirect_target(request, fallback))
        try:
            scan = VulnerabilityService().cancel_queued_scan(
                scan_id, requester=request.user, confirm=True
            )
        except ValidationError as exc:
            _notify(request, messages.ERROR, "; ".join(exc.messages))
            return HttpResponseRedirect(_safe_redirect_target(request, fallback))
        if scan is None:
            _notify(request, messages.ERROR, "Vulnerability scan was not found.")
        elif scan.status == "cancelled":
            _notify(request, messages.SUCCESS, f"Queued Vulnerability Scan #{scan.pk} cancelled.")
        else:
            _notify(request, messages.INFO, f"Vulnerability Scan #{scan.pk} is {scan.status}.")
        return HttpResponseRedirect(_safe_redirect_target(request, fallback))


class VulnerabilityScheduleView(SuperuserRequiredMixin, View):
    """Save independent vulnerability scan interval/policy and reconcile RQ schedule."""

    http_method_names = ["post", "options"]

    def post(self, request):
        fallback = _vuln_url("vulnerabilities") + "?vtab=feeds"
        if request.POST.get("confirm") != "yes":
            _notify(request, messages.ERROR, "Confirmation is required to update scan schedule.")
            return HttpResponseRedirect(_safe_redirect_target(request, fallback))
        form = VulnerabilityScheduleForm(data=request.POST)
        if not form.is_valid():
            _notify(request, messages.ERROR, "Please fix invalid schedule values.")
            return HttpResponseRedirect(_safe_redirect_target(request, fallback))
        state = VulnerabilityService.get_state()
        state.schedule_enabled = bool(form.cleaned_data["schedule_enabled"])
        state.interval_minutes = int(form.cleaned_data["interval_minutes"])
        state.min_confidence = form.cleaned_data["min_confidence"]
        state.retention_runs = int(form.cleaned_data["retention_runs"])
        state.save(
            update_fields=(
                "schedule_enabled",
                "interval_minutes",
                "min_confidence",
                "retention_runs",
            )
        )
        VulnerabilityService().reconcile_schedule(state)
        if state.last_enqueue_error:
            _notify(request, messages.WARNING, f"Schedule saved, but RQ reconcile failed: {state.last_enqueue_error}")
        elif state.schedule_enabled:
            _notify(request, messages.SUCCESS, f"Automatic vulnerability scans scheduled every {state.interval_minutes} min.")
        else:
            _notify(request, messages.SUCCESS, "Automatic vulnerability scans disabled.")
        return HttpResponseRedirect(_safe_redirect_target(request, fallback))


class TriageFindingView(ContentTypePermissionRequiredMixin, View):
    """Record confirmed operator triage decision on one correlated finding."""

    http_method_names = ["post", "options"]

    def get_required_permission(self):
        return "netbox_sync_plugin.triage_devicevulnerability"

    def post(self, request, finding_uuid):
        if request.POST.get("confirm") != "yes":
            _notify(request, messages.ERROR, "Confirmation is required to update finding status.")
            return HttpResponseRedirect(_safe_redirect_target(request, _vuln_url("vulnerabilities")))
        finding = get_object_or_404(DeviceVulnerability.objects.select_related("advisory"), uuid=finding_uuid)
        new_status = str(request.POST.get("status") or "").strip().lower()
        valid_statuses = {choice[0] for choice in VULN_FINDING_STATUS_CHOICES}
        if new_status not in valid_statuses:
            _notify(request, messages.ERROR, "Select a valid triage status.")
            return HttpResponseRedirect(_safe_redirect_target(request, _vuln_url("vulnerabilities")))
        note = sanitize_text(str(request.POST.get("triage_note") or "").strip())[:500]
        finding.status = new_status
        finding.triage_note = note
        finding.triaged_by = request.user
        finding.triaged_at = timezone.now()
        finding.save(update_fields=("status", "triage_note", "triaged_by", "triaged_at"))
        _notify(
            request,
            messages.SUCCESS,
            f"Marked {finding.advisory.cve_id} on {finding.device_name} as {finding.get_status_display()}.",
        )
        return HttpResponseRedirect(_safe_redirect_target(request, _vuln_url("vulnerabilities")))


class VulnerabilityFeedsView(SuperuserRequiredMixin, TemplateView):
    """Superuser-only management page for passive advisory feeds."""

    template_name = "netbox_sync_plugin/vulnerability_feeds.html"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        sources = list(
            VulnerabilitySource.objects.select_related("credential")
            .annotate(open_findings=Count("findings", filter=Q(findings__status="open")))
            .order_by("provider", "name")
        )
        context.update(control_center_context(self.request, active_tab="vulnerabilities"))
        context.update({
            "sources": sources,
            "add_url": _vuln_url("vulnerability_feed_add"),
            "back_url": _vuln_url("vulnerabilities"),
        })
        return context


class VulnerabilityFeedFormView(SuperuserRequiredMixin, FormView):
    """Add or edit one passive VulnerabilitySource (secrets bound via SyncCredential)."""

    template_name = "netbox_sync_plugin/vulnerability_feed_form.html"
    form_class = VulnerabilitySourceForm

    def dispatch(self, request, *args, **kwargs):
        self.object = None
        if "object_uuid" in kwargs:
            self.object = get_object_or_404(
                VulnerabilitySource.objects.select_related("credential"),
                uuid=kwargs["object_uuid"],
            )
        return super().dispatch(request, *args, **kwargs)

    def get_form_kwargs(self):
        kwargs = super().get_form_kwargs()
        if self.object is not None:
            kwargs["instance"] = self.object
        return kwargs

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context.update(control_center_context(self.request, active_tab="vulnerabilities"))
        context.update({
            "editing": self.object is not None,
            "object": self.object,
            "default_urls": DEFAULT_FEED_URLS,
            "provider_credential_kinds": VULN_PROVIDER_CREDENTIAL_KINDS,
            "cancel_url": _vuln_url("vulnerability_feeds"),
        })
        return context

    def form_valid(self, form):
        if self.request.POST.get("confirm") != "yes":
            form.add_error(None, "Explicit confirmation is required to save feed changes.")
            return self.form_invalid(form)
        source = form.save()
        action = "updated" if self.object is not None else "created"
        _notify(self.request, messages.SUCCESS, f"Vulnerability feed '{source.name}' {action}.")
        return HttpResponseRedirect(_vuln_url("vulnerability_feeds"))


class VulnerabilityFeedProbeView(SuperuserRequiredMixin, View):
    """Queue a worker-only connectivity test for one VulnerabilitySource."""

    http_method_names = ["post", "options"]

    def post(self, request, object_uuid):
        fallback = _vuln_url("vulnerability_feeds")
        if request.POST.get("confirm") != "yes":
            _notify(request, messages.ERROR, "Confirmation is required to probe a feed.")
            return HttpResponseRedirect(_safe_redirect_target(request, fallback))
        source = get_object_or_404(VulnerabilitySource, uuid=object_uuid)
        try:
            from .jobs import SyncVulnerabilityProbeJob
            state = VulnerabilityService.get_state()
            job = SyncVulnerabilityProbeJob.enqueue(
                instance=state,
                user=request.user,
                queue_name=QUEUE_NAME,
                job_timeout=60,
                source_uuid=str(source.uuid),
            )
            _notify(request, messages.SUCCESS, f"Feed probe for '{source.name}' queued (Job #{job.pk}). Refresh in a moment.")
        except Exception as exc:
            _notify(request, messages.ERROR, sanitize_text(f"Could not queue probe: {type(exc).__name__}: {exc}"))
        return HttpResponseRedirect(_safe_redirect_target(request, fallback))


class VulnerabilityFeedToggleView(SuperuserRequiredMixin, View):
    """Enable or disable a passive VulnerabilitySource cleanly without deleting audit links."""

    http_method_names = ["post", "options"]

    def post(self, request, object_uuid):
        fallback = _vuln_url("vulnerability_feeds")
        if request.POST.get("confirm") != "yes":
            _notify(request, messages.ERROR, "Confirmation is required to toggle a feed.")
            return HttpResponseRedirect(_safe_redirect_target(request, fallback))
        source = get_object_or_404(VulnerabilitySource, uuid=object_uuid)
        source.enabled = not source.enabled
        source.save(update_fields=("enabled",))
        state_word = "enabled" if source.enabled else "disabled"
        _notify(request, messages.SUCCESS, f"Vulnerability feed '{source.name}' {state_word}.")
        return HttpResponseRedirect(_safe_redirect_target(request, fallback))


def serialize_vulnerability_query(request):
    """Shared read-only vulnerability serialization for JSON & DRF API endpoints."""
    qs = DeviceVulnerability.objects.select_related("advisory", "source")
    device = str(request.GET.get("device") or "").strip()
    device_id = str(request.GET.get("device_id") or "").strip()
    object_kind = str(request.GET.get("object_kind") or "").strip().lower()
    severity = str(request.GET.get("severity") or "").strip().lower()
    vendor = str(request.GET.get("vendor") or "").strip().lower()
    status = str(request.GET.get("status") or "open").strip().lower()
    cve = str(request.GET.get("cve") or "").strip().upper()
    if device:
        qs = qs.filter(device_name__icontains=device)
    if device_id.isdigit():
        qs = qs.filter(netbox_object_id=int(device_id))
    if object_kind in ("device", "vm"):
        qs = qs.filter(object_kind=object_kind)
    if severity in ("critical", "high", "medium", "low", "unknown"):
        qs = qs.filter(advisory__severity=severity)
    if vendor:
        qs = qs.filter(vendor__iexact=vendor)
    if status and status != "all":
        qs = qs.filter(status=status)
    if cve:
        qs = qs.filter(advisory__cve_id=cve)

    try:
        limit = min(max(int(request.GET.get("limit", 100)), 1), 250)
    except ValueError:
        limit = 100

    items = list(
        qs.annotate(_sev_rank=_severity_order_expr())
        .order_by("_sev_rank", "-advisory__cvss_score", "device_name", "advisory__cve_id")[:limit]
    )
    open_qs = DeviceVulnerability.objects.filter(status="open")
    return {
        "summary": {
            "open_total": open_qs.count(),
            "critical_count": open_qs.filter(advisory__severity="critical").count(),
            "high_count": open_qs.filter(advisory__severity="high").count(),
            "kev_count": open_qs.filter(advisory__is_kev=True).count(),
            "affected_assets": open_qs.values("object_kind", "netbox_object_id").distinct().count(),
        },
        "count": len(items),
        "results": [
            {
                "uuid": str(item.uuid),
                "cve_id": item.advisory.cve_id,
                "severity": item.advisory.severity,
                "cvss_score": float(item.advisory.cvss_score) if item.advisory.cvss_score is not None else None,
                "is_kev": item.advisory.is_kev,
                "object_kind": item.object_kind,
                "netbox_object_id": item.netbox_object_id,
                "device_name": item.device_name,
                "site_name": item.site_name,
                "role_name": item.role_name,
                "vendor": item.vendor,
                "model_name": item.model_name,
                "detected_version": item.detected_version,
                "match_confidence": item.match_confidence,
                "status": item.status,
                "remediation": item.advisory.remediation,
                "reference_url": item.advisory.reference_url,
                "summary": item.advisory.summary,
                "source": item.source.name if item.source else item.advisory.source_provider,
                "last_seen_at": item.last_seen_at.isoformat() if item.last_seen_at else None,
            }
            for item in items
        ],
    }


class VulnerabilityApiView(VulnerabilityViewerMixin, View):
    """Read-only JSON query view for session-authenticated operators."""

    http_method_names = ["get", "head", "options"]

    def get(self, request):
        return JsonResponse(serialize_vulnerability_query(request))
