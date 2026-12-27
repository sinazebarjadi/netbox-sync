"""Read-only Operations pages and a separate confirmed POST execution boundary."""
import re

from django.contrib import messages
from django.contrib.messages.api import MessageFailure
from django.core.exceptions import ValidationError
from django.http import HttpResponseRedirect, JsonResponse
from django.shortcuts import get_object_or_404
from django.urls import NoReverseMatch, reverse
from django.views import View
from django.views.generic import TemplateView
from django.utils import timezone

from netbox_sync.report import sanitize_text
from .constants import RUN_STAGES, SINGLE_DEVICE_FAMILIES
from .health import InventoryHealth
from .models import SyncCollectorProfile, SyncRun, SyncState
from .services import SyncService
from .ui_context import control_center_context

try:
    from utilities.views import ContentTypePermissionRequiredMixin
except ImportError:
    from django.contrib.auth.mixins import AccessMixin

    class ContentTypePermissionRequiredMixin(AccessMixin):
        """Isolated-test fallback for NetBox's model permission mixin."""
        def has_permission(self):
            return self.request.user.has_perm(self.get_required_permission())

        def dispatch(self, request, *args, **kwargs):
            if not request.user.is_authenticated or not self.has_permission():
                return self.handle_no_permission()
            return super().dispatch(request, *args, **kwargs)


COMPLETED_STATUSES = ("succeeded", "partial", "failed", "cancelled")


def operations_url():
    try:
        return reverse("plugins:netbox_sync_plugin:operations")
    except NoReverseMatch:
        return reverse("operations")


def current_health(request):
    """Health is restricted independently from permission to view private runs."""
    if not request.user.has_perm("dcim.view_device"):
        return None
    try:
        from dcim.models import Device
        return InventoryHealth.from_queryset(Device.objects.restrict(request.user, "view"))
    except (ImportError, AttributeError):
        return None


def _notify(request, level, text):
    try:
        messages.add_message(request, level, text)
    except MessageFailure:
        # Direct view unit tests do not install the session/message middleware.
        pass


class OperationsView(ContentTypePermissionRequiredMixin, TemplateView):
    template_name = "netbox_sync_plugin/operations.html"

    def get_required_permission(self):
        return "netbox_sync_plugin.view_syncrun"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        history_error = False
        try:
            runs = list(SyncRun.objects.filter(
                stage__in=RUN_STAGES,
                status__in=COMPLETED_STATUSES,
            ).order_by("-finished_at", "-pk")[:20])
        except Exception:
            runs = []
            history_error = True
        selected = None
        requested = self.request.GET.get("run", "")
        if requested.isdigit():
            selected = next((run for run in runs if run.pk == int(requested)), None)
        selected = selected or (runs[0] if runs else None)
        families = []
        issues = []
        if selected is not None:
            try:
                families = list(selected.families.all().order_by("family_key"))
                for family in families:
                    family.changes = family.created + family.updated + family.adopted
                issues = list(selected.issues.all().order_by("-pk")[:50])
            except Exception:
                history_error = True
        try:
            service = SyncService()
            state = SyncState.objects.first()
            active = service.has_active_run()
            next_scheduled = service.next_scheduled_run(state)
        except Exception:
            state = None
            active = None
            next_scheduled = None
            history_error = True
        heartbeat = getattr(state, "last_heartbeat", None)
        heartbeat_state = ("unavailable" if heartbeat is None else
                           "fresh" if timezone.now() - heartbeat <= timezone.timedelta(minutes=10)
                           else "stale")
        worker_state = getattr(active, "status", None) or (
            "active" if heartbeat_state == "fresh" else "idle")
        latest_success = next((run for run in runs if run.status == "succeeded"), None)
        context.update(control_center_context(self.request, active_tab="operations"))
        recent_targets = []
        try:
            for item in SyncRun.objects.filter(stage="single_device").exclude(target_ip="").order_by("-pk")[:15]:
                if item.target_ip not in recent_targets:
                    recent_targets.append(item.target_ip)
        except Exception:
            pass
        ip_re = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
        for issue in issues:
            match = ip_re.search(str(getattr(issue, "source", "") or "")) or ip_re.search(str(getattr(issue, "message", "") or ""))
            issue.resync_ip = match.group(0) if match else ""
            if issue.resync_ip and issue.resync_ip not in recent_targets:
                recent_targets.append(issue.resync_ip)
        context.update({
            "runs": runs,
            "selected_run": selected,
            "families": families,
            "issues": issues,
            "run_logs": self._selected_run_logs(selected),
            "recent_device_targets": recent_targets[:12],
            "status_poll_url": operations_url().replace("operations/", "operations/status/"),
            "state": state,
            "active_run": active,
            "next_scheduled_run": next_scheduled,
            "worker_state": worker_state,
            "heartbeat_state": heartbeat_state,
            "latest_success": latest_success,
            "history_error": history_error,
            "health": current_health(self.request),
            "can_run": self.request.user.has_perm("netbox_sync_plugin.run_syncrun"),
            "changes": ((selected.created + selected.updated + selected.adopted)
                        if selected else 0),
            "completion_percent": self._completion_percent(selected),
            "run_action": operations_url().replace("operations/", "run/"),
            "single_device_action": operations_url().replace("operations/", "sync-device/"),
            "single_device_families": SINGLE_DEVICE_FAMILIES,
            "cancel_run": (active if active and active.status in ("queued", "running")
                           else selected),
            "can_cancel": self.request.user.has_perm("netbox_sync_plugin.cancel_syncrun"),
            "cancel_action": (operations_url().replace("operations/", f"runs/{active.pk}/cancel/")
                              if active and active.status in ("queued", "running") else ""),
        })
        return context

    @staticmethod
    def _selected_run_logs(run, *, limit=400):
        if run is None:
            return []
        job = getattr(run, "job", None)
        entries = getattr(job, "log_entries", None) if job is not None else None
        if not isinstance(entries, list) or not entries:
            return []
        lines = []
        for entry in entries[-limit:]:
            if isinstance(entry, dict):
                message = sanitize_text(entry.get("message", ""))
            else:
                message = sanitize_text(str(entry))
            if message:
                lines.append(message)
        return lines

    @staticmethod
    def _completion_percent(run):
        if run is None or not run.discovered:
            return 0
        completed = run.created + run.updated + run.adopted + run.unchanged
        return min(100, round(completed * 100 / run.discovered))


class RunSyncView(ContentTypePermissionRequiredMixin, View):
    http_method_names = ("post", "options")

    def get_required_permission(self):
        return "netbox_sync_plugin.run_syncrun"

    def post(self, request):
        if request.POST.get("confirm") != "yes":
            _notify(request, messages.WARNING,
                    "Synchronization was not started. Explicit confirmation is required.")
            return HttpResponseRedirect(operations_url())
        mode = request.POST.get("mode", "pipeline").strip() or "pipeline"
        if mode not in ("pipeline", "discovery", "assetexplorer", "vcenter"):
            _notify(request, messages.WARNING, "Unsupported synchronization mode.")
            return HttpResponseRedirect(operations_url())
        try:
            if mode == "pipeline":
                run = SyncService().enqueue(trigger="manual", requester=request.user)
            elif mode == "discovery":
                run = SyncService().enqueue(
                    trigger="manual", requester=request.user,
                    include_assetexplorer=False, stage="discovery")
            elif mode == "vcenter":
                run = SyncService().enqueue(
                    trigger="manual", requester=request.user,
                    include_assetexplorer=False, stage="vcenter")
            else:
                run = SyncService().enqueue(
                    trigger="manual", requester=request.user,
                    include_assetexplorer=True, stage="assetexplorer")
        except Exception:
            _notify(request, messages.ERROR,
                    "Synchronization could not be queued. Check worker and queue status.")
        else:
            if run is None:
                _notify(request, messages.WARNING,
                        "Synchronization was not queued; no new job was created.")
                return HttpResponseRedirect(operations_url())
            if run.status == "failed":
                _notify(request, messages.ERROR,
                        "Synchronization could not be queued. Check worker and queue status.")
            elif not getattr(run, "newly_enqueued", False):
                _notify(request, messages.INFO,
                        f"Synchronization run {run.pk} is already {run.status}; no duplicate was created.")
            else:
                _notify(request, messages.SUCCESS,
                        f"Synchronization run {run.pk} was queued.")
        return HttpResponseRedirect(operations_url())


class SyncSingleDeviceView(ContentTypePermissionRequiredMixin, View):
    http_method_names = ("post", "options")

    def get_required_permission(self):
        return "netbox_sync_plugin.run_syncrun"

    def post(self, request):
        if request.POST.get("confirm") != "yes":
            _notify(request, messages.WARNING,
                    "Single-device synchronization was not started. Explicit confirmation is required.")
            return HttpResponseRedirect(operations_url())
        ip = (request.POST.get("ip") or "").strip()
        family = (request.POST.get("family") or "").strip()
        try:
            run = SyncService().enqueue(
                trigger="manual", requester=request.user,
                include_assetexplorer=False, stage="single_device",
                target_ip=ip, target_family=family)
        except ValidationError as exc:
            _notify(request, messages.WARNING, " ".join(exc.messages))
            return HttpResponseRedirect(operations_url())
        except Exception:
            _notify(request, messages.ERROR,
                    "Single-device synchronization could not be queued. Check worker and queue status.")
            return HttpResponseRedirect(operations_url())
        if run is None:
            _notify(request, messages.WARNING,
                    "Single-device synchronization was not queued; no new job was created.")
        elif run.status == "failed":
            _notify(request, messages.ERROR,
                    "Single-device synchronization could not be queued. Check worker and queue status.")
        elif not getattr(run, "newly_enqueued", False):
            _notify(request, messages.INFO,
                    f"Synchronization run {run.pk} is already {run.status}; no duplicate was created.")
        else:
            _notify(request, messages.SUCCESS,
                    f"Single-device synchronization run {run.pk} was queued for {ip}.")
        return HttpResponseRedirect(operations_url())


class OperationsStatusView(ContentTypePermissionRequiredMixin, View):
    http_method_names = ("get", "options")

    def get_required_permission(self):
        return "netbox_sync_plugin.view_syncrun"

    def get(self, request):
        active = SyncService().has_active_run()
        selected = None
        requested = request.GET.get("run", "")
        if requested.isdigit():
            selected = SyncRun.objects.filter(pk=int(requested)).first()
        selected = selected or active or SyncRun.objects.filter(
            stage__in=RUN_STAGES, status__in=COMPLETED_STATUSES
        ).order_by("-finished_at", "-pk").first()
        return JsonResponse({
            "has_active": bool(active and active.status in ("queued", "running")),
            "active_run": (
                {
                    "id": active.pk,
                    "status": active.status,
                    "stage": active.stage,
                    "target": active.target_ip,
                    "summary": active.summary,
                    "completion_percent": OperationsView._completion_percent(active),
                }
                if active else None
            ),
            "selected_run": (
                {
                    "id": selected.pk,
                    "status": selected.status,
                    "stage": selected.stage,
                    "summary": selected.summary,
                    "duration_seconds": selected.duration_seconds,
                    "logs": OperationsView._selected_run_logs(selected),
                }
                if selected else None
            ),
        })


class RunSourceView(ContentTypePermissionRequiredMixin, View):
    http_method_names = ("post", "options")

    def get_required_permission(self):
        return "netbox_sync_plugin.run_syncrun"

    def post(self, request, object_uuid):
        collectors_url = reverse("plugins:netbox_sync_plugin:collectors")
        if request.POST.get("confirm") != "yes":
            _notify(request, messages.WARNING, "Source synchronization requires explicit confirmation.")
            return HttpResponseRedirect(collectors_url)
        profile = get_object_or_404(SyncCollectorProfile, uuid=object_uuid)
        if not profile.enabled or not profile.addresses:
            _notify(request, messages.WARNING, f"Source '{profile.name}' is disabled or has no targets.")
            return HttpResponseRedirect(collectors_url)
        try:
            if profile.family == "vcenter":
                run = SyncService().enqueue(
                    trigger="manual", requester=request.user, include_assetexplorer=False,
                    stage="vcenter", target_ip=profile.addresses[0], target_family="vcenter")
            else:
                run = SyncService().enqueue(
                    trigger="manual", requester=request.user, include_assetexplorer=False,
                    stage="discovery", target_ip=str(profile.uuid), target_family=profile.family)
        except Exception:
            _notify(request, messages.ERROR, "Source synchronization could not be queued. Check worker status.")
            return HttpResponseRedirect(collectors_url)
        if run and run.status != "failed":
            _notify(request, messages.SUCCESS, f"Queued sync run {run.pk} for source '{profile.name}'.")
            return HttpResponseRedirect(operations_url())
        _notify(request, messages.ERROR, "Source synchronization could not be queued.")
        return HttpResponseRedirect(collectors_url)
