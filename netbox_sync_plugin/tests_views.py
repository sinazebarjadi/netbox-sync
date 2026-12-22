"""Superuser-only connection-test requests; no network clients run in this module."""
import json

from django.core.exceptions import ValidationError
from django.http import JsonResponse
from django.shortcuts import redirect
from django.views import View
from django.views.generic import FormView

from .config_schema import to_environment
from .configuration import ConfigurationService
from .configuration_forms import ConnectionTestForm
from .configuration_views import SuperuserRequiredMixin, configuration_url
from .models import SyncConnectionTest, SyncConfigurationEvent
from .services import ConnectionTestService
from .testing import ConnectionProbe, candidate_addresses
from .ui_context import control_center_context


class ConnectionTestView(SuperuserRequiredMixin, FormView):
    http_method_names = ("get", "post", "head", "options")
    template_name = "netbox_sync_plugin/connection_tests.html"
    form_class = ConnectionTestForm

    def get_initial(self):
        initial = super().get_initial()
        if self.request.method == "GET":
            if self.request.GET.get("target"):
                initial["target"] = self.request.GET.get("target")
            if self.request.GET.get("address"):
                initial["address"] = self.request.GET.get("address")
        return initial

    def get_form_kwargs(self):
        kwargs = super().get_form_kwargs()
        kwargs["revision"] = ConfigurationService().current()
        return kwargs

    def form_valid(self, form):
        if self.request.POST.get("confirm") != "yes":
            form.add_error(None, "Explicit confirmation is required for a connection test.")
            return self.form_invalid(form)
        try:
            check = ConnectionTestService().enqueue(
                form.cleaned_data["target"], form.cleaned_data["selected_addresses"],
                self.request.user, True)
        except ValidationError as exc:
            form.add_error(None, exc.messages)
            return self.form_invalid(form)
        check = SyncConnectionTest.objects.filter(pk=check.pk).first()
        if check is None:
            form.add_error(None, "Connection check could not be queued.")
            return self.form_invalid(form)
        if check.status == "failed":
            form.add_error(None, check.summary)
            return self.form_invalid(form)
        if getattr(check, "newly_enqueued", False):
            self.request.session["connection_test_notice"] = "Connection test queued."
        else:
            self.request.session["connection_test_notice"] = (
                "An equivalent connection test is already queued.")
        return redirect(configuration_url("connection_tests"))

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context.update(control_center_context(self.request, active_tab="audit", audit_subtab="probes"))
        checks = SyncConnectionTest.objects.select_related(
            "revision", "requester").order_by("-created_at", "-pk")
        selected_target = self.request.GET.get("target", "")
        selected_status = self.request.GET.get("status", "")
        if selected_target in {"netbox", "assetexplorer", "vcenter", "redfish", "storage", "san_switch",
                               "cisco", "fortigate", "ruckus", "hikvision", "dahua", "unv",
                               "fortiweb", "fmc", "unifi", "mikrotik"}:
            checks = checks.filter(target=selected_target)
        if selected_status in {"queued", "running", "succeeded", "failed", "unsupported"}:
            checks = checks.filter(status=selected_status)
        revision = ConfigurationService().current()
        candidates = {}
        if revision is not None:
            env, _ = to_environment(revision.payload, {})
            for name, probe in ConnectionProbe.registry.items():
                if probe.range_name:
                    try:
                        candidates[name] = candidate_addresses(env.get(probe.range_name, ""), limit=5)
                    except Exception:
                        candidates[name] = []
                elif name == "vcenter":
                    entries = [p.split("=", 1)[1].strip() for p in str(env.get("VCENTERS", "")).split(",") if "=" in p]
                    candidates[name] = [h for h in entries if h]
                else:
                    candidates[name] = []
        context.update(
            title="Diagnostics & Connection Probes",
            checks=checks[:100],
            selected_target=selected_target, selected_status=selected_status,
            candidate_addresses=candidates,
            status_poll_url=configuration_url("connection_tests_status"),
            history=SyncConfigurationEvent.objects.select_related("revision").filter(
                kind="test").order_by("-created_at")[:20],
            notice=self.request.session.pop("connection_test_notice", ""),
            statuses=("queued", "running", "succeeded", "failed", "unsupported"),
        )
        return context


class ConnectionTestStatusView(SuperuserRequiredMixin, View):
    http_method_names = ("get", "options")

    def get(self, request):
        rows = SyncConnectionTest.objects.order_by("-created_at", "-pk")[:25]
        return JsonResponse({
            "has_active": any(r.status in ("queued", "running") for r in rows),
            "checks": [
                {
                    "id": r.pk,
                    "target": r.target,
                    "addresses": r.addresses,
                    "status": r.status,
                    "summary": r.summary,
                    "duration": (r.durations or {}).get("total_seconds"),
                }
                for r in rows
            ],
        })
