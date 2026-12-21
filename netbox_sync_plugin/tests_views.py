"""Superuser-only connection-test requests; no network clients run in this module."""
from django.core.exceptions import ValidationError
from django.shortcuts import redirect
from django.views.generic import FormView

from .configuration import ConfigurationService
from .configuration_forms import ConnectionTestForm
from .configuration_views import SuperuserRequiredMixin, configuration_url
from .models import SyncConnectionTest, SyncConfigurationEvent
from .services import ConnectionTestService


class ConnectionTestView(SuperuserRequiredMixin, FormView):
    http_method_names = ("get", "post", "head", "options")
    template_name = "netbox_sync_plugin/connection_tests.html"
    form_class = ConnectionTestForm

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
        checks = SyncConnectionTest.objects.select_related(
            "revision", "requester").order_by("-created_at", "-pk")
        selected_target = self.request.GET.get("target", "")
        selected_status = self.request.GET.get("status", "")
        if selected_target in {"netbox", "assetexplorer", "vcenter", "redfish", "storage", "san_switch",
                               "cisco", "fortigate", "ruckus", "hikvision", "dahua", "unv",
                               "fortiweb", "fmc", "unifi"}:
            checks = checks.filter(target=selected_target)
        if selected_status in {"queued", "running", "succeeded", "failed", "unsupported"}:
            checks = checks.filter(status=selected_status)
        context.update(
            title="Connection tests",
            checks=checks[:100],
            selected_target=selected_target, selected_status=selected_status,
            history=SyncConfigurationEvent.objects.select_related("revision").filter(
                kind="test").order_by("-created_at")[:20],
            notice=self.request.session.pop("connection_test_notice", ""),
            statuses=("queued", "running", "succeeded", "failed", "unsupported"),
        )
        return context
