"""Superuser-only native configuration pages; all writes use confirmed POST."""
import json
import os

from django.contrib import messages
from django.contrib.auth.mixins import AccessMixin
from django.core.exceptions import ImproperlyConfigured, ValidationError
from django.db import transaction
from django.http import Http404, HttpResponse, HttpResponseRedirect
from django.middleware.csrf import get_token
from django.shortcuts import get_object_or_404
from django.urls import reverse
from django.utils import timezone
from django.views.generic import FormView, TemplateView, View

from .config_schema import redacted
from .configuration import (
    ConfigurationService, ConfigurationValidationError, environment_import_guidance,
    queue_activation,
)
from .configuration_forms import FRIENDLY_LABELS
from .credentials import CredentialError, CredentialStore
from .forms import CollectorsForm, CredentialsForm, GeneralSettingsForm, MappingsForm
from .models import SyncConfigurationRevision, SyncCredential
from .ui_context import control_center_context


def configuration_url(name):
    return reverse("plugins:netbox_sync_plugin:" + name)


class SuperuserRequiredMixin(AccessMixin):
    def dispatch(self, request, *args, **kwargs):
        get_token(request)
        if not request.user.is_authenticated:
            return self.handle_no_permission()
        if not request.user.is_superuser:
            return self.handle_no_permission()
        return super().dispatch(request, *args, **kwargs)


class ConfigurationFormView(SuperuserRequiredMixin, FormView):
    http_method_names = ("get", "post", "head", "options")
    form_class = None
    success_name = None

    def get_revision(self):
        selected = (self.request.POST.get("base_revision_id") if self.request.method == "POST"
                    else self.request.GET.get("revision"))
        if selected:
            candidate = SyncConfigurationRevision.objects.filter(uuid=selected).first()
            if candidate is not None:
                return candidate
        return ConfigurationService().current()

    def get_form_kwargs(self):
        kwargs = super().get_form_kwargs()
        kwargs["revision"] = self.get_revision()
        return kwargs

    def get_success_url(self):
        return configuration_url(self.success_name)

    def form_valid(self, form):
        try:
            revision = self.save_form(form)
        except ConfigurationValidationError as exc:
            for name, errors in exc.errors.items():
                for error in errors:
                    form.add_error(name if name in form.fields else None, error)
            if not exc.errors:
                form.add_error(None, "Configuration could not be saved.")
            return self.form_invalid(form)
        except (ValidationError, ImproperlyConfigured, CredentialError) as exc:
            if getattr(exc, "messages", None):
                form.add_error(None, exc.messages)
            else:
                form.add_error(None, "Configuration could not be saved. Review the selected revision and try again.")
            return self.form_invalid(form)
        if revision.status == "active":
            messages.success(self.request, "Configuration applied.")
        else:
            messages.success(self.request, "Configuration saved. Worker activation is pending.")
        return HttpResponseRedirect(self.get_success_url())

    def save_form(self, form):
        service = ConfigurationService()
        base = form.revision
        secret_versions = (service.version_references(base) or None) if base else None
        if secret_versions:
            # Legacy replacements are selected by the next changed configuration save.
            # Structured catalog pins always retain their exact historical version.
            for credential in SyncCredential.objects.filter(
                    name__in=secret_versions, current_version__isnull=False,
                    current_version__structured=False).select_related("current_version"):
                secret_versions[credential.name] = str(credential.current_version.uuid)
        revision = service.save(
            form.candidate_values(), self.request.user,
            form.cleaned_data.get("base_revision_id"),
            secret_versions=secret_versions,
            catalog_payload=base.catalog_payload or None if base else None)
        self.dispatch_activation(revision)
        return revision

    @staticmethod
    def dispatch_activation(revision):
        activation = revision.activations.filter(status="queued").order_by("-pk").first()
        if activation is not None:
            transaction.on_commit(lambda: queue_activation(activation.pk))


class GeneralSettingsView(ConfigurationFormView):
    form_class = GeneralSettingsForm
    template_name = "netbox_sync_plugin/configuration_form.html"
    success_name = "general_settings"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(title="Settings", **kwargs)
        context.update(control_center_context(self.request, active_tab="settings"))
        try:
            from .vuln_forms import VulnerabilityProxyForm
            from .vuln_services import VulnerabilityService
            v_state = VulnerabilityService.get_state()
            context["vuln_proxy_state"] = v_state
            context["vuln_proxy_form"] = VulnerabilityProxyForm(state=v_state)
            context["vuln_proxy_has_auth"] = bool(
                v_state.proxy_credential_id and v_state.proxy_credential.current_version_id
            )
            context["vuln_proxy_action"] = configuration_url("vulnerability_proxy_settings")
        except Exception:
            context["vuln_proxy_form"] = None
        return context


class VulnerabilityProxySettingsView(SuperuserRequiredMixin, View):
    """Save or clear authenticated proxy used by worker when checking vendor feeds."""

    http_method_names = ("post", "options")

    def post(self, request):
        target = configuration_url("general_settings") + "?section=vuln-proxy"
        if request.POST.get("confirm") != "yes":
            messages.error(request, "Confirmation checkbox is required to update proxy settings.")
            return HttpResponseRedirect(target)
        from .vuln_forms import VulnerabilityProxyForm
        from .vuln_services import VulnerabilityService
        state = VulnerabilityService.get_state()
        form = VulnerabilityProxyForm(data=request.POST, state=state)
        if not form.is_valid():
            err_text = "; ".join(
                str(msg) for msgs in form.errors.values() for msg in msgs
            ) or "Invalid proxy configuration."
            messages.error(request, err_text)
            return HttpResponseRedirect(target)

        cleaned = form.cleaned_data
        if cleaned.get("clear_proxy"):
            state.proxy_url = ""
            state.proxy_credential = None
            state.save(update_fields=("proxy_url", "proxy_credential"))
            messages.success(request, "Vulnerability check proxy cleared.")
            return HttpResponseRedirect(target)

        proxy_url = cleaned.get("proxy_url", "").strip()
        proxy_user = cleaned.get("proxy_username", "").strip()
        proxy_pass = cleaned.get("proxy_password", "")
        selected_cred = cleaned.get("proxy_credential")

        if proxy_user and proxy_pass:
            try:
                cred = CredentialStore().replace_parts(
                    name="VULN_PROXY_AUTH",
                    kind="username_password",
                    parts={"username": proxy_user, "password": proxy_pass},
                    actor=request.user,
                )
            except (ImproperlyConfigured, CredentialError, ValueError) as exc:
                messages.error(request, f"Could not encrypt proxy credential: {exc}")
                return HttpResponseRedirect(target)
            state.proxy_credential = cred
        elif selected_cred is not None:
            state.proxy_credential = selected_cred
        elif not proxy_url:
            state.proxy_credential = None

        state.proxy_url = proxy_url
        state.save(update_fields=("proxy_url", "proxy_credential"))
        messages.success(request, "Vulnerability check proxy settings saved.")
        return HttpResponseRedirect(target)


class CollectorsView(ConfigurationFormView):
    form_class = CollectorsForm
    template_name = "netbox_sync_plugin/collectors.html"
    success_name = "collectors"


class MappingsView(ConfigurationFormView):
    form_class = MappingsForm
    template_name = "netbox_sync_plugin/mappings.html"
    success_name = "mappings"


class CredentialsView(ConfigurationFormView):
    form_class = CredentialsForm
    template_name = "netbox_sync_plugin/credentials.html"
    success_name = "credentials"

    def save_form(self, form):
        if self.request.POST.get("confirm") != "yes":
            form.add_error(None, "Explicit confirmation is required to replace credentials.")
            raise ValidationError("Credential replacement was not confirmed.")
        candidates = form.candidate_values()
        store = CredentialStore()
        with transaction.atomic():
            replaced = False
            for name in sorted(name for name in form._secret_names
                               if isinstance(candidates.get(name), str) and candidates[name]):
                store.replace(name, candidates[name], self.request.user)
                replaced = True
            if form.revision is None:
                class PendingCredentialSave:
                    status = "pending"
                    activations = SyncConfigurationRevision.objects.none()
                return PendingCredentialSave()
            return super().save_form(form)


class ImportConfigurationView(SuperuserRequiredMixin, TemplateView):
    http_method_names = ("get", "post", "head", "options")
    template_name = "netbox_sync_plugin/configuration_confirm.html"

    def dispatch(self, request, *args, **kwargs):
        if SyncConfigurationRevision.objects.exists():
            raise Http404("Environment import is no longer available.")
        return super().dispatch(request, *args, **kwargs)

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context.update(control_center_context(self.request, active_tab="settings"))
        context.update(
            title="Import legacy environment configuration",
            heading="Review legacy environment settings",
            explanation=environment_import_guidance(),
            preview=ConfigurationService.import_preview(os.environ),
            action=configuration_url("import_configuration"), **kwargs)
        return context

    def post(self, request):
        if request.POST.get("confirm") != "yes":
            messages.warning(request, "Environment import requires explicit confirmation.")
            return self.get(request)
        try:
            revision = ConfigurationService().environment_import(request.user, os.environ)
        except (ConfigurationValidationError, ImproperlyConfigured, CredentialError, ValidationError):
            messages.error(request, "Environment configuration could not be imported.")
            return self.get(request)
        ConfigurationFormView.dispatch_activation(revision)
        messages.success(request, "Environment configuration imported. Worker activation is pending.")
        return HttpResponseRedirect(configuration_url("configuration_history"))


class ConfigurationHistoryView(SuperuserRequiredMixin, TemplateView):
    http_method_names = ("get", "head", "options")
    template_name = "netbox_sync_plugin/configuration_history.html"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context.update(control_center_context(self.request, active_tab="audit", audit_subtab="history"))
        revisions = list(SyncConfigurationRevision.objects.select_related("created_by").all()[:100])
        history = []
        for revision in revisions:
            diff = self.diff_for(revision)
            history.append({
                "revision": revision,
                "events": revision.events.all(),
                "diff": diff,
                "friendly_diffs": self.friendly_diffs(diff),
            })
        context.update(
            revisions=revisions,
            current=ConfigurationService().current(),
            export_url=configuration_url("export_configuration"),
            history=history,
        )
        return context

    @staticmethod
    def _format_diff_value(value):
        if isinstance(value, dict) and "configured" in value and len(value) == 1:
            return "Configured (write-only)" if value["configured"] else "Unset"
        if isinstance(value, bool):
            return "Enabled" if value else "Disabled"
        if isinstance(value, list):
            if not value:
                return "None"
            if len(value) <= 4 and all(not isinstance(item, (list, dict)) for item in value):
                return ", ".join(str(item) for item in value)
            if len(value) <= 3:
                return ", ".join(
                    " -> ".join(str(part) for part in item) if isinstance(item, (list, tuple)) else str(item)
                    for item in value
                )
            return f"{len(value)} entries"
        if value in ("", None):
            return "Empty"
        return str(value)

    @classmethod
    def friendly_diffs(cls, diff):
        rows = []
        for key, pair in diff.items():
            left = cls._format_diff_value(pair.get("left"))
            right = cls._format_diff_value(pair.get("right"))
            label = FRIENDLY_LABELS.get(key) or key.replace("_", " ").title()
            kind = "added" if left in ("Empty", "None", "Unset") and right not in ("Empty", "None", "Unset") else (
                "removed" if right in ("Empty", "None", "Unset") and left not in ("Empty", "None", "Unset") else "changed"
            )
            rows.append({"key": key, "label": label, "kind": kind, "left": left, "right": right})
        return rows

    @staticmethod
    def diff_for(revision):
        previous = SyncConfigurationRevision.objects.filter(number__lt=revision.number).order_by("-number").first()
        return ConfigurationService.diff(previous.payload if previous else {}, revision.payload)


class ExportConfigurationView(SuperuserRequiredMixin, View):
    http_method_names = ("get", "options")

    def get(self, request):
        current = ConfigurationService().current()
        payload = {
            "exported_at": timezone.now().isoformat(),
            "revision_number": current.number if current else None,
            "revision_uuid": str(current.uuid) if current else None,
            "settings": redacted(current.payload) if current else {},
            "catalog": current.catalog_payload if current else {},
        }
        response = HttpResponse(
            json.dumps(payload, indent=2, sort_keys=True),
            content_type="application/json; charset=utf-8",
        )
        response["Content-Disposition"] = 'attachment; filename="netbox-sync-config-redacted.json"'
        return response


class RevisionActionView(SuperuserRequiredMixin, View):
    http_method_names = ("post", "options")

    def get_revision(self):
        return get_object_or_404(SyncConfigurationRevision, uuid=self.kwargs["revision_uuid"])

    def post(self, request, revision_uuid):
        if request.POST.get("confirm") != "yes":
            messages.warning(request, "This configuration action requires explicit confirmation.")
            return HttpResponseRedirect(configuration_url("configuration_history"))
        revision = self.get_revision()
        try:
            self.apply(revision)
        except (ValidationError, ConfigurationValidationError):
            messages.error(request, "The configuration action could not be completed.")
        else:
            messages.success(request, "The configuration action was saved.")
        return HttpResponseRedirect(configuration_url("configuration_history"))

    def apply(self, revision):
        raise NotImplementedError


class CloneRevisionView(RevisionActionView):
    def apply(self, revision):
        clone = ConfigurationService().save(
            revision.payload, self.request.user, ConfigurationService().current(), source="clone",
            secret_versions=ConfigurationService.version_references(revision) or None,
            catalog_payload=revision.catalog_payload or None)
        ConfigurationFormView.dispatch_activation(clone)


class RetryActivationView(RevisionActionView):
    def apply(self, revision):
        activation = ConfigurationService().retry_activation(revision, self.request.user)
        transaction.on_commit(lambda: queue_activation(activation.pk))


class ConnectionTestsPlaceholderView(SuperuserRequiredMixin, TemplateView):
    template_name = "netbox_sync_plugin/connection_tests_placeholder.html"
    http_method_names = ("get", "head", "options")
