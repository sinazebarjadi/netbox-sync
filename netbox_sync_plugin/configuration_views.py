"""Superuser-only native configuration pages; all writes use confirmed POST."""
import os

from django.contrib import messages
from django.contrib.auth.mixins import AccessMixin
from django.core.exceptions import ImproperlyConfigured, ValidationError
from django.db import transaction
from django.http import Http404, HttpResponseRedirect
from django.middleware.csrf import get_token
from django.shortcuts import get_object_or_404
from django.urls import reverse
from django.views.generic import FormView, TemplateView, View

from .configuration import (
    ConfigurationService, ConfigurationValidationError, environment_import_guidance,
    queue_activation,
)
from .credentials import CredentialError, CredentialStore
from .forms import CollectorsForm, CredentialsForm, GeneralSettingsForm, MappingsForm
from .models import SyncConfigurationRevision, SyncCredential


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
        return super().get_context_data(title="General settings", **kwargs)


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
        return super().get_context_data(
            title="Import legacy environment configuration",
            heading="Review legacy environment settings",
            explanation=environment_import_guidance(),
            preview=ConfigurationService.import_preview(os.environ),
            action=configuration_url("import_configuration"), **kwargs)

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
        revisions = list(SyncConfigurationRevision.objects.select_related("created_by").all()[:100])
        context.update(revisions=revisions, current=ConfigurationService().current(),
                       history=[{"revision": revision, "events": revision.events.all(),
                                 "diff": self.diff_for(revision)} for revision in revisions])
        return context

    @staticmethod
    def diff_for(revision):
        previous = SyncConfigurationRevision.objects.filter(number__lt=revision.number).order_by("-number").first()
        return ConfigurationService.diff(previous.payload if previous else {}, revision.payload)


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
