"""Superuser-only reusable configuration-object management."""
import json
import re

from django.contrib import messages
from django.core.exceptions import ImproperlyConfigured, ValidationError
from django.db import IntegrityError, transaction
from django.db.models import ProtectedError
from django.http import Http404, HttpResponseRedirect
from django.shortcuts import get_object_or_404
from django.urls import reverse
from django.views.generic import FormView, TemplateView, View

from .catalog import CatalogService, COLLECTOR_SECRET_NAMES
from .catalog_forms import (
    AddressFormSet, CollectorForm, CredentialForm, GeneralCredentialsForm, MappingForm,
    collector_family_schemas,
)
from .catalog_models import COLLECTOR_FAMILY_CHOICES
from .configuration import ConfigurationValidationError, queue_activation
from .configuration_views import (
    CollectorsView, ConfigurationFormView, CredentialsView, MappingsView,
    SuperuserRequiredMixin, configuration_url,
)
from .forms import CollectorsForm, CredentialsForm, MappingsForm
from .credentials import CredentialError, CredentialStore
from .models import (
    SyncCollectorProfile, SyncConfigurationRevision, SyncConfigurationState,
    SyncConnectionTest, SyncCredential, SyncMapping,
)
from .ui_context import control_center_context


def catalog_url(name, uuid=None):
    return reverse("plugins:netbox_sync_plugin:" + name, args=(uuid,) if uuid else None)


class CatalogListView(SuperuserRequiredMixin, TemplateView):
    template_name = "netbox_sync_plugin/catalog_list.html"
    resource = ""
    legacy_view = None
    legacy_form = None

    def post(self, request, *args, **kwargs):
        """Keep legacy form endpoints without allowing mixed object/form writes."""
        form = self.legacy_form(data=request.POST, revision=self.legacy_revision())
        allowed = set(form.fields) | {"csrfmiddlewaretoken", "confirm"}
        if self.resource == "collectors":
            allowed |= {name + "_action" for name in form._public_names}
        unknown = set(request.POST) - allowed
        if unknown:
            messages.error(request, "The submitted configuration contains unsupported fields.")
            return self.get(request, *args, **kwargs)
        view = self.legacy_view()
        view.setup(request, *args, **kwargs)
        return view.post(request, *args, **kwargs)

    def legacy_revision(self):
        from .configuration import ConfigurationService
        selected = self.request.POST.get("base_revision_id")
        if selected:
            revision = SyncConfigurationRevision.objects.filter(uuid=selected).first()
            if revision is not None:
                return revision
        return ConfigurationService().current()

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        tab_map = {"collectors": "sources", "credentials": "credentials", "mappings": "mappings"}
        context.update(control_center_context(self.request, active_tab=tab_map.get(self.resource, "sources")))
        if self.resource == "credentials":
            objects = SyncCredential.objects.prefetch_related("collector_profiles", "current_version")
            columns = ("Name", "Type", "Used by", "Status")
            rows = []
            for obj in objects:
                editable = obj.name not in ("NETBOX_TOKEN", "AE_API_KEY")
                rows.append({
                    "object": obj,
                    "values": (obj.name, obj.get_kind_display(), self.used_by(obj),
                               "Stored (write-only)" if obj.current_version_id else "Empty"),
                    "kind": obj.kind,
                    "kind_label": obj.get_kind_display(),
                    "used_by": self.used_by(obj),
                    "editable": editable,
                    "edit_url": catalog_url("credential_edit", obj.uuid) if editable else catalog_url("credential_rotate", obj.uuid),
                    "rotate_url": catalog_url("credential_rotate", obj.uuid),
                    "delete_url": catalog_url("credential_delete", obj.uuid),
                })
            add_url = catalog_url("credential_add")
            settings_url = catalog_url("general_credentials")
            context.update(
                general_credentials_form=GeneralCredentialsForm(),
                general_credentials_url=settings_url,
            )
        elif self.resource == "collectors":
            objects = CatalogService.ordered_profiles()
            latest_tests = {}
            for check in SyncConnectionTest.objects.order_by("-created_at", "-pk")[:50]:
                latest_tests.setdefault(check.target, check)
            columns = ("Name", "Family", "Credential", "Targets", "Status")
            rows = []
            for obj in objects:
                ports = [f"{obj.primary_port}"]
                for port_name, port_val in sorted((obj.additional_ports or {}).items()):
                    label = "SSH" if port_name == "FORTIGATE_SSH_PORT" else port_name
                    ports.append(f"{label}:{port_val}")
                last_probe = latest_tests.get(obj.family)
                rows.append({
                    "object": obj,
                    "values": (obj.name, obj.get_family_display(), obj.credential.name,
                               len(obj.addresses), "Enabled" if obj.enabled else "Disabled"),
                    "family_label": obj.get_family_display(),
                    "ports_summary": " / ".join(ports),
                    "last_probe": last_probe,
                    "editable": True,
                    "edit_url": catalog_url("collector_edit", obj.uuid),
                    "delete_url": catalog_url("collector_delete", obj.uuid),
                    "run_url": catalog_url("collector_run", obj.uuid),
                    "test_url": configuration_url("connection_tests") + f"?target={obj.family}" + (
                        f"&address={obj.addresses[0]}" if obj.addresses and obj.family == "vcenter" else ""
                    ),
                })
            add_url = catalog_url("collector_add")
            settings_url = None
            context.update(
                family_choices=COLLECTOR_FAMILY_CHOICES,
                selected_family=self.request.GET.get("family", "all"),
                family_schemas=collector_family_schemas(),
            )
        else:
            kinds = dict(SyncMapping._meta.get_field("kind").choices)
            selected = self.request.GET.get("kind", "site_keyword")
            if selected not in kinds:
                raise Http404
            objects = SyncMapping.objects.filter(kind=selected)
            columns = ("Name", "Key", "Value", "Order", "Status")
            rows = [{
                "object": obj,
                "values": (obj.name, obj.key, obj.value, obj.position,
                           "Enabled" if obj.enabled else "Disabled"),
                "editable": True,
                "edit_url": catalog_url("mapping_edit", obj.uuid),
                "delete_url": catalog_url("mapping_delete", obj.uuid),
            } for obj in objects]
            add_url = catalog_url("mapping_add") + "?kind=" + selected
            settings_url = None
            context.update(mapping_kinds=kinds, selected_kind=selected)
        context.update(resource=self.resource, title=self.resource.title(), columns=columns, rows=rows,
                       add_url=add_url, settings_url=settings_url)
        return context

    @staticmethod
    def used_by(credential):
        count = credential.collector_profiles.count()
        if count:
            return f"{count} collector{'s' if count != 1 else ''}"
        state = SyncConfigurationState.objects.filter(key="default").first()
        if state and state.netbox_credential_id == credential.pk:
            return "NetBox settings"
        if state and state.assetexplorer_credential_id == credential.pk:
            return "AssetExplorer settings"
        if state and state.vcenter_credential_id == credential.pk:
            return "vCenter settings"
        if credential.name in ("NETBOX_TOKEN", "AE_API_KEY"):
            return "Legacy configuration"
        return "Not currently used"


class CollectorCatalogView(CatalogListView):
    resource = "collectors"
    legacy_view = CollectorsView
    legacy_form = CollectorsForm


class MappingCatalogView(CatalogListView):
    resource = "mappings"
    legacy_view = MappingsView
    legacy_form = MappingsForm


class CredentialCatalogView(CatalogListView):
    resource = "credentials"
    legacy_view = CredentialsView
    legacy_form = CredentialsForm


class CatalogFormView(SuperuserRequiredMixin, FormView):
    template_name = "netbox_sync_plugin/catalog_object_form.html"
    form_class = None
    resource = ""
    success_name = ""

    def dispatch(self, request, *args, **kwargs):
        self.object = self.get_object() if kwargs.get("object_uuid") else None
        return super().dispatch(request, *args, **kwargs)

    def get_object(self):
        raise Http404

    def get_success_url(self):
        return catalog_url(self.success_name)

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        tab_map = {"collector profile": "sources", "credential": "credentials",
                   "general API credentials": "credentials", "mapping": "mappings"}
        context.update(control_center_context(self.request, active_tab=tab_map.get(self.resource, "sources")))
        context.update(title=self.page_title(), resource=self.resource,
                       rotating=getattr(self, "rotating", False), base_revision=self.base_revision())
        return context

    def page_title(self):
        return ("Edit " if self.object else "Add ") + self.resource

    def base_revision(self):
        from .configuration import ConfigurationService
        return ConfigurationService().current()

    def reject_unknown_fields(self):
        allowed = set(self.get_form().fields) | {"csrfmiddlewaretoken", "confirm", "base_revision_id"}
        if isinstance(self, CollectorObjectView):
            allowed.add("add_address")
            allowed |= {name for name in self.request.POST if re.fullmatch(
                r"addresses-(?:TOTAL_FORMS|INITIAL_FORMS|MIN_NUM_FORMS|MAX_NUM_FORMS)", name)}
            try:
                total_forms = int(self.request.POST.get("addresses-TOTAL_FORMS", "0"))
                if not 0 <= total_forms <= 1000:
                    raise ValueError
            except (TypeError, ValueError):
                total_forms = -1
            allowed |= {f"addresses-{index}-address" for index in range(max(total_forms, 0))}
        if set(self.request.POST) - allowed:
            form = self.get_form()
            form.add_error(None, "The submitted configuration contains unsupported fields.")
            return self.form_invalid(form)
        return None

    def post(self, request, *args, **kwargs):
        rejected = self.reject_unknown_fields()
        if rejected is not None:
            return rejected
        return super().post(request, *args, **kwargs)

    def get_form_kwargs(self):
        kwargs = super().get_form_kwargs()
        kwargs["instance"] = self.object
        if hasattr(self, "rotating"):
            kwargs["rotating"] = self.rotating
        return kwargs

    def form_valid(self, form):
        try:
            with transaction.atomic():
                self.save_object(form)
        except ConfigurationValidationError as exc:
            for name, errors in exc.errors.items():
                for error in errors:
                    form.add_error(name if name in form.fields else None, error)
            if not exc.errors:
                form.add_error(None, "Configuration could not be saved.")
            return self.form_invalid(form)
        except ValidationError as exc:
            form.add_error(None, getattr(exc, "messages", None) or
                           "The object could not be saved. Review its fields and configuration state.")
            return self.form_invalid(form)
        except (IntegrityError, CredentialError, ImproperlyConfigured):
            form.add_error(None, "The object could not be saved. Review its fields and configuration state.")
            return self.form_invalid(form)
        return HttpResponseRedirect(self.get_success_url())

    def save_revision(self):
        revision = CatalogService().save_revision(self.request.user, self.base_revision())
        activation = revision.activations.filter(status="queued").order_by("-pk").first()
        if activation:
            transaction.on_commit(lambda: queue_activation(activation.pk))
        return revision

    def confirmed(self):
        return self.request.POST.get("confirm") == "yes"


class CredentialObjectView(CatalogFormView):
    form_class = CredentialForm
    resource = "credential"
    success_name = "credentials"
    template_name = "netbox_sync_plugin/credential_form.html"

    def get_object(self):
        from .config_schema import SECRET_SPECS
        return get_object_or_404(
            SyncCredential.objects.exclude(name__in=SECRET_SPECS), uuid=self.kwargs["object_uuid"])

    def save_object(self, form):
        if not self.confirmed():
            raise ValidationError("Credential changes require explicit confirmation.")
        kind = self.object.kind if self.object else form.cleaned_data["kind"]
        changed, parts = form.changed_secret()
        if self.object and not changed:
            self.object.name = form.cleaned_data["name"]
            self.object.save(update_fields=("name",))
            messages.success(self.request, "Credential name saved; its secret value was retained.")
            return
        if self.object:
            # Keep collector/general foreign keys on the same public identity when a
            # rename and write-only replacement are submitted together.
            CredentialStore().replace_parts(self.object.name, kind, parts, self.request.user)
            self.object.name = form.cleaned_data["name"]
            self.object.save(update_fields=("name",))
        else:
            self.object = CredentialStore().replace_parts(
                form.cleaned_data["name"], kind, parts, self.request.user)
        messages.success(self.request, "Credential saved as a new encrypted version.")


class CredentialRotationView(CredentialObjectView):
    rotating = True

    def page_title(self):
        return "Rotate " + self.object.name

    def save_object(self, form):
        if not self.confirmed():
            raise ValidationError("Credential rotation requires explicit confirmation.")
        changed, parts = form.changed_secret()
        CredentialStore().replace_parts(self.object.name, self.object.kind, parts, self.request.user)
        messages.success(self.request, "Credential rotated. Collector saves will select the new version.")


class GeneralCredentialsView(CatalogFormView):
    form_class = GeneralCredentialsForm
    resource = "general API credentials"
    success_name = "credentials"

    def get_form_kwargs(self):
        kwargs = super(CatalogFormView, self).get_form_kwargs()
        return kwargs

    def page_title(self):
        return "General API credentials"

    def save_object(self, form):
        if not self.confirmed():
            raise ValidationError("Configuration changes require explicit confirmation.")
        state = CatalogService.state()
        state.netbox_credential = form.cleaned_data["netbox_credential"]
        state.assetexplorer_credential = form.cleaned_data["assetexplorer_credential"]
        state.vcenter_credential = form.cleaned_data["vcenter_credential"]
        state.save(update_fields=("netbox_credential", "assetexplorer_credential", "vcenter_credential"))
        self.save_revision()


class CollectorObjectView(CatalogFormView):
    form_class = CollectorForm
    resource = "collector profile"
    success_name = "collectors"

    def get_object(self):
        return get_object_or_404(SyncCollectorProfile.objects.select_related("credential"),
                                 uuid=self.kwargs["object_uuid"])

    def _current_family(self):
        return (
            self.request.POST.get("family")
            or self.request.GET.get("family")
            or (self.object.family if self.object else "redfish")
        )

    def get_initial(self):
        if self.object:
            return {name: getattr(self.object, name) for name in (
                "name", "family", "enabled", "credential", "primary_port", "position")}
        family = self.request.GET.get("family")
        return {"family": family} if family else {}

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        family = self._current_family()
        if "address_formset" not in context:
            initial = [{"address": address} for address in self.object.addresses] if self.object else [{}]
            context["address_formset"] = AddressFormSet(
                initial=initial, prefix="addresses", form_kwargs={"family": family})
        context["family_schemas"] = collector_family_schemas()
        context["current_family"] = family
        return context

    def post(self, request, *args, **kwargs):
        rejected = self.reject_unknown_fields()
        if rejected is not None:
            return rejected
        form = self.get_form()
        family = request.POST.get("family") or (self.object.family if self.object else "redfish")
        addresses = AddressFormSet(request.POST, prefix="addresses", form_kwargs={"family": family})
        if "add_address" in request.POST:
            data = request.POST.copy()
            try:
                total_forms = int(data["addresses-TOTAL_FORMS"])
                if total_forms < 0 or total_forms >= 1000:
                    raise ValueError
            except (KeyError, TypeError, ValueError):
                form.add_error(None, "The address rows could not be read. Reload the form and try again.")
                return self.render_to_response(self.get_context_data(form=form, address_formset=addresses))
            data["addresses-TOTAL_FORMS"] = str(total_forms + 1)
            addresses = AddressFormSet(data, prefix="addresses", form_kwargs={"family": family})
            return self.render_to_response(self.get_context_data(form=form, address_formset=addresses))
        if form.is_valid() and addresses.is_valid():
            rows = [row.cleaned_data["address"] for row in addresses if row.cleaned_data.get("address")]
            if not rows and form.cleaned_data["enabled"]:
                msg = ("Add a vCenter hostname or IPv4 address, or disable this source."
                       if family == "vcenter"
                       else "Add at least one IPv4 address or range, or disable the collector.")
                form.add_error(None, msg)
                return self.render_to_response(self.get_context_data(form=form, address_formset=addresses))
            form.cleaned_data["addresses"] = rows
            return self.form_valid(form)
        return self.render_to_response(self.get_context_data(form=form, address_formset=addresses))

    def save_object(self, form):
        if not self.confirmed():
            raise ValidationError("Configuration changes require explicit confirmation.")
        values = form.cleaned_data.copy()
        self.object = self.object or SyncCollectorProfile()
        for name in ("name", "family", "enabled", "credential", "addresses",
                     "primary_port", "additional_ports", "options"):
            setattr(self.object, name, values[name])
        self.object.full_clean()
        self.object.save()
        self.save_revision()


class MappingObjectView(CatalogFormView):
    form_class = MappingForm
    resource = "mapping"
    success_name = "mappings"

    def get_object(self):
        return get_object_or_404(SyncMapping, uuid=self.kwargs["object_uuid"])

    def get_initial(self):
        if self.object:
            return {name: getattr(self.object, name) for name in (
                "kind", "name", "key", "value", "secondary_value", "position", "enabled")}
        return {"kind": self.request.GET.get("kind", "site_keyword")}

    def get_form_kwargs(self):
        kwargs = super().get_form_kwargs()
        kwargs.pop("instance", None)
        kind = self.object.kind if self.object else self.request.GET.get("kind") or self.request.POST.get("kind")
        kwargs["fixed_kind"] = kind
        self.selected_kind = kind
        return kwargs

    def get_success_url(self):
        return catalog_url("mappings") + "?kind=" + self.selected_kind

    def save_object(self, form):
        if not self.confirmed():
            raise ValidationError("Configuration changes require explicit confirmation.")
        self.object = self.object or SyncMapping()
        for name in ("kind", "name", "key", "value", "secondary_value", "position", "enabled"):
            setattr(self.object, name, form.cleaned_data[name])
        self.object.full_clean()
        self.object.save()
        self.save_revision()


class CatalogDeleteView(SuperuserRequiredMixin, View):
    http_method_names = ("post", "options")
    model = None
    success_name = ""

    def post(self, request, object_uuid):
        obj = get_object_or_404(self.model, uuid=object_uuid)
        if request.POST.get("confirm") != "yes":
            messages.warning(request, "Deletion requires explicit confirmation.")
            return HttpResponseRedirect(catalog_url(self.success_name))
        try:
            with transaction.atomic():
                if isinstance(obj, SyncCredential):
                    if (obj.collector_profiles.exists()
                            or SyncConfigurationState.objects.filter(key="default", netbox_credential=obj).exists()
                            or SyncConfigurationState.objects.filter(key="default", assetexplorer_credential=obj).exists()
                            or SyncConfigurationState.objects.filter(key="default", vcenter_credential=obj).exists()):
                        raise ProtectedError("Credential is in use", [obj])
                    if obj.versions.exists():
                        messages.error(request, "Legacy or versioned credentials are retained for history and cannot be deleted.")
                        return HttpResponseRedirect(catalog_url(self.success_name))
                obj.delete()
                from .configuration import ConfigurationService
                CatalogService().save_revision(request.user, ConfigurationService().current())
        except ProtectedError:
            messages.error(request, "This credential is used by a collector or settings and cannot be deleted.")
        except (ValidationError, ConfigurationValidationError):
            messages.error(request, "The object could not be deleted without invalidating configuration.")
        return HttpResponseRedirect(catalog_url(self.success_name))


class CredentialDeleteView(CatalogDeleteView):
    model = SyncCredential
    success_name = "credentials"


class CollectorDeleteView(CatalogDeleteView):
    model = SyncCollectorProfile
    success_name = "collectors"


class MappingDeleteView(CatalogDeleteView):
    model = SyncMapping
    success_name = "mappings"
