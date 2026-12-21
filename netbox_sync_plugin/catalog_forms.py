"""Native object forms: no serialized mapping fields or returned secrets."""
from django import forms
from django.core.exceptions import ValidationError
from django.forms import formset_factory


class UUIDModelChoiceField(forms.ModelChoiceField):
    """Use stable public object UUIDs in selectors, never database primary keys."""
    def prepare_value(self, value):
        return str(value.uuid) if hasattr(value, "uuid") else super().prepare_value(value)

    def to_python(self, value):
        if value in self.empty_values:
            return None
        try:
            return self.queryset.get(uuid=value)
        except (ValidationError, ValueError, TypeError, self.queryset.model.DoesNotExist):
            raise ValidationError(self.error_messages["invalid_choice"], code="invalid_choice") from None

from .catalog_models import (
    COLLECTOR_FAMILY_CHOICES, CREDENTIAL_KINDS, MAPPING_KINDS, _validate_vcenter_hosts,
)
from .config_schema import FAMILY_SPECS, PUBLIC_SPECS, SECRET_SPECS
from .configuration_forms import WriteOnlyPasswordInput
from .models import SyncCollectorProfile, SyncCredential, SyncMapping


def secret_field():
    return forms.CharField(required=False, strip=False, max_length=500,
                           widget=WriteOnlyPasswordInput(attrs={"autocomplete": "new-password"}))


class CredentialForm(forms.Form):
    name = forms.CharField(label="Name", max_length=150)
    kind = forms.ChoiceField(label="Type", choices=CREDENTIAL_KINDS)
    username = forms.CharField(
        label="Username", required=False, max_length=200,
        widget=WriteOnlyPasswordInput(attrs={"autocomplete": "off"}))
    password = secret_field()
    value = secret_field()

    def __init__(self, *args, instance=None, rotating=False, **kwargs):
        self.instance = instance
        self.rotating = rotating
        if instance is not None:
            kwargs["initial"] = {**kwargs.get("initial", {}),
                                 "name": instance.name, "kind": instance.kind}
        super().__init__(*args, **kwargs)
        if instance and not rotating:
            self.fields["kind"].disabled = True
            self.fields["password"].help_text = "Retain the current write-only values when left blank."
        if rotating:
            self.fields["name"].disabled = True
            self.fields["kind"].disabled = True
            self.fields["username"].required = instance.kind == "username_password"
            self.fields["password"].required = instance.kind == "username_password"
            self.fields["value"].required = instance.kind != "username_password"
            self.fields["username"].initial = None
            self.fields["username"].help_text = "Enter the replacement username; existing values are write-only."

    def clean_name(self):
        name = self.cleaned_data["name"].strip()
        from .models import SyncCredential
        if name in SECRET_SPECS:
            raise ValidationError("This name is reserved for a legacy synchronization credential.")
        existing = SyncCredential.objects.filter(name=name)
        if self.instance:
            existing = existing.exclude(pk=self.instance.pk)
        if existing.exists():
            raise ValidationError("A credential with this name already exists.")
        return name

    def clean(self):
        cleaned = super().clean()
        kind = self.instance.kind if self.instance else cleaned.get("kind")
        if not kind:
            return cleaned
        if kind == "username_password":
            if self.instance and not self.rotating and bool(cleaned.get("username")) != bool(
                    cleaned.get("password")):
                self.add_error(None, "Enter both username and password to replace this credential.")
            if not cleaned.get("username") and (not self.instance or self.rotating):
                self.add_error("username", "Enter a username.")
            if not cleaned.get("password") and (not self.instance or self.rotating):
                self.add_error("password", "Enter a password.")
            if cleaned.get("value"):
                self.add_error("value", "Use username and password for this credential type.")
        else:
            if cleaned.get("username") or cleaned.get("password"):
                self.add_error(None, "API credentials use one write-only secret value.")
            if not cleaned.get("value") and (not self.instance or self.rotating):
                self.add_error("value", "Enter a write-only token or key.")
        cleaned["kind"] = kind
        return cleaned

    def changed_secret(self):
        kind = self.cleaned_data["kind"]
        if kind == "username_password":
            return (self.cleaned_data.get("username") or self.cleaned_data.get("password")), {
                "username": self.cleaned_data["username"], "password": self.cleaned_data["password"]}
        return bool(self.cleaned_data.get("value")), {"value": self.cleaned_data["value"]}


class GeneralCredentialsForm(forms.Form):
    netbox_credential = UUIDModelChoiceField(label="NetBox API credential", required=True,
                                               queryset=SyncCredential.objects.none())
    assetexplorer_credential = UUIDModelChoiceField(label="AssetExplorer API key", required=False,
                                                     queryset=SyncCredential.objects.none())
    vcenter_credential = UUIDModelChoiceField(label="vCenter credential", required=False,
                                              queryset=SyncCredential.objects.none())

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["netbox_credential"].queryset = SyncCredential.objects.filter(
            kind="api_token", current_version__isnull=False)
        self.fields["assetexplorer_credential"].queryset = SyncCredential.objects.filter(
            kind="api_key", current_version__isnull=False)
        self.fields["vcenter_credential"].queryset = SyncCredential.objects.filter(
            kind="username_password", current_version__isnull=False)
        from .catalog import CatalogService
        state = CatalogService.state()
        self.initial.update(netbox_credential=state.netbox_credential,
                            assetexplorer_credential=state.assetexplorer_credential,
                            vcenter_credential=state.vcenter_credential)


class AddressRowForm(forms.Form):
    address = forms.CharField(label="IPv4 address or range", max_length=120, required=False)

    def __init__(self, *args, family="redfish", **kwargs):
        self.family = family
        super().__init__(*args, **kwargs)
        if family == "vcenter":
            self.fields["address"].label = "vCenter host or IPv4"

    def clean_address(self):
        from .config_schema import _normalize_valid
        value = self.cleaned_data["address"].strip()
        if not value:
            return ""
        if self.family == "vcenter":
            return _validate_vcenter_hosts([value])[0]
        return _normalize_valid(PUBLIC_SPECS["BMC_RANGES"], [value])[0]


AddressFormSet = formset_factory(AddressRowForm, extra=0, min_num=1, max_num=1000, validate_max=True)


def collector_family_schemas():
    """Return UI metadata for every collector family so forms switch cleanly on family change."""
    schemas = {
        "vcenter": {
            "label": "vCenter",
            "default_port": 443,
            "address_mode": "vcenter",
            "address_label": "vCenter host / FQDN",
            "address_placeholder": "vcenter-hq.example.com",
            "address_help": "Add a hostname, FQDN, or IPv4 address for this vCenter instance. Multiple vCenters can be added as separate sources.",
            "extra_fields": ["dc_site_map", "cabling_enabled", "ethernet_enabled", "ilo_enabled"],
        }
    }
    for key, specs in FAMILY_SPECS.items():
        port_spec = next(
            spec for spec in PUBLIC_SPECS.values()
            if spec.family == key and spec.kind == "port" and spec.name != "FORTIGATE_SSH_PORT"
        )
        extra = []
        for port in PUBLIC_SPECS.values():
            if port.family == key and port.kind == "port" and port.name != port_spec.name:
                extra.append(f"additional_{port.name}")
        if key == "san_switch":
            extra.append("strict_host_key")
        elif key == "storage":
            extra.append("auth_hash")
        schemas[key] = {
            "label": specs["range"].category,
            "default_port": port_spec.default,
            "address_mode": "cidr",
            "address_label": "Target IPv4 addresses or CIDR ranges",
            "address_placeholder": "192.0.2.0/24 or 10.0.1.15",
            "address_help": "Add one IPv4 address or CIDR per chip, or paste a comma/newline list.",
            "extra_fields": extra,
        }
    return schemas


class CollectorForm(forms.Form):
    name = forms.CharField(label="Source name", max_length=100)
    family = forms.ChoiceField(label="Collector family", choices=COLLECTOR_FAMILY_CHOICES)
    enabled = forms.BooleanField(label="Enabled", required=False, initial=True)
    credential = UUIDModelChoiceField(
        label="Credential", queryset=SyncCredential.objects.none(),
        help_text="Select a username and password credential. Secret values are never displayed.")
    primary_port = forms.IntegerField(label="Primary port", min_value=1, max_value=65535)
    dc_site_map = forms.CharField(
        label="Datacenter to NetBox site overrides", required=False,
        help_text="Optional comma-separated datacenter:SiteName pairs (e.g. dc1:Site1, dc2:Site2).")
    cabling_enabled = forms.BooleanField(label="Sync host cabling", required=False, initial=True)
    ethernet_enabled = forms.BooleanField(label="Sync host Ethernet links", required=False, initial=True)
    ilo_enabled = forms.BooleanField(label="Sync host iLO/BMC links", required=False, initial=True)
    strict_host_key = forms.BooleanField(label="Strict SSH host key check", required=False, initial=False)
    auth_hash = forms.ChoiceField(
        label="Storage auth hash", required=False,
        choices=(("sha256", "SHA-256"), ("md5", "MD5")), initial="sha256")

    def __init__(self, *args, instance=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.instance = instance
        self.fields["credential"].queryset = SyncCredential.objects.filter(
            kind="username_password", current_version__isnull=False)
        family = (
            self.data.get("family")
            or kwargs.get("initial", {}).get("family")
            or (instance.family if instance else "redfish")
        )
        opts = dict(instance.options or {}) if instance else {}
        if family == "vcenter":
            self.fields["primary_port"].initial = instance.primary_port if instance else 443
            self.fields["primary_port"].help_text = "vCenter HTTPS API port (default: 443)."
            raw_pairs = opts.get("dc_site_map") or []
            if isinstance(raw_pairs, (list, tuple)):
                dc_str = ", ".join(
                    f"{row[0]}:{row[1]}" for row in raw_pairs if isinstance(row, (list, tuple)) and len(row) == 2
                )
            else:
                dc_str = str(raw_pairs or "")
            self.fields["dc_site_map"].initial = dc_str
            self.fields["cabling_enabled"].initial = bool(opts.get("cabling_enabled", True))
            self.fields["ethernet_enabled"].initial = bool(opts.get("ethernet_enabled", True))
            self.fields["ilo_enabled"].initial = bool(opts.get("ilo_enabled", True))
        elif family in FAMILY_SPECS:
            spec = next(spec for spec in PUBLIC_SPECS.values()
                        if spec.family == family and spec.kind == "port" and spec.name != "FORTIGATE_SSH_PORT")
            self.fields["primary_port"].initial = instance.primary_port if instance else spec.default
            self.fields["primary_port"].help_text = spec.help_text
            for port in PUBLIC_SPECS.values():
                if port.family == family and port.kind == "port" and port.name != spec.name:
                    self.fields["additional_" + port.name] = forms.IntegerField(
                        label="SSH CLI port" if port.name == "FORTIGATE_SSH_PORT" else port.name.replace("_", " ").title(),
                        min_value=1, max_value=65535,
                        required=False, initial=port.default, help_text=port.help_text)
                    if instance:
                        self.fields["additional_" + port.name].initial = instance.additional_ports.get(
                            port.name, port.default)
            if family == "san_switch":
                self.fields["strict_host_key"].initial = bool(opts.get("strict_host_key", False))
            if family == "storage":
                self.fields["auth_hash"].initial = opts.get("auth_hash") or "sha256"

    def clean(self):
        cleaned = super().clean()
        family = cleaned.get("family")
        cleaned["additional_ports"] = {
            name[len("additional_"):]: value
            for name, value in cleaned.items()
            if name.startswith("additional_") and value is not None
        }
        options = {}
        if family == "vcenter":
            options = {
                "dc_site_map": cleaned.get("dc_site_map", "").strip(),
                "cabling_enabled": bool(cleaned.get("cabling_enabled", True)),
                "ethernet_enabled": bool(cleaned.get("ethernet_enabled", True)),
                "ilo_enabled": bool(cleaned.get("ilo_enabled", True)),
            }
        elif family == "san_switch":
            options = {"strict_host_key": bool(cleaned.get("strict_host_key", False))}
        elif family == "storage":
            options = {"auth_hash": cleaned.get("auth_hash") or "sha256"}
        cleaned["options"] = options
        return cleaned


class MappingForm(forms.Form):
    kind = forms.ChoiceField(label="Mapping type", choices=MAPPING_KINDS)
    name = forms.CharField(label="Name", max_length=150)
    key = forms.CharField(label="Key / keyword", max_length=200)
    value = forms.CharField(label="Value", max_length=200)
    secondary_value = forms.CharField(label="Secondary address", max_length=200, required=False)
    position = forms.IntegerField(label="Order", min_value=0, initial=0, required=False)
    enabled = forms.BooleanField(label="Enabled", required=False, initial=True)

    def __init__(self, *args, fixed_kind=None, **kwargs):
        super().__init__(*args, **kwargs)
        if fixed_kind:
            self.fields["kind"].initial = fixed_kind
            self.fields["kind"].disabled = True
            self.fields["kind"].widget = forms.HiddenInput()
            self.fixed_kind = fixed_kind
        else:
            self.fixed_kind = None
        self.configure_labels(fixed_kind or self.initial.get("kind") or self.data.get("kind"))

    def configure_labels(self, kind):
        if kind == "site_keyword":
            self.fields["key"].label = "Keyword"
            self.fields["value"].label = "NetBox site"
        elif kind == "site_network":
            self.fields["key"].label = "IPv4 network"
            self.fields["value"].label = "NetBox site"
        elif kind == "ha_group":
            self.fields["key"].label = "VIP"
            self.fields["value"].label = "Primary address"
        elif kind == "default_role":
            self.fields["key"].label = "Role setting"
            self.fields["value"].label = "Default NetBox role"
        elif kind == "power_override":
            self.fields["key"].label = "Model keyword"
            self.fields["value"].label = "Default watts"

    def clean(self):
        cleaned = super().clean()
        kind = self.fixed_kind or cleaned.get("kind")
        cleaned["kind"] = kind
        cleaned["position"] = cleaned.get("position") or 0
        if kind in ("site_keyword", "site_network", "ha_group", "power_override"):
            self._validate_mapping_row(cleaned)
        elif kind == "default_role":
            self._validate_role(cleaned)
        return cleaned

    def _validate_mapping_row(self, cleaned):
        kind = cleaned.get("kind")
        if not kind:
            return
        candidate = SyncMapping(kind=kind, name=cleaned.get("name", ""), key=cleaned.get("key", ""),
                               value=cleaned.get("value", ""), secondary_value=cleaned.get("secondary_value", ""))
        try:
            candidate.clean()
        except ValidationError as exc:
            self.add_error(None, exc.messages)
        cleaned.update(key=candidate.key, value=candidate.value, secondary_value=candidate.secondary_value)

    def _validate_role(self, cleaned):
        key = cleaned.get("key")
        spec = PUBLIC_SPECS.get(key)
        if not key or spec is None or not key.startswith("DEFAULT_") or key == "DEFAULT_SITE_NAME":
            self.add_error("key", "Select a supported role setting.")
        elif not cleaned.get("value"):
            self.add_error("value", "Enter a default role.")
