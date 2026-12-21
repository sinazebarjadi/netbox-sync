"""Native Django forms backed exclusively by the typed synchronizer schema."""
import json

from django import forms
from django.core.exceptions import ValidationError

from .config_schema import (
    FAMILY_SPECS, PUBLIC_SPECS, SECRET_SPECS, SETTING_SPECS,
    _normalize_valid, normalize, to_environment,
)


class WriteOnlyPasswordInput(forms.PasswordInput):
    def render(self, name, value, attrs=None, renderer=None):
        return super().render(name, None, attrs=attrs, renderer=renderer)


def _label(name):
    return name.replace("_", " ").title()


def _public_field(spec):
    common = {"label": _label(spec.name), "required": spec.required,
              "help_text": spec.help_text}
    if spec.kind == "bool":
        return forms.BooleanField(required=False, label=common["label"], help_text=spec.help_text)
    if spec.kind in ("int", "port"):
        return forms.IntegerField(min_value=spec.minimum if spec.minimum is not None else 1,
                                  max_value=spec.maximum if spec.maximum is not None else 65535,
                                  **common)
    if spec.kind == "choice":
        return forms.ChoiceField(choices=tuple((choice, choice.title()) for choice in spec.choices), **common)
    if spec.kind in ("url", "string"):
        return forms.CharField(max_length=200, **common)
    return forms.CharField(required=False, label=common["label"], help_text=spec.help_text,
                           widget=forms.Textarea(attrs={"rows": 3, "class": "form-control"}))


class ConfigurationForm(forms.Form):
    base_revision_id = forms.UUIDField(required=False, widget=forms.HiddenInput)

    def __init__(self, data=None, *, revision=None, **kwargs):
        self.revision = revision
        self._payload = revision.payload if revision is not None else {}
        self._initial = self.initial_values(revision)
        kwargs.pop("initial", None)
        self._submitted_secrets = {}
        if data is not None:
            data = data.copy()
            for name in self._secret_names:
                if name in data:
                    self._submitted_secrets[name] = data.get(name)
                    data[name] = ""
        super().__init__(data=data, initial=self._initial, **kwargs)
        self.fields["base_revision_id"].initial = self._initial.get("base_revision_id")
        for name, spec in SETTING_SPECS.items():
            if name in self.fields and spec.kind == "secret":
                self.fields[name].initial = None

    def initial_values(self, revision):
        payload = revision.payload if revision is not None else {}
        values = {}
        for name in self._public_names:
            spec = PUBLIC_SPECS[name]
            value = normalize(payload).get(name, spec.default)
            if spec.kind == "cidr-list":
                value = ",".join(value)
            elif spec.kind in ("site-map", "ip-map"):
                value = ",".join(f"{key}:{site}" for key, site in value)
            elif spec.kind == "ha-map":
                value = ";".join(f"{vip}:{primary},{secondary}" for vip, primary, secondary in value)
            elif spec.kind == "power-map" and value is not None:
                value = json.dumps(value, separators=(",", ":"), sort_keys=True)
            elif spec.kind == "vcenter-map":
                value = ",".join(f"{vname}={vhost}" for vname, vhost in value)
            values[name] = value
        if revision is not None:
            values["base_revision_id"] = revision.uuid
        return values

    def clean(self):
        cleaned = super().clean()
        unknown = set(self.data) - set(self.fields) - {"csrfmiddlewaretoken", "confirm"}
        for name in sorted(unknown):
            if name.endswith("_action") or name.startswith(("mapping_", "row_")):
                continue
            self.add_error(None, ValidationError(
                "This setting is not supported: %(field)s", code=name, params={"field": name}))
        return cleaned

    def candidate_values(self):
        if not hasattr(self, "cleaned_data"):
            raise ValueError("Validate the form before reading candidate values.")
        values = dict(self._payload)
        if self.revision is not None:
            values.update(normalize(self._payload))
        if self.revision is None:
            values.update({name: [] for name, spec in PUBLIC_SPECS.items()
                           if spec.kind == "cidr-list"})
        for name in self._public_names:
            if name in self.cleaned_data:
                values[name] = self.cleaned_data[name]
        for name in self._secret_names:
            submitted = self._submitted_secrets.get(name)
            if submitted:
                values[name] = submitted
            elif name not in self._payload:
                values[name] = None
        return values


class ConnectionTestForm(forms.Form):
    target = forms.ChoiceField(label="Connection", choices=())
    address = forms.CharField(label="Saved endpoint", required=False, max_length=64)

    def __init__(self, *args, revision=None, **kwargs):
        from .testing import ConnectionProbe

        self.revision = revision
        payload = revision.payload if revision is not None else {}
        target_environment, _ = to_environment(payload, {})
        super().__init__(*args, **kwargs)
        self.fields["target"].choices = tuple(
            (name, name.replace("_", " ").title())
            for name, probe in ConnectionProbe.registry.items()
            if (not probe.range_name and target_environment.get(
                "NETBOX_URL" if name == "netbox" else
                "AE_URL" if name == "assetexplorer" else "VCENTERS"))
            or (probe.range_name and payload.get(probe.range_name)))
        self.fields["address"].help_text = (
            "Select one host explicitly saved in this connection's ranges. "
            "The test will not scan or enable additional hosts.")

    def clean(self):
        from .testing import ConnectionProbe, UnsupportedCheck, _selected_address

        cleaned = super().clean()
        target = cleaned.get("target")
        if target not in ConnectionProbe.registry:
            self.add_error("target", "Select a supported connection.")
            return cleaned
        probe = ConnectionProbe.registry[target]
        addresses = [cleaned["address"]] if cleaned.get("address") else []
        if probe.range_name:
            from .configuration import ConfigurationService
            from .config_schema import to_environment
            revision = self.revision or ConfigurationService().current()
            if revision is None:
                self.add_error("address", "An active configuration is required.")
                return cleaned
            # Public candidate values only: never instantiate a session here.
            environment, _ = to_environment(revision.payload, {})
            try:
                cleaned["selected_addresses"] = [_selected_address(
                    probe, addresses, environment, require_credentials=False)]
            except (UnsupportedCheck, TypeError, ValueError, KeyError):
                self.add_error("address", "Select exactly one host from this connection's saved ranges.")
        elif addresses:
            if target == "vcenter":
                cleaned["selected_addresses"] = addresses[:1]
            else:
                self.add_error("address", "This connection uses its saved API URL, not a device address.")
                return cleaned
        else:
            cleaned["selected_addresses"] = []
        cleaned["target"] = target
        return cleaned


FRIENDLY_LABELS = {
    "NETBOX_URL": "NetBox Base URL",
    "NETBOX_VERIFY_TLS": "Verify NetBox TLS certificate",
    "AE_URL": "AssetExplorer URL",
    "include_assetexplorer": "Include AssetExplorer in full sync",
    "SCAN_WORKERS": "Concurrent scan workers",
    "OFFLINE_THRESHOLD": "Offline strike threshold",
    "LOG_LEVEL": "Worker log verbosity",
    "worker_timeout": "Worker timeout (seconds)",
    "schedule_enabled": "Enable recurring schedule",
    "interval_minutes": "Schedule interval (minutes)",
    "retention_runs": "Retain sync runs (count)",
    "CHAT_RETENTION_DAYS": "Retain AI chat history (days)",
    "max_issues_per_run": "Max stored issues per run",
    "issue_message_max_length": "Max issue message length",
    "STORAGE_AUTH_HASH": "Default storage auth hash",
    "SWITCH_STRICT_HOST_KEY": "Strict SSH host key verification",
    "POWER_SYNC_ENABLED": "Enable rack power utilization sync",
    "POWER_FEED_MAX_UTIL": "Power feed warning threshold (%)",
    "POWER_DEFAULT_WATTS": "Fallback device power draw (Watts)",
    "VCENTERS": "Legacy vCenters (manage multi-vCenter in Sources)",
    "VCENTER_DC_SITE_MAP": "Global Datacenter to Site overrides",
    "VCENTER_SYNC_ENABLED": "Enable vCenter synchronization",
    "HOST_CABLING_ENABLED": "Sync ESXi host physical cabling",
    "HOST_ETHERNET_ENABLED": "Sync ESXi host Ethernet ports",
    "HOST_ILO_ENABLED": "Sync ESXi host iLO / BMC links",
}


class GeneralSettingsForm(ConfigurationForm):
    _public_names = (
        "NETBOX_URL", "NETBOX_VERIFY_TLS", "AE_URL", "schedule_enabled", "interval_minutes",
        "worker_timeout", "retention_runs", "CHAT_RETENTION_DAYS", "max_issues_per_run",
        "issue_message_max_length", "include_assetexplorer", "STORAGE_AUTH_HASH",
        "SCAN_WORKERS", "OFFLINE_THRESHOLD", "LOG_LEVEL", "SWITCH_STRICT_HOST_KEY",
        "POWER_SYNC_ENABLED", "POWER_FEED_MAX_UTIL", "POWER_DEFAULT_WATTS",
        "VCENTERS", "VCENTER_DC_SITE_MAP", "VCENTER_SYNC_ENABLED",
        "HOST_CABLING_ENABLED", "HOST_ETHERNET_ENABLED", "HOST_ILO_ENABLED",
    )
    _secret_names = ()
    fieldsets = (
        ("Connections", ("NETBOX_URL", "NETBOX_VERIFY_TLS", "AE_URL", "include_assetexplorer")),
        ("Execution", ("SCAN_WORKERS", "OFFLINE_THRESHOLD", "LOG_LEVEL", "worker_timeout")),
        ("Scheduling and history", ("schedule_enabled", "interval_minutes",
                                    "retention_runs", "CHAT_RETENTION_DAYS",
                                    "max_issues_per_run", "issue_message_max_length")),
        ("Inventory and power", ("STORAGE_AUTH_HASH", "SWITCH_STRICT_HOST_KEY", "POWER_SYNC_ENABLED",
                                 "POWER_FEED_MAX_UTIL", "POWER_DEFAULT_WATTS")),
        ("Virtualization and host cabling", (
            "VCENTERS", "VCENTER_DC_SITE_MAP", "VCENTER_SYNC_ENABLED", "HOST_CABLING_ENABLED",
            "HOST_ETHERNET_ENABLED", "HOST_ILO_ENABLED")),
    )

    def __init__(self, *args, **kwargs):
        for name in self._public_names:
            field = _public_field(PUBLIC_SPECS[name])
            if name in FRIENDLY_LABELS:
                field.label = FRIENDLY_LABELS[name]
            self.base_fields[name] = field
        super().__init__(*args, **kwargs)


class CollectorsForm(ConfigurationForm):
    _secret_names = ()
    fieldsets = ()

    def __init__(self, *args, **kwargs):
        self._public_names = []
        for family in FAMILY_SPECS.values():
            for spec in PUBLIC_SPECS.values():
                if spec.family == family["range"].family and spec.kind in ("cidr-list", "port"):
                    self._public_names.append(spec.name)
                    if spec.kind == "cidr-list":
                        self.base_fields[spec.name + "_action"] = forms.ChoiceField(
                            label=_label(spec.name) + " collection",
                            choices=(("enabled", "Configure addresses"),
                                     ("disabled", "Disable this collector"),
                                     ("default", "Reset to legacy default")),
                            widget=forms.RadioSelect, initial="disabled", required=False)
                    self.base_fields[spec.name] = _public_field(spec)
        super().__init__(*args, **kwargs)

    @property
    def collector_fieldsets(self):
        groups = []
        for family in FAMILY_SPECS.values():
            key = family["range"].family
            fields = [self[name] for name in self._public_names
                      if PUBLIC_SPECS[name].family == key]
            groups.append((family["range"].category, fields))
        return groups

    def initial_values(self, revision):
        values = super().initial_values(revision)
        for family in FAMILY_SPECS.values():
            name = family["range"].name
            selected = values[name]
            original = (revision.payload.get(name, PUBLIC_SPECS[name].default)
                        if revision is not None else PUBLIC_SPECS[name].default)
            values[name + "_action"] = ("disabled" if original == [] else
                                        "default" if original == PUBLIC_SPECS[name].default else "enabled")
        return values

    def clean(self):
        cleaned = super().clean()
        for name in list(self._public_names):
            spec = PUBLIC_SPECS[name]
            if spec.kind != "cidr-list" or name in self.errors:
                continue
            action = cleaned.get(name + "_action") or self.initial.get(name + "_action", "disabled")
            if action == "disabled":
                cleaned[name] = []
            elif action == "default":
                cleaned[name] = spec.default
            else:
                try:
                    cleaned[name] = _normalize_valid(spec, cleaned.get(name, ""))
                except (ValueError, TypeError) as exc:
                    self.add_error(name, str(exc))
        return cleaned


class MappingsForm(ConfigurationForm):
    _public_names = tuple(name for name, spec in PUBLIC_SPECS.items()
                          if spec.category in ("Mappings",) or spec.kind == "power-map")
    _secret_names = ()
    fieldsets = (
        ("Site mappings", ("SITE_KEYWORD_MAP", "SITE_IP_MAP", "DEFAULT_SITE_NAME")),
        ("Wireless HA groups", ("RUCKUS_HA_MAP",)),
        ("Default roles", tuple(name for name in _public_names if name.startswith("DEFAULT_")
                                and name.endswith("_ROLE"))),
        ("Power model overrides", ("POWER_DEFAULT_WATTS_JSON",)),
    )

    def __init__(self, *args, **kwargs):
        for name in self._public_names:
            self.base_fields[name] = _public_field(PUBLIC_SPECS[name])
        super().__init__(*args, **kwargs)

    def clean(self):
        cleaned = super().clean()
        for name in self._public_names:
            if name in self.errors:
                continue
            try:
                cleaned[name] = _normalize_valid(PUBLIC_SPECS[name], cleaned.get(name))
            except (ValueError, TypeError) as exc:
                self.add_error(name, str(exc))
        return cleaned


class CredentialsForm(ConfigurationForm):
    _public_names = ()
    _secret_names = tuple(SECRET_SPECS)
    fieldsets = (
        ("NetBox and AssetExplorer", ("NETBOX_TOKEN", "AE_API_KEY")),
        *tuple((family["range"].category, tuple(spec.name for spec in family["credentials"]))
               for family in FAMILY_SPECS.values()),
    )

    def __init__(self, *args, **kwargs):
        for name, spec in SECRET_SPECS.items():
            self.base_fields[name] = forms.CharField(
                label=_label(name), required=False, strip=False, max_length=200,
                widget=WriteOnlyPasswordInput(render_value=False, attrs={"autocomplete": "new-password"}),
                help_text=("Configured; leave blank to retain the current write-only value."
                           if self._configured(kwargs.get("revision"), name)
                           else "Not configured. Enter a new write-only value."))
        super().__init__(*args, **kwargs)

    @staticmethod
    def _configured(revision, name):
        if revision is None:
            return False
        value = revision.payload.get(name, {})
        return isinstance(value, dict) and bool(value.get("configured"))
