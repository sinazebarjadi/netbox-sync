"""Reusable collector and typed mapping configuration objects."""
from ipaddress import ip_network
import uuid

from django.core.exceptions import ValidationError
from django.db import models
from django.utils import timezone

from .config_schema import FAMILY_SPECS, PUBLIC_SPECS, _normalize_valid


CREDENTIAL_KINDS = (
    ("username_password", "Username and password"),
    ("api_token", "API token"),
    ("api_key", "API key"),
)
MAPPING_KINDS = (
    ("site_keyword", "Site keyword mapping"),
    ("site_network", "Site network mapping"),
    ("ha_group", "HA group"),
    ("default_role", "Default role"),
    ("power_override", "Power model override"),
)


class SyncCollectorProfile(models.Model):
    uuid = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    name = models.CharField(max_length=100, unique=True)
    family = models.CharField(max_length=40, choices=tuple(
        (key, specs["range"].category) for key, specs in FAMILY_SPECS.items()))
    enabled = models.BooleanField(default=True)
    credential = models.ForeignKey("SyncCredential", on_delete=models.PROTECT,
                                   related_name="collector_profiles")
    addresses = models.JSONField(default=list, blank=True)
    position = models.PositiveIntegerField(default=0)
    primary_port = models.PositiveIntegerField(default=443)
    additional_ports = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(default=timezone.now)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("created_at", "uuid")

    def clean(self):
        errors = {}
        if self.credential_id and self.credential.kind != "username_password":
            errors["credential"] = "Select a compatible username and password credential."
        if self.family:
            specs = FAMILY_SPECS.get(self.family)
            if specs:
                base = specs["range"]
                try:
                    self.addresses = _normalize_valid(base, self.addresses)
                except (TypeError, ValueError) as exc:
                    errors["addresses"] = str(exc).replace("Only IPv4 networks are supported.",
                                                            "Only IPv4 addresses and ranges are supported.")
                port_spec = next(spec for spec in PUBLIC_SPECS.values()
                                 if spec.family == self.family and spec.kind == "port"
                                 and spec.name != "FORTIGATE_SSH_PORT")
                try:
                    self.primary_port = _normalize_valid(port_spec, self.primary_port)
                except (TypeError, ValueError):
                    errors["primary_port"] = "Enter a valid primary port."
                if self.enabled and not self.addresses:
                    errors["addresses"] = "Add at least one IPv4 address or range, or disable the collector."
                for name, value in self.additional_ports.items():
                    spec = PUBLIC_SPECS.get(name)
                    if spec is None or spec.family != self.family or spec.kind != "port":
                        errors["additional_ports"] = "Select only supported collector ports."
                        continue
                    try:
                        self.additional_ports[name] = _normalize_valid(spec, value)
                    except (TypeError, ValueError):
                        errors["additional_ports"] = "Enter valid collector ports."
            networks = [ip_network(address) for address in self.addresses]
            others = SyncCollectorProfile.objects.filter(family=self.family, enabled=True)
            if self.pk:
                others = others.exclude(pk=self.pk)
            if self.enabled:
                for other in others:
                    if self.credential.kind != "username_password":
                        continue
                    if (other.credential_id != self.credential_id
                            or other.primary_port != self.primary_port
                            or other.additional_ports != self.additional_ports):
                        errors["credential"] = (
                            "Enabled profiles for one collector type must share the same credential "
                            "and port settings.")
                        break
                    if any(network.overlaps(ip_network(address))
                           for network in networks for address in other.addresses):
                        errors["addresses"] = (
                            f"This address or range overlaps enabled collector '{other.name}'.")
                        break
        if errors:
            raise ValidationError(errors)

    def public_snapshot(self):
        return {
            "uuid": str(self.uuid), "family": self.family, "name": self.name,
            "position": self.position,
            "enabled": self.enabled, "credential_uuid": str(self.credential.uuid),
            "credential_name": self.credential.name, "credential_version_uuid": str(
                self.credential.current_version.uuid) if self.credential.current_version_id else None,
            "addresses": list(self.addresses), "primary_port": self.primary_port,
            "additional_ports": dict(self.additional_ports),
        }

    def __str__(self):
        return self.name

    def __bool__(self):
        return self.pk is not None


class SyncMapping(models.Model):
    uuid = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    kind = models.CharField(max_length=30, choices=MAPPING_KINDS)
    name = models.CharField(max_length=150)
    key = models.CharField(max_length=200)
    value = models.CharField(max_length=200, blank=True)
    secondary_value = models.CharField(max_length=200, blank=True)
    position = models.PositiveIntegerField(default=0)
    enabled = models.BooleanField(default=True)
    created_at = models.DateTimeField(default=timezone.now)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("kind", "position", "created_at", "uuid")
        constraints = [models.UniqueConstraint(fields=("kind", "key"),
                                               name="unique_catalog_mapping_key")]

    def clean(self):
        specs = {
            "site_keyword": ("SITE_KEYWORD_MAP", ["key", "value"]),
            "site_network": ("SITE_IP_MAP", ["key", "value"]),
            "ha_group": ("RUCKUS_HA_MAP", ["key", "value", "secondary_value"]),
        }
        try:
            if self.kind in specs:
                setting, fields = specs[self.kind]
                row = [getattr(self, field).strip() for field in fields]
                self.key, self.value = row[:2]
                if len(row) == 3:
                    self.secondary_value = row[2]
                _normalize_valid(PUBLIC_SPECS[setting], [row])
            elif self.kind == "power_override":
                watts = _normalize_valid(PUBLIC_SPECS["POWER_DEFAULT_WATTS_JSON"], {self.key: self.value})
                self.value = str(watts[self.key.strip().lower()])
            elif self.kind == "default_role":
                spec = PUBLIC_SPECS.get(self.key)
                if spec is None or not self.key.startswith("DEFAULT_"):
                    raise ValueError("Select a supported role setting.")
                self.value = _normalize_valid(spec, self.value)
            else:
                raise ValueError("Select a supported mapping type.")
        except (TypeError, ValueError) as exc:
            raise ValidationError({"__all__": str(exc)}) from None

    def public_snapshot(self):
        return {"uuid": str(self.uuid), "kind": self.kind, "name": self.name,
                "key": self.key, "value": self.value, "secondary_value": self.secondary_value,
                "enabled": self.enabled, "position": self.position}

    def __str__(self):
        return self.name

    def __bool__(self):
        return self.pk is not None
