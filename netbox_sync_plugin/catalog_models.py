"""Reusable collector and typed mapping configuration objects."""
from ipaddress import ip_address, ip_network
import re
import uuid

from django.core.exceptions import ObjectDoesNotExist, ValidationError
from django.db import OperationalError, ProgrammingError, models
from django.utils import timezone

from .config_schema import FAMILY_SPECS, PUBLIC_SPECS, _normalize_valid

COLLECTOR_FAMILY_CHOICES = tuple(
    (key, specs["range"].category) for key, specs in FAMILY_SPECS.items()
) + (("vcenter", "vCenter"),)
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9])?$")


def _validate_vcenter_hosts(raw_hosts):
    if raw_hosts is None:
        return []
    if isinstance(raw_hosts, str):
        items = [part.strip() for part in raw_hosts.replace(";", ",").split(",") if part.strip()]
    elif isinstance(raw_hosts, (list, tuple)):
        items = [str(item or "").strip() for item in raw_hosts if str(item or "").strip()]
    else:
        raise ValueError("Enter a valid vCenter hostname or IPv4 address.")
    normalized = []
    for item in items:
        host = item
        if "://" in host:
            host = host.split("://", 1)[1]
        host = host.split("/", 1)[0].strip()
        if not host:
            raise ValueError("Enter a valid vCenter hostname or IPv4 address.")
        try:
            addr = ip_address(host)
            if addr.version != 4:
                raise ValueError("Only IPv4 addresses or hostnames are supported for vCenter.")
            canonical = str(addr)
        except ValueError:
            if not _HOSTNAME_RE.match(host) or "/" in host:
                raise ValueError(f"'{item}' is not a valid vCenter hostname or IPv4 address.")
            canonical = host.lower()
        if canonical not in normalized:
            normalized.append(canonical)
    return normalized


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
    family = models.CharField(max_length=40, choices=COLLECTOR_FAMILY_CHOICES)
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

    @property
    def options(self):
        if hasattr(self, "_options_cache"):
            return self._options_cache
        if not self.pk:
            self._options_cache = {}
            return self._options_cache
        try:
            self._options_cache = dict(self.source_options.options or {})
        except (ObjectDoesNotExist, OperationalError, ProgrammingError):
            self._options_cache = {}
        return self._options_cache

    @options.setter
    def options(self, value):
        self._options_cache = dict(value or {})
        self._options_dirty = True

    def save(self, *args, **kwargs):
        super().save(*args, **kwargs)
        if getattr(self, "_options_dirty", False) or getattr(self, "_options_cache", None):
            try:
                SyncCollectorSourceOptions.objects.update_or_create(
                    profile=self, defaults={"options": dict(self._options_cache or {})})
                self._options_dirty = False
            except (OperationalError, ProgrammingError):
                pass

    def clean(self):
        errors = {}
        self.options = dict(self.options or {})
        self.additional_ports = dict(self.additional_ports or {})
        if self.credential_id and self.credential.kind != "username_password":
            errors["credential"] = "Select a compatible username and password credential."
        if self.family == "vcenter":
            try:
                self.addresses = _validate_vcenter_hosts(self.addresses)
            except ValueError as exc:
                errors["addresses"] = str(exc)
            try:
                port = int(self.primary_port)
                if not (1 <= port <= 65535):
                    raise ValueError
                self.primary_port = port
            except (TypeError, ValueError):
                errors["primary_port"] = "Enter a valid primary port."
            if self.additional_ports:
                errors["additional_ports"] = "Select only supported collector ports."
            if self.enabled and not self.addresses:
                errors["addresses"] = "Add a vCenter hostname or IPv4 address, or disable this source."
            raw_dc_map = self.options.get("dc_site_map", "")
            if raw_dc_map:
                try:
                    pairs = _normalize_valid(PUBLIC_SPECS["VCENTER_DC_SITE_MAP"], raw_dc_map)
                    self.options["dc_site_map"] = [[str(k).strip(), str(v).strip()] for k, v in pairs]
                except (TypeError, ValueError) as exc:
                    errors["options"] = str(exc)
            else:
                self.options["dc_site_map"] = []
            for flag in ("cabling_enabled", "ethernet_enabled", "ilo_enabled"):
                self.options[flag] = bool(self.options.get(flag, True))
            if self.enabled and not errors.get("addresses"):
                others = SyncCollectorProfile.objects.filter(family="vcenter", enabled=True)
                if self.pk:
                    others = others.exclude(pk=self.pk)
                hosts = {host.lower() for host in self.addresses}
                for other in others:
                    if hosts & {str(h).lower() for h in (other.addresses or [])}:
                        errors["addresses"] = (
                            f"This vCenter host overlaps enabled collector '{other.name}'.")
                        break
        elif self.family:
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
                if self.family == "san_switch" and "strict_host_key" in self.options:
                    self.options["strict_host_key"] = bool(self.options["strict_host_key"])
                if self.family == "storage" and self.options.get("auth_hash"):
                    if self.options["auth_hash"] not in ("md5", "sha256"):
                        errors["options"] = "Select either md5 or sha256 storage authentication hash."
            networks = [ip_network(address) for address in self.addresses]
            others = SyncCollectorProfile.objects.filter(family=self.family, enabled=True)
            if self.pk:
                others = others.exclude(pk=self.pk)
            if self.enabled:
                for other in others:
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
            "options": dict(self.options or {}),
        }

    def __str__(self):
        return self.name

    def __bool__(self):
        return self.pk is not None


class SyncCollectorSourceOptions(models.Model):
    profile = models.OneToOneField(
        SyncCollectorProfile, on_delete=models.CASCADE, related_name="source_options",
    )
    options = models.JSONField(default=dict, blank=True)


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
