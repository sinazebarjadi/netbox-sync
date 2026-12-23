"""Passive vulnerability intelligence, advisory cache, scan runs, and device findings."""
import uuid
from urllib.parse import urlparse

from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.validators import MinValueValidator
from django.db import models
from django.utils import timezone

from netbox_sync.report import sanitize_text
from .constants import STATUS_CHOICES, TRIGGER_CHOICES
from .models import JobsMixin, PluginActionUrlMixin

VULN_PROVIDER_CHOICES = (
    ("cisa_kev", "CISA KEV Catalog"),
    ("nvd_api", "NIST NVD API v2.0"),
    ("cisco_psirt", "Cisco PSIRT OpenVuln"),
    ("fortinet_psirt", "Fortinet PSIRT"),
    ("paloalto_api", "Palo Alto Networks Advisories"),
    ("broadcom_vmsa", "Broadcom / VMware VMSA & Brocade"),
    ("hpe_bulletin", "HPE Security Bulletins"),
    ("hikvision_psirt", "Hikvision Security Advisories"),
    ("mikrotik_rss", "MikroTik Security RSS"),
    ("ubiquiti_sec", "Ubiquiti Security Advisories"),
    ("microsoft_msrc", "Microsoft MSRC CVRF"),
    ("redhat_sec", "Red Hat / CentOS / Rocky API"),
    ("ubuntu_usn", "Ubuntu Security Notices"),
    ("debian_tracker", "Debian Security Tracker"),
    ("osv_api", "OSV Advisory API"),
    ("vendor_feed", "Vendor / Local JSON Feed"),
)

VULN_PROVIDER_CREDENTIAL_KINDS = {
    "cisa_kev": (),
    "nvd_api": ("api_key",),
    "cisco_psirt": ("username_password",),
    "fortinet_psirt": (),
    "paloalto_api": (),
    "broadcom_vmsa": (),
    "hpe_bulletin": (),
    "hikvision_psirt": (),
    "mikrotik_rss": (),
    "ubiquiti_sec": (),
    "microsoft_msrc": (),
    "redhat_sec": (),
    "ubuntu_usn": (),
    "debian_tracker": (),
    "osv_api": (),
    "vendor_feed": ("api_token", "api_key"),
}

VULN_SEVERITY_CHOICES = (
    ("critical", "Critical"),
    ("high", "High"),
    ("medium", "Medium"),
    ("low", "Low"),
    ("unknown", "Unknown"),
)

VULN_CONFIDENCE_CHOICES = (
    ("exact_cpe", "Exact CPE"),
    ("version_range", "Version range"),
    ("os_family", "OS / Platform match"),
    ("model_only", "Model / OS match"),
)

VULN_FINDING_STATUS_CHOICES = (
    ("open", "Open"),
    ("acknowledged", "Acknowledged"),
    ("mitigated", "Mitigated"),
    ("false_positive", "False positive"),
)

VULN_OBJECT_KIND_CHOICES = (
    ("device", "Device"),
    ("vm", "Virtual machine"),
)


def _validate_http_url(value, *, label="URL", allow_blank=False, allowed_schemes=("http", "https")):
    text = str(value or "").strip()
    if not text:
        if allow_blank:
            return ""
        raise ValidationError(f"{label} is required.")
    parsed = urlparse(text)
    if parsed.scheme.lower() not in allowed_schemes or not parsed.netloc:
        schemes = "/".join(f"{s}://" for s in allowed_schemes)
        raise ValidationError(f"{label} must use {schemes} with a host.")
    return text


class VulnerabilityState(JobsMixin, PluginActionUrlMixin, models.Model):
    """Singleton schedule, proxy, and policy state for background vulnerability scans."""

    _plugin_action_name = "vulnerabilities"
    key = models.CharField(max_length=32, unique=True, default="default")
    schedule_enabled = models.BooleanField(default=False)
    interval_minutes = models.PositiveIntegerField(
        default=720, validators=[MinValueValidator(1)]
    )
    min_confidence = models.CharField(
        max_length=20, choices=VULN_CONFIDENCE_CHOICES, default="version_range"
    )
    proxy_url = models.CharField(max_length=300, blank=True)
    proxy_credential = models.ForeignKey(
        "SyncCredential",
        null=True,
        blank=True,
        on_delete=models.PROTECT,
        related_name="vulnerability_proxy_states",
    )
    last_enqueue_error = models.CharField(max_length=500, blank=True)
    last_scan_at = models.DateTimeField(null=True, blank=True)
    retention_runs = models.PositiveIntegerField(
        default=60, validators=[MinValueValidator(1)]
    )

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=models.Q(key="default"), name="vuln_state_singleton"
            )
        ]

    def __str__(self):
        return "Vulnerability intelligence"


class VulnerabilitySource(PluginActionUrlMixin, models.Model):
    """Passive advisory feed configuration referencing an optional SyncCredential."""

    _plugin_action_name = "vulnerability_feeds"

    uuid = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    name = models.CharField(max_length=120, unique=True)
    provider = models.CharField(max_length=30, choices=VULN_PROVIDER_CHOICES)
    url = models.URLField(max_length=500)
    enabled = models.BooleanField(default=True)
    verify_tls = models.BooleanField(default=True)
    proxy_url = models.CharField(max_length=300, blank=True)
    credential = models.ForeignKey(
        "SyncCredential",
        null=True,
        blank=True,
        on_delete=models.PROTECT,
        related_name="vulnerability_sources",
    )
    last_cursor = models.CharField(max_length=120, blank=True)
    last_synced_at = models.DateTimeField(null=True, blank=True)
    last_status = models.CharField(max_length=20, blank=True, default="never")
    last_message = models.CharField(max_length=500, blank=True)
    created_at = models.DateTimeField(default=timezone.now)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("provider", "name", "uuid")

    def clean(self):
        self.url = _validate_http_url(self.url, label="Feed URL", allow_blank=False)
        self.proxy_url = _validate_http_url(
            self.proxy_url, label="Proxy URL", allow_blank=True,
            allowed_schemes=("http", "https", "socks5", "socks5h"),
        )
        allowed_kinds = VULN_PROVIDER_CREDENTIAL_KINDS.get(self.provider, ())
        if self.credential_id and allowed_kinds and self.credential.kind not in allowed_kinds:
            raise ValidationError(
                {
                    "credential": (
                        f"Selected credential kind '{self.credential.kind}' is not compatible "
                        f"with {self.get_provider_display()}."
                    )
                }
            )

    def __str__(self):
        return f"{self.name} ({self.provider})"


class VulnerabilityAdvisory(models.Model):
    """Normalized CVE / security advisory record cached locally from passive feeds."""

    cve_id = models.CharField(max_length=40, unique=True)
    title = models.CharField(max_length=300, blank=True)
    summary = models.TextField(blank=True)
    severity = models.CharField(
        max_length=16, choices=VULN_SEVERITY_CHOICES, default="medium"
    )
    cvss_score = models.DecimalField(
        max_digits=4, decimal_places=1, null=True, blank=True
    )
    is_kev = models.BooleanField(default=False)
    kev_due_date = models.DateField(null=True, blank=True)
    published_at = models.DateTimeField(null=True, blank=True)
    modified_at = models.DateTimeField(null=True, blank=True)
    source_provider = models.CharField(max_length=30, blank=True)
    reference_url = models.URLField(max_length=500, blank=True)
    remediation = models.TextField(blank=True)
    affected_ranges = models.JSONField(default=list, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("-is_kev", "-cvss_score", "cve_id")

    def __str__(self):
        return self.cve_id


class VulnerabilityScanRun(models.Model):
    """History row for an independent background vulnerability scan execution."""

    job = models.ForeignKey(
        "core.Job", null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    requester = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="+",
    )
    trigger = models.CharField(
        max_length=20, choices=TRIGGER_CHOICES, default="manual"
    )
    status = models.CharField(
        max_length=20, choices=STATUS_CHOICES, default="queued"
    )
    queued_at = models.DateTimeField(default=timezone.now)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    duration_seconds = models.PositiveIntegerField(null=True, blank=True)
    feeds_synced = models.PositiveIntegerField(default=0)
    feeds_failed = models.PositiveIntegerField(default=0)
    devices_scanned = models.PositiveIntegerField(default=0)
    advisories_ingested = models.PositiveIntegerField(default=0)
    findings_open = models.PositiveIntegerField(default=0)
    findings_new = models.PositiveIntegerField(default=0)
    findings_mitigated = models.PositiveIntegerField(default=0)
    summary = models.CharField(max_length=500, blank=True)

    class Meta:
        ordering = ("-queued_at", "-pk")
        indexes = [models.Index(fields=("status", "queued_at"))]
        permissions = [
            ("run_vulnerabilityscan", "Can enqueue vulnerability scans"),
        ]
        default_permissions = ("add", "change", "delete", "view")

    def finish(self, status, summary=""):
        self.status = status
        if summary:
            self.summary = sanitize_text(summary)[:500]
        self.finished_at = timezone.now()
        if self.started_at:
            self.duration_seconds = max(
                0, int((self.finished_at - self.started_at).total_seconds())
            )
        else:
            self.duration_seconds = 0
        self.save()

    @classmethod
    def enforce_retention(cls, limit):
        keep = list(cls.objects.order_by("-queued_at", "-pk").values_list("pk", flat=True)[:limit])
        if keep:
            cls.objects.exclude(pk__in=keep).delete()

    def __str__(self):
        return f"VulnScan #{self.pk} ({self.status})"


class DeviceVulnerability(models.Model):
    """Correlated vulnerability finding linking an advisory to a synced NetBox object."""

    uuid = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    advisory = models.ForeignKey(
        VulnerabilityAdvisory, on_delete=models.CASCADE, related_name="findings"
    )
    source = models.ForeignKey(
        VulnerabilitySource,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="findings",
    )
    last_scan = models.ForeignKey(
        VulnerabilityScanRun,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="findings",
    )
    object_kind = models.CharField(
        max_length=16, choices=VULN_OBJECT_KIND_CHOICES, default="device"
    )
    netbox_object_id = models.PositiveBigIntegerField()
    device_name = models.CharField(max_length=200)
    site_name = models.CharField(max_length=120, blank=True)
    role_name = models.CharField(max_length=120, blank=True)
    vendor = models.CharField(max_length=120, blank=True)
    model_name = models.CharField(max_length=150, blank=True)
    detected_version = models.CharField(max_length=120, blank=True)
    match_confidence = models.CharField(
        max_length=20, choices=VULN_CONFIDENCE_CHOICES, default="version_range"
    )
    status = models.CharField(
        max_length=20, choices=VULN_FINDING_STATUS_CHOICES, default="open"
    )
    first_seen_at = models.DateTimeField(default=timezone.now)
    last_seen_at = models.DateTimeField(default=timezone.now)
    triaged_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="+",
    )
    triaged_at = models.DateTimeField(null=True, blank=True)
    triage_note = models.CharField(max_length=500, blank=True)

    class Meta:
        ordering = ("-last_seen_at", "device_name", "pk")
        constraints = [
            models.UniqueConstraint(
                fields=("advisory", "object_kind", "netbox_object_id"),
                name="unique_device_vulnerability",
            )
        ]
        indexes = [
            models.Index(fields=("status", "object_kind", "netbox_object_id")),
            models.Index(fields=("object_kind", "netbox_object_id")),
        ]
        permissions = [
            ("triage_devicevulnerability", "Can triage device vulnerabilities"),
        ]
        default_permissions = ("add", "change", "delete", "view")

    def netbox_url(self):
        if self.object_kind == "vm":
            return f"/virtualization/virtual-machines/{self.netbox_object_id}/"
        return f"/dcim/devices/{self.netbox_object_id}/"

    def __str__(self):
        return f"{self.device_name} <- {self.advisory.cve_id} ({self.status})"
