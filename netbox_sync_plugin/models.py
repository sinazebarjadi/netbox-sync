"""Private synchronization history; reconciliation still uses pynetbox only."""
from django.conf import settings
from django.contrib.contenttypes.fields import GenericRelation
from django.core.validators import MinValueValidator
from django.db import models
from django.urls import NoReverseMatch, reverse
from django.utils import timezone

from netbox_sync.report import sanitize_text
from .constants import COUNTER_FIELDS, STAGE_CHOICES, STATUS_CHOICES, TRIGGER_CHOICES


try:
    from netbox.models.features import JobsMixin
except ImportError:
    class JobsMixin(models.Model):
        """Test fallback matching NetBox's job feature relation."""
        jobs = GenericRelation("core.Job", content_type_field="object_type",
                               object_id_field="object_id", for_concrete_model=False)

        class Meta:
            abstract = True


class PluginActionUrlMixin(models.Model):
    """Resolve NetBox action_url/breadcrumb links (e.g. /core/jobs/<id>/) cleanly."""

    _plugin_action_name = ""

    class Meta:
        abstract = True

    @classmethod
    def _resolve_plugin_url(cls):
        name = cls._plugin_action_name
        if not name:
            raise NoReverseMatch(f"No plugin URL configured for {cls._meta.model_name}.")
        try:
            return reverse(f"plugins:netbox_sync_plugin:{name}")
        except NoReverseMatch:
            return reverse(name)

    def get_absolute_url(self):
        return self._resolve_plugin_url()

    @classmethod
    def _get_action_url(cls, action=None, rest_api=False, kwargs=None):
        if not rest_api and action in (None, "", "jobs", "list") and cls._plugin_action_name:
            return cls._resolve_plugin_url()
        raise NoReverseMatch(
            f"Reverse for '{cls._meta.model_name}_{action}' not found."
        )


class SyncState(JobsMixin, PluginActionUrlMixin, models.Model):
    _plugin_action_name = "operations"
    key = models.CharField(max_length=32, unique=True, default="default")
    schedule_enabled = models.BooleanField(default=False)
    interval_minutes = models.PositiveIntegerField(default=1440, validators=[MinValueValidator(1)])
    last_heartbeat = models.DateTimeField(null=True, blank=True)
    last_enqueue_error = models.CharField(max_length=500, blank=True)
    retention_runs = models.PositiveIntegerField(default=90, validators=[MinValueValidator(1)])
    max_issues_per_run = models.PositiveIntegerField(default=500, validators=[MinValueValidator(1)])
    issue_message_max_length = models.PositiveIntegerField(default=500, validators=[MinValueValidator(1)])

    class Meta:
        constraints = [models.CheckConstraint(condition=models.Q(key="default"), name="sync_state_singleton")]

    def __str__(self):
        return "NetBox synchronization"


class SyncRun(models.Model):
    job = models.ForeignKey("core.Job", null=True, blank=True,
                            on_delete=models.SET_NULL, related_name="+")
    parent = models.ForeignKey("self", null=True, blank=True, on_delete=models.CASCADE, related_name="stages")
    requester = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                  on_delete=models.SET_NULL, related_name="+")
    stage = models.CharField(max_length=20, choices=STAGE_CHOICES, default="pipeline")
    target_ip = models.CharField(max_length=64, blank=True)
    target_family = models.CharField(max_length=32, blank=True)
    trigger = models.CharField(max_length=20, choices=TRIGGER_CHOICES)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default="queued")
    queued_at = models.DateTimeField(default=timezone.now)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    duration_seconds = models.PositiveIntegerField(null=True, blank=True)
    plugin_version = models.CharField(max_length=40, blank=True)
    source_revision = models.CharField(max_length=80, blank=True)
    configuration_revision = models.ForeignKey(
        "SyncConfigurationRevision", null=True, blank=True,
        on_delete=models.PROTECT, related_name="runs")
    credential_versions = models.JSONField(default=dict)
    cancellation_requested_at = models.DateTimeField(null=True, blank=True)
    cancellation_requested_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True,
        on_delete=models.SET_NULL, related_name="+")
    assetexplorer_state = models.CharField(max_length=20, default="skipped")
    summary = models.CharField(max_length=500, blank=True)
    discovered = models.PositiveIntegerField(default=0)
    created = models.PositiveIntegerField(default=0)
    updated = models.PositiveIntegerField(default=0)
    adopted = models.PositiveIntegerField(default=0)
    unchanged = models.PositiveIntegerField(default=0)
    failed = models.PositiveIntegerField(default=0)
    offline = models.PositiveIntegerField(default=0)

    class Meta:
        ordering = ("-queued_at", "-pk")
        indexes = [models.Index(fields=("status", "queued_at"))]
        permissions = [("run_syncrun", "Can enqueue synchronization"),
                       ("cancel_syncrun", "Can cancel synchronization")]
        default_permissions = ("add", "change", "delete", "view")

    def apply_snapshot(self, snapshot):
        for key in COUNTER_FIELDS:
            setattr(self, key, int(snapshot.get("counters", {}).get(key, 0)))
        self.summary = sanitize_text(snapshot.get("summary", self.summary))

    def finish(self, status, summary=""):
        self.status = status
        self.finished_at = timezone.now()
        if self.started_at:
            self.duration_seconds = max(0, int((self.finished_at - self.started_at).total_seconds()))
        self.summary = sanitize_text(summary)
        self.save()

    @classmethod
    def enforce_retention(cls, limit):
        completed = cls.objects.filter(status__in=("succeeded", "partial", "failed", "cancelled"))
        stale = completed.order_by("-finished_at", "-pk").values_list("pk", flat=True)[limit:]
        if stale:
            cls.objects.filter(pk__in=list(stale)).delete()


class SyncFamilyResult(models.Model):
    run = models.ForeignKey(SyncRun, on_delete=models.CASCADE, related_name="families")
    family_key = models.CharField(max_length=64)
    display_label = models.CharField(max_length=100)
    status = models.CharField(max_length=20, default="succeeded")
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    discovered = models.PositiveIntegerField(default=0)
    created = models.PositiveIntegerField(default=0)
    updated = models.PositiveIntegerField(default=0)
    adopted = models.PositiveIntegerField(default=0)
    unchanged = models.PositiveIntegerField(default=0)
    failed = models.PositiveIntegerField(default=0)
    offline = models.PositiveIntegerField(default=0)

    class Meta:
        unique_together = (("run", "family_key"),)


class SyncIssue(models.Model):
    run = models.ForeignKey(SyncRun, on_delete=models.CASCADE, related_name="issues")
    family = models.ForeignKey(SyncFamilyResult, null=True, blank=True,
                               on_delete=models.CASCADE, related_name="issues")
    device = models.PositiveBigIntegerField(null=True, blank=True)
    category = models.CharField(max_length=100)
    severity = models.CharField(max_length=20, default="error")
    source = models.CharField(max_length=200, blank=True)
    message = models.CharField(max_length=500)
    occurrences = models.PositiveIntegerField(default=1)

    class Meta:
        unique_together = (("run", "family", "category", "severity", "source", "message"),)

    @classmethod
    def record(cls, run, *, family=None, category, source="", message,
               severity="error", device=None, occurrences=1):
        state = SyncState.objects.first()
        limit = state.issue_message_max_length if state else 500
        clean = sanitize_text(message, limit)[:500]
        source = sanitize_text(source, 200)[:200]
        if run.issues.count() >= (state.max_issues_per_run if state else 500):
            existing = run.issues.filter(family=family, category=category, severity=severity,
                                         source=source, message=clean).first()
            if existing is None:
                return None
        issue, created = cls.objects.get_or_create(
            run=run, family=family, category=category, severity=severity,
            source=source, message=clean,
            defaults={"device": device, "occurrences": max(1, occurrences)})
        if not created:
            issue.occurrences += max(1, occurrences)
            issue.save(update_fields=("occurrences",))
        return issue


from .configuration_models import (  # noqa: E402
    SyncConfigurationActivation, SyncConfigurationEvent,
    SyncConfigurationRevision, SyncConfigurationState, SyncConnectionTest,
    SyncCredential, SyncCredentialVersion,
)
from .catalog_models import SyncCollectorProfile, SyncCollectorSourceOptions, SyncMapping  # noqa: E402
from .vuln_models import (  # noqa: E402
    DeviceVulnerability, VulnerabilityAdvisory, VulnerabilityScanRun,
    VulnerabilitySource, VulnerabilityState,
)

__all__ = [
    "SyncState", "SyncRun", "SyncFamilyResult", "SyncIssue",
    "SyncCollectorProfile", "SyncCollectorSourceOptions", "SyncMapping",
    "SyncConfigurationRevision", "SyncConfigurationState", "SyncCredential",
    "SyncCredentialVersion", "SyncConfigurationActivation",
    "SyncConfigurationEvent", "SyncConnectionTest",
    "VulnerabilityState", "VulnerabilitySource", "VulnerabilityAdvisory",
    "VulnerabilityScanRun", "DeviceVulnerability",
]
