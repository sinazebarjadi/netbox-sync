"""Add vulnerability intelligence models and default passive feeds."""
import uuid

from django.conf import settings
import django.core.validators
from django.db import migrations, models
import django.db.models.deletion
import django.utils.timezone


def seed_default_vulnerability_feeds(apps, schema_editor):
    VulnerabilityState = apps.get_model("netbox_sync_plugin", "VulnerabilityState")
    VulnerabilitySource = apps.get_model("netbox_sync_plugin", "VulnerabilitySource")
    db_alias = schema_editor.connection.alias

    VulnerabilityState.objects.using(db_alias).get_or_create(
        key="default",
        defaults={
            "schedule_enabled": False,
            "interval_minutes": 720,
            "min_confidence": "version_range",
            "retention_runs": 60,
        },
    )

    defaults = [
        {
            "name": "CISA KEV Catalog",
            "provider": "cisa_kev",
            "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            "enabled": True,
            "verify_tls": True,
        },
        {
            "name": "NIST NVD API v2.0",
            "provider": "nvd_api",
            "url": "https://services.nvd.nist.gov/rest/json/cves/2.0",
            "enabled": True,
            "verify_tls": True,
        },
    ]
    for item in defaults:
        if not VulnerabilitySource.objects.using(db_alias).filter(
            provider=item["provider"]
        ).exists():
            VulnerabilitySource.objects.using(db_alias).create(**item)


class Migration(migrations.Migration):
    dependencies = [
        ("core", "__first__"),
        ("netbox_sync_plugin", "0006_vcenter_collector_sources"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name="VulnerabilityState",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("key", models.CharField(default="default", max_length=32, unique=True)),
                ("schedule_enabled", models.BooleanField(default=False)),
                (
                    "interval_minutes",
                    models.PositiveIntegerField(
                        default=720,
                        validators=[django.core.validators.MinValueValidator(1)],
                    ),
                ),
                (
                    "min_confidence",
                    models.CharField(
                        choices=[
                            ("exact_cpe", "Exact CPE"),
                            ("version_range", "Version range"),
                            ("model_only", "Model / OS match"),
                        ],
                        default="version_range",
                        max_length=20,
                    ),
                ),
                ("last_enqueue_error", models.CharField(blank=True, max_length=500)),
                ("last_scan_at", models.DateTimeField(blank=True, null=True)),
                (
                    "retention_runs",
                    models.PositiveIntegerField(
                        default=60,
                        validators=[django.core.validators.MinValueValidator(1)],
                    ),
                ),
            ],
            options={
                "constraints": [
                    models.CheckConstraint(
                        condition=models.Q(("key", "default")),
                        name="vuln_state_singleton",
                    )
                ],
            },
        ),
        migrations.CreateModel(
            name="VulnerabilityAdvisory",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("cve_id", models.CharField(max_length=40, unique=True)),
                ("title", models.CharField(blank=True, max_length=300)),
                ("summary", models.TextField(blank=True)),
                (
                    "severity",
                    models.CharField(
                        choices=[
                            ("critical", "Critical"),
                            ("high", "High"),
                            ("medium", "Medium"),
                            ("low", "Low"),
                            ("unknown", "Unknown"),
                        ],
                        default="medium",
                        max_length=16,
                    ),
                ),
                ("cvss_score", models.DecimalField(blank=True, decimal_places=1, max_digits=4, null=True)),
                ("is_kev", models.BooleanField(default=False)),
                ("kev_due_date", models.DateField(blank=True, null=True)),
                ("published_at", models.DateTimeField(blank=True, null=True)),
                ("modified_at", models.DateTimeField(blank=True, null=True)),
                ("source_provider", models.CharField(blank=True, max_length=30)),
                ("reference_url", models.URLField(blank=True, max_length=500)),
                ("remediation", models.TextField(blank=True)),
                ("affected_ranges", models.JSONField(blank=True, default=list)),
                ("updated_at", models.DateTimeField(auto_now=True)),
            ],
            options={
                "ordering": ("-is_kev", "-cvss_score", "cve_id"),
            },
        ),
        migrations.CreateModel(
            name="VulnerabilitySource",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("uuid", models.UUIDField(default=uuid.uuid4, editable=False, unique=True)),
                ("name", models.CharField(max_length=120, unique=True)),
                (
                    "provider",
                    models.CharField(
                        choices=[
                            ("cisa_kev", "CISA KEV Catalog"),
                            ("nvd_api", "NIST NVD API v2.0"),
                            ("cisco_psirt", "Cisco PSIRT OpenVuln"),
                            ("fortinet_psirt", "Fortinet PSIRT"),
                            ("vendor_feed", "Vendor / Local JSON Feed"),
                        ],
                        max_length=30,
                    ),
                ),
                ("url", models.URLField(max_length=500)),
                ("enabled", models.BooleanField(default=True)),
                ("verify_tls", models.BooleanField(default=True)),
                ("proxy_url", models.CharField(blank=True, max_length=300)),
                ("last_cursor", models.CharField(blank=True, max_length=120)),
                ("last_synced_at", models.DateTimeField(blank=True, null=True)),
                ("last_status", models.CharField(blank=True, default="never", max_length=20)),
                ("last_message", models.CharField(blank=True, max_length=500)),
                ("created_at", models.DateTimeField(default=django.utils.timezone.now)),
                ("updated_at", models.DateTimeField(auto_now=True)),
                (
                    "credential",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.PROTECT,
                        related_name="vulnerability_sources",
                        to="netbox_sync_plugin.synccredential",
                    ),
                ),
            ],
            options={
                "ordering": ("provider", "name", "uuid"),
            },
        ),
        migrations.CreateModel(
            name="VulnerabilityScanRun",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                (
                    "trigger",
                    models.CharField(
                        choices=[("manual", "Manual"), ("scheduled", "Scheduled"), ("cli", "CLI")],
                        default="manual",
                        max_length=20,
                    ),
                ),
                (
                    "status",
                    models.CharField(
                        choices=[
                            ("queued", "Queued"),
                            ("running", "Running"),
                            ("succeeded", "Succeeded"),
                            ("partial", "Partial"),
                            ("failed", "Failed"),
                            ("cancelled", "Cancelled"),
                        ],
                        default="queued",
                        max_length=20,
                    ),
                ),
                ("queued_at", models.DateTimeField(default=django.utils.timezone.now)),
                ("started_at", models.DateTimeField(blank=True, null=True)),
                ("finished_at", models.DateTimeField(blank=True, null=True)),
                ("duration_seconds", models.PositiveIntegerField(blank=True, null=True)),
                ("feeds_synced", models.PositiveIntegerField(default=0)),
                ("feeds_failed", models.PositiveIntegerField(default=0)),
                ("devices_scanned", models.PositiveIntegerField(default=0)),
                ("advisories_ingested", models.PositiveIntegerField(default=0)),
                ("findings_open", models.PositiveIntegerField(default=0)),
                ("findings_new", models.PositiveIntegerField(default=0)),
                ("findings_mitigated", models.PositiveIntegerField(default=0)),
                ("summary", models.CharField(blank=True, max_length=500)),
                (
                    "job",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="+",
                        to="core.job",
                    ),
                ),
                (
                    "requester",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="+",
                        to=settings.AUTH_USER_MODEL,
                    ),
                ),
            ],
            options={
                "ordering": ("-queued_at", "-pk"),
                "permissions": [("run_vulnerabilityscan", "Can enqueue vulnerability scans")],
                "default_permissions": ("add", "change", "delete", "view"),
                "indexes": [models.Index(fields=["status", "queued_at"], name="netbox_sync_vuln_scan_idx")],
            },
        ),
        migrations.CreateModel(
            name="DeviceVulnerability",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("uuid", models.UUIDField(default=uuid.uuid4, editable=False, unique=True)),
                (
                    "object_kind",
                    models.CharField(
                        choices=[("device", "Device"), ("vm", "Virtual machine")],
                        default="device",
                        max_length=16,
                    ),
                ),
                ("netbox_object_id", models.PositiveBigIntegerField()),
                ("device_name", models.CharField(max_length=200)),
                ("site_name", models.CharField(blank=True, max_length=120)),
                ("role_name", models.CharField(blank=True, max_length=120)),
                ("vendor", models.CharField(blank=True, max_length=120)),
                ("model_name", models.CharField(blank=True, max_length=150)),
                ("detected_version", models.CharField(blank=True, max_length=120)),
                (
                    "match_confidence",
                    models.CharField(
                        choices=[
                            ("exact_cpe", "Exact CPE"),
                            ("version_range", "Version range"),
                            ("model_only", "Model / OS match"),
                        ],
                        default="version_range",
                        max_length=20,
                    ),
                ),
                (
                    "status",
                    models.CharField(
                        choices=[
                            ("open", "Open"),
                            ("acknowledged", "Acknowledged"),
                            ("mitigated", "Mitigated"),
                            ("false_positive", "False positive"),
                        ],
                        default="open",
                        max_length=20,
                    ),
                ),
                ("first_seen_at", models.DateTimeField(default=django.utils.timezone.now)),
                ("last_seen_at", models.DateTimeField(default=django.utils.timezone.now)),
                ("triaged_at", models.DateTimeField(blank=True, null=True)),
                ("triage_note", models.CharField(blank=True, max_length=500)),
                (
                    "advisory",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="findings",
                        to="netbox_sync_plugin.vulnerabilityadvisory",
                    ),
                ),
                (
                    "last_scan",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="findings",
                        to="netbox_sync_plugin.vulnerabilityscanrun",
                    ),
                ),
                (
                    "source",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="findings",
                        to="netbox_sync_plugin.vulnerabilitysource",
                    ),
                ),
                (
                    "triaged_by",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="+",
                        to=settings.AUTH_USER_MODEL,
                    ),
                ),
            ],
            options={
                "ordering": ("-last_seen_at", "device_name", "pk"),
                "permissions": [("triage_devicevulnerability", "Can triage device vulnerabilities")],
                "default_permissions": ("add", "change", "delete", "view"),
                "indexes": [
                    models.Index(fields=["status", "object_kind", "netbox_object_id"], name="netbox_sync_vuln_stat_idx"),
                    models.Index(fields=["object_kind", "netbox_object_id"], name="netbox_sync_vuln_obj_idx"),
                ],
                "constraints": [
                    models.UniqueConstraint(
                        fields=("advisory", "object_kind", "netbox_object_id"),
                        name="unique_device_vulnerability",
                    )
                ],
            },
        ),
        migrations.RunPython(seed_default_vulnerability_feeds, migrations.RunPython.noop),
    ]
