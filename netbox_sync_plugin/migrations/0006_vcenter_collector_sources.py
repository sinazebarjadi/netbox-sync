"""Add vcenter collector source support and SyncCollectorSourceOptions table."""
from django.db import migrations, models
import django.db.models.deletion


def backfill_vcenter_sources(apps, schema_editor):
    SyncCollectorProfile = apps.get_model("netbox_sync_plugin", "SyncCollectorProfile")
    SyncCollectorSourceOptions = apps.get_model("netbox_sync_plugin", "SyncCollectorSourceOptions")
    SyncConfigurationRevision = apps.get_model("netbox_sync_plugin", "SyncConfigurationRevision")
    SyncConfigurationState = apps.get_model("netbox_sync_plugin", "SyncConfigurationState")
    SyncCredential = apps.get_model("netbox_sync_plugin", "SyncCredential")

    db_alias = schema_editor.connection.alias
    if SyncCollectorProfile.objects.using(db_alias).filter(family="vcenter").exists():
        return
    revision = SyncConfigurationRevision.objects.using(db_alias).order_by("-number").first()
    if revision is None:
        return
    payload = revision.payload or {}
    vcenters = payload.get("VCENTERS") or []
    if not vcenters:
        return
    state = SyncConfigurationState.objects.using(db_alias).filter(key="default").first()
    credential = state.vcenter_credential if state and state.vcenter_credential_id else None
    if credential is None:
        credential = (
            SyncCredential.objects.using(db_alias).filter(
                kind="username_password", current_version__isnull=False
            ).filter(name__in=("Imported vCenter", "VCENTER_USER")).first()
        )
    if credential is None:
        return
    dc_site_map = payload.get("VCENTER_DC_SITE_MAP") or []
    enabled = bool(payload.get("VCENTER_SYNC_ENABLED", True))
    common_options = {
        "dc_site_map": dc_site_map,
        "cabling_enabled": bool(payload.get("HOST_CABLING_ENABLED", True)),
        "ethernet_enabled": bool(payload.get("HOST_ETHERNET_ENABLED", True)),
        "ilo_enabled": bool(payload.get("HOST_ILO_ENABLED", True)),
    }
    for idx, entry in enumerate(vcenters):
        if not isinstance(entry, (list, tuple)) or len(entry) != 2:
            continue
        name, host = str(entry[0]).strip(), str(entry[1]).strip()
        if not host:
            continue
        profile_name = f"vCenter {name}" if name else f"vCenter {idx + 1}"
        if SyncCollectorProfile.objects.using(db_alias).filter(name=profile_name).exists():
            profile_name = f"{profile_name} ({idx + 1})"
        profile = SyncCollectorProfile.objects.using(db_alias).create(
            name=profile_name[:100],
            family="vcenter",
            enabled=enabled,
            credential=credential,
            addresses=[host.lower()],
            position=idx,
            primary_port=443,
            additional_ports={},
        )
        SyncCollectorSourceOptions.objects.using(db_alias).create(
            profile=profile,
            options=dict(common_options),
        )


class Migration(migrations.Migration):
    dependencies = [
        ("netbox_sync_plugin", "0005_vcenter_run_mode"),
    ]

    operations = [
        migrations.AlterField(
            model_name="synccollectorprofile",
            name="family",
            field=models.CharField(
                choices=[
                    ("redfish", "Redfish"),
                    ("storage", "Storage"),
                    ("san_switch", "SAN switch"),
                    ("cisco", "Cisco"),
                    ("fortigate", "FortiGate"),
                    ("ruckus", "Ruckus"),
                    ("hikvision", "Hikvision"),
                    ("dahua", "Dahua"),
                    ("unv", "Uniview"),
                    ("fortiweb", "FortiWeb"),
                    ("fmc", "FMC"),
                    ("unifi", "UniFi"),
                    ("vcenter", "vCenter"),
                ],
                max_length=40,
            ),
        ),
        migrations.CreateModel(
            name="SyncCollectorSourceOptions",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False)),
                ("options", models.JSONField(blank=True, default=dict)),
                (
                    "profile",
                    models.OneToOneField(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="source_options",
                        to="netbox_sync_plugin.synccollectorprofile",
                    ),
                ),
            ],
        ),
        migrations.RunPython(backfill_vcenter_sources, migrations.RunPython.noop),
    ]
