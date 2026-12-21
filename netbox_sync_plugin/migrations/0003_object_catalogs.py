"""Reusable object catalogs; preserve legacy encrypted credential envelopes."""
import uuid
import django.db.models.deletion
import django.utils.timezone
from django.conf import settings
from django.db import migrations, models


def backfill(apps, schema_editor):
    """Create catalog rows using only this migration's historical schema."""
    import json
    from django.utils import timezone
    from netbox_sync_plugin.config_schema import FAMILY_SPECS, PUBLIC_SPECS
    from netbox_sync_plugin.credentials import CredentialStore

    database = schema_editor.connection.alias
    revision_model = apps.get_model("netbox_sync_plugin", "SyncConfigurationRevision")
    state_model = apps.get_model("netbox_sync_plugin", "SyncConfigurationState")
    credential_model = apps.get_model("netbox_sync_plugin", "SyncCredential")
    version_model = apps.get_model("netbox_sync_plugin", "SyncCredentialVersion")
    profile_model = apps.get_model("netbox_sync_plugin", "SyncCollectorProfile")
    mapping_model = apps.get_model("netbox_sync_plugin", "SyncMapping")
    credentials = {credential.name: credential
                   for credential in credential_model.objects.using(database)}
    # Credentials may validly exist before any configuration revision. Classify these
    # immutable envelopes even when no object backfill is possible yet.
    for setting, kind in (("NETBOX_TOKEN", "api_token"), ("AE_API_KEY", "api_key")):
        credential = credentials.get(setting)
        if credential is not None:
            credential.kind = kind
            credential.save(using=database, update_fields=("kind",))
    revision = revision_model.objects.using(database).order_by("-number").first()
    if revision is None or not state_model.objects.using(database).exists():
        return
    payload = revision.payload
    store = CredentialStore()
    state = state_model.objects.using(database).get(key="default")
    for setting, field in (("NETBOX_TOKEN", "netbox_credential"),
                           ("AE_API_KEY", "assetexplorer_credential")):
        credential = credentials.get(setting)
        if credential is not None and getattr(state, field + "_id") is None:
            setattr(state, field, credential)
    paired = {}
    for family, specs in FAMILY_SPECS.items():
        ranges = payload.get(specs["range"].name) or []
        versions = [credentials.get(spec.name).current_version if credentials.get(spec.name) else None
                    for spec in specs["credentials"]]
        if not ranges or not all(versions):
            continue
        pair_key = tuple(version.uuid for version in versions)
        if pair_key not in paired:
            credential = credential_model.objects.using(database).create(
                name=f"Imported {specs['range'].category}", kind="username_password",
                replaced_at=timezone.now())
            parts = {"username": store.decrypt(versions[0]), "password": store.decrypt(versions[1])}
            encrypted = store.encrypt("NETBOX_TOKEN", json.dumps(parts, ensure_ascii=False))
            version = version_model.objects.using(database).create(
                credential=credential, key_id=encrypted.key_id, ciphertext=encrypted.ciphertext,
                structured=True)
            credential.current_version = version
            credential.save(using=database, update_fields=("current_version",))
            paired[pair_key] = credential
        port_name = next(name for name, spec in PUBLIC_SPECS.items()
                         if spec.family == family and spec.kind == "port" and name != "FORTIGATE_SSH_PORT")
        profile_model.objects.using(database).get_or_create(
            name=f"Imported {specs['range'].category}", family=family,
            defaults={"credential": paired[pair_key], "addresses": ranges,
                      "primary_port": payload.get(port_name, PUBLIC_SPECS[port_name].default),
                      "additional_ports": {name: payload[name] for name, spec in PUBLIC_SPECS.items()
                                           if spec.family == family and spec.kind == "port"
                                           and name != port_name and name in payload}})
    mapping_types = {"site_keyword": "SITE_KEYWORD_MAP", "site_network": "SITE_IP_MAP",
                     "ha_group": "RUCKUS_HA_MAP", "power_override": "POWER_DEFAULT_WATTS_JSON"}
    for kind, setting in mapping_types.items():
        rows = payload.get(setting) or []
        rows = rows.items() if isinstance(rows, dict) else rows
        for position, row in enumerate(rows):
            key, value, *rest = row
            mapping_model.objects.using(database).get_or_create(
                kind=kind, key=str(key), defaults={"name": str(key), "value": str(value),
                "secondary_value": str(rest[0]) if rest else "", "position": position})
    for name, spec in PUBLIC_SPECS.items():
        if name.startswith("DEFAULT_") and name != "DEFAULT_SITE_NAME" and payload.get(name) is not None:
            mapping_model.objects.using(database).get_or_create(
                kind="default_role", key=name, defaults={
                    "name": name.replace("_", " ").title(), "value": payload[name]})
    state.save(using=database)


class Migration(migrations.Migration):
    dependencies = [
        ("netbox_sync_plugin", "0002_synccredential_alter_syncrun_options_and_more"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]
    operations = [
        migrations.AddField(model_name="synccredential", name="kind", field=models.CharField(
            choices=[("username_password", "Username and password"), ("api_token", "API token"),
                     ("api_key", "API key")], default="username_password", max_length=30)),
        migrations.AlterField(model_name="synccredential", name="name", field=models.CharField(
            max_length=150, unique=True)),
        migrations.AddField(model_name="synccredentialversion", name="structured", field=models.BooleanField(default=False)),
        migrations.AddField(model_name="syncconfigurationrevision", name="catalog_payload", field=models.JSONField(
            blank=True, default=dict)),
        migrations.AddField(model_name="syncconfigurationrevision", name="secret_versions", field=models.JSONField(default=dict)),
        migrations.AlterField(model_name="syncconfigurationrevision", name="source", field=models.CharField(
            choices=[("form", "Form"), ("import", "Environment import"), ("clone", "Revision clone"),
                     ("catalog", "Object catalog")], default="form", max_length=20)),
        migrations.AddField(model_name="syncconfigurationstate", name="netbox_credential", field=models.ForeignKey(
            blank=True, null=True, on_delete=django.db.models.deletion.PROTECT, related_name="netbox_states",
            to="netbox_sync_plugin.synccredential")),
        migrations.AddField(model_name="syncconfigurationstate", name="assetexplorer_credential", field=models.ForeignKey(
            blank=True, null=True, on_delete=django.db.models.deletion.PROTECT,
            related_name="assetexplorer_states", to="netbox_sync_plugin.synccredential")),
        migrations.CreateModel(name="SyncCollectorProfile", fields=[
            ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
            ("uuid", models.UUIDField(default=uuid.uuid4, editable=False, unique=True)),
            ("name", models.CharField(max_length=100, unique=True)),
            ("family", models.CharField(choices=[
                ("redfish", "Redfish"), ("storage", "Storage"), ("san_switch", "SAN switch"),
                ("cisco", "Cisco"), ("fortigate", "FortiGate"), ("ruckus", "Ruckus"),
                ("hikvision", "Hikvision"), ("dahua", "Dahua"), ("unv", "Uniview"),
                ("fortiweb", "FortiWeb"), ("fmc", "FMC"), ("unifi", "UniFi")], max_length=40)),
            ("enabled", models.BooleanField(default=True)),
            ("addresses", models.JSONField(blank=True, default=list)),
            ("position", models.PositiveIntegerField(default=0)),
            ("primary_port", models.PositiveIntegerField(default=443)),
            ("additional_ports", models.JSONField(blank=True, default=dict)),
            ("created_at", models.DateTimeField(default=django.utils.timezone.now)),
            ("updated_at", models.DateTimeField(auto_now=True)),
            ("credential", models.ForeignKey(on_delete=django.db.models.deletion.PROTECT,
                related_name="collector_profiles", to="netbox_sync_plugin.synccredential")),
        ], options={"ordering": ("created_at", "uuid")}),
        migrations.CreateModel(name="SyncMapping", fields=[
            ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
            ("uuid", models.UUIDField(default=uuid.uuid4, editable=False, unique=True)),
            ("kind", models.CharField(choices=[
                ("site_keyword", "Site keyword mapping"), ("site_network", "Site network mapping"),
                ("ha_group", "HA group"), ("default_role", "Default role"),
                ("power_override", "Power model override")], max_length=30)),
            ("name", models.CharField(max_length=150)),
            ("key", models.CharField(max_length=200)),
            ("value", models.CharField(blank=True, max_length=200)),
            ("secondary_value", models.CharField(blank=True, max_length=200)),
            ("position", models.PositiveIntegerField(default=0)),
            ("enabled", models.BooleanField(default=True)),
            ("created_at", models.DateTimeField(default=django.utils.timezone.now)),
            ("updated_at", models.DateTimeField(auto_now=True)),
        ], options={"ordering": ("kind", "position", "created_at", "uuid")}),
        migrations.AddConstraint(model_name="syncmapping", constraint=models.UniqueConstraint(
            fields=("kind", "key"), name="unique_catalog_mapping_key")),
        migrations.RunPython(backfill, migrations.RunPython.noop),
    ]
