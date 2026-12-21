"""Real schema upgrades preserve operational rows and encrypted history."""
import json
from django.contrib.auth import get_user_model
from django.db import connections
from django.db.migrations.executor import MigrationExecutor
from django.db.migrations.state import ModelState, ProjectState


def apply_migration(migration, state, database):
    with database.schema_editor() as editor:
        for operation in migration.operations:
            next_state = state.clone()
            operation.state_forwards("netbox_sync_plugin", next_state)
            operation.database_forwards("netbox_sync_plugin", editor, state, next_state)
            state = next_state
    return state


def test_upgrade_preserves_legacy_state_and_run(tmp_path):
    from core.models import Job
    connections.databases["configuration_upgrade"] = {
        "ENGINE": "django.db.backends.sqlite3", "NAME": str(tmp_path / "upgrade.sqlite3"),
        "ATOMIC_REQUESTS": False, "AUTOCOMMIT": True, "CONN_MAX_AGE": 0,
        "CONN_HEALTH_CHECKS": False, "OPTIONS": {}, "TIME_ZONE": None,
        "USER": "", "PASSWORD": "", "HOST": "", "PORT": "",
        "TEST": {"CHARSET": None, "COLLATION": None, "NAME": None, "MIRROR": None},
    }
    database = connections["configuration_upgrade"]
    try:
        from django.contrib.auth.models import Group, Permission
        from django.contrib.contenttypes.models import ContentType
        for model in (ContentType, Permission, Group, get_user_model(), Job):
            with database.schema_editor() as editor:
                editor.create_model(model)
        executor = MigrationExecutor(database)
        legacy = executor.loader.get_migration("netbox_sync_plugin", "0001_initial")
        state = ProjectState(real_apps={"auth", "contenttypes", "core"})
        legacy_state = apply_migration(legacy, state, database)
        legacy_apps = legacy_state.apps
        saved_state = legacy_apps.get_model("netbox_sync_plugin", "SyncState").objects.using(
            database.alias).create(key="default", schedule_enabled=True,
                                   interval_minutes=60, retention_runs=12)
        saved_run = legacy_apps.get_model("netbox_sync_plugin", "SyncRun").objects.using(
            database.alias).create(trigger="manual", status="succeeded", summary="Legacy history")

        upgrade = executor.loader.get_migration(
            "netbox_sync_plugin", "0002_synccredential_alter_syncrun_options_and_more")
        upgraded_apps = apply_migration(upgrade, legacy_state, database).apps
        upgraded_state = upgraded_apps.get_model("netbox_sync_plugin", "SyncState").objects.using(
            database.alias).get(pk=saved_state.pk)
        upgraded_run = upgraded_apps.get_model("netbox_sync_plugin", "SyncRun").objects.using(
            database.alias).get(pk=saved_run.pk)
        assert (upgraded_state.schedule_enabled, upgraded_state.interval_minutes,
                upgraded_state.retention_runs) == (True, 60, 12)
        assert upgraded_run.summary == "Legacy history"
        assert upgraded_run.configuration_revision_id is None
        assert upgraded_run.credential_versions == {}
        with database.cursor() as cursor:
            tables = {row[0] for row in cursor.execute(
                "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        assert "netbox_sync_plugin_syncconfigurationrevision" in tables
        assert "netbox_sync_plugin_synccredentialversion" in tables
    finally:
        database.close()
        del connections.databases["configuration_upgrade"]


def test_catalog_upgrade_classifies_credentials_before_first_revision(tmp_path, monkeypatch):
    from netbox_sync_plugin.credentials import CredentialStore
    monkeypatch.setenv("NETBOX_SYNC_ENCRYPTION_KEYS", json.dumps({"test": CredentialStore.generate_key()}))
    monkeypatch.setenv("NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY", "test")
    connections.databases["credential_only_upgrade"] = {
        "ENGINE": "django.db.backends.sqlite3", "NAME": str(tmp_path / "credential-only.sqlite3"),
        "ATOMIC_REQUESTS": False, "AUTOCOMMIT": True, "CONN_MAX_AGE": 0,
        "CONN_HEALTH_CHECKS": False, "OPTIONS": {}, "TIME_ZONE": None,
        "USER": "", "PASSWORD": "", "HOST": "", "PORT": "",
        "TEST": {"CHARSET": None, "COLLATION": None, "NAME": None, "MIRROR": None},
    }
    database = connections["credential_only_upgrade"]
    try:
        from core.models import Job
        from django.contrib.auth.models import Group, Permission
        from django.contrib.contenttypes.models import ContentType
        for model in (ContentType, Permission, Group, get_user_model(), Job):
            with database.schema_editor() as editor:
                editor.create_model(model)
        executor = MigrationExecutor(database)
        state = ProjectState(real_apps={"auth", "contenttypes", "core"})
        for name in ("0001_initial", "0002_synccredential_alter_syncrun_options_and_more"):
            state = apply_migration(executor.loader.get_migration(
                "netbox_sync_plugin", name), state, database)
        legacy = state.apps
        saved = {}
        for name, kind in (("NETBOX_TOKEN", "api_token"), ("AE_API_KEY", "api_key")):
            credential = legacy.get_model("netbox_sync_plugin", "SyncCredential").objects.using(
                database.alias).create(name=name)
            encrypted = CredentialStore().encrypt(name, "synthetic-value")
            version = legacy.get_model("netbox_sync_plugin", "SyncCredentialVersion").objects.using(
                database.alias).create(credential=credential, key_id=encrypted.key_id,
                                       ciphertext=encrypted.ciphertext)
            credential.current_version = version
            credential.save(using=database.alias, update_fields=("current_version",))
            saved[name] = (kind, version.ciphertext)
        apply_migration(executor.loader.get_migration(
            "netbox_sync_plugin", "0003_object_catalogs"), state, database)
        from netbox_sync_plugin.models import SyncCredential
        for name, (kind, ciphertext) in saved.items():
            credential = SyncCredential.objects.using(database.alias).get(name=name)
            assert credential.kind == kind
            assert credential.current_version.ciphertext == ciphertext
            assert credential.current_version.structured is False
    finally:
        database.close()
        del connections.databases["credential_only_upgrade"]


def test_object_catalog_upgrade_preserves_legacy_envelopes(tmp_path, monkeypatch):
    from netbox_sync_plugin.credentials import CredentialStore
    from netbox_sync_plugin.models import SyncCollectorProfile, SyncCredential, SyncMapping
    monkeypatch.setenv("NETBOX_SYNC_ENCRYPTION_KEYS", json.dumps({"test": CredentialStore.generate_key()}))
    monkeypatch.setenv("NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY", "test")
    connections.databases["catalog_upgrade"] = {
        "ENGINE": "django.db.backends.sqlite3", "NAME": str(tmp_path / "catalog.sqlite3"),
        "ATOMIC_REQUESTS": False, "AUTOCOMMIT": True, "CONN_MAX_AGE": 0,
        "CONN_HEALTH_CHECKS": False, "OPTIONS": {}, "TIME_ZONE": None,
        "USER": "", "PASSWORD": "", "HOST": "", "PORT": "",
        "TEST": {"CHARSET": None, "COLLATION": None, "NAME": None, "MIRROR": None},
    }
    database = connections["catalog_upgrade"]
    try:
        from core.models import Job
        from django.contrib.auth.models import Group, Permission
        from django.contrib.contenttypes.models import ContentType
        for model in (ContentType, Permission, Group, get_user_model(), Job):
            with database.schema_editor() as editor:
                editor.create_model(model)
        executor = MigrationExecutor(database)
        state = ProjectState(real_apps={"auth", "contenttypes", "core"})
        state = apply_migration(executor.loader.get_migration(
            "netbox_sync_plugin", "0001_initial"), state, database)
        state = apply_migration(executor.loader.get_migration(
            "netbox_sync_plugin", "0002_synccredential_alter_syncrun_options_and_more"), state, database)
        legacy = state.apps
        store = CredentialStore()
        saved_versions = {}
        for name, secret in (("NETBOX_TOKEN", "legacy-token"), ("REDFISH_USER", "legacy-user"),
                             ("REDFISH_PASS", "legacy-password")):
            credential = legacy.get_model("netbox_sync_plugin", "SyncCredential").objects.using(
                database.alias).create(name=name)
            version = store.encrypt(name, secret)
            historical_version = legacy.get_model("netbox_sync_plugin", "SyncCredentialVersion")(
                uuid=version.uuid, key_id=version.key_id, ciphertext=version.ciphertext,
                credential_id=credential.pk)
            historical_version.save(using=database.alias)
            version = historical_version
            credential.current_version = version
            credential.save(using=database.alias, update_fields=("current_version",))
            saved_versions[name] = (str(version.uuid), version.ciphertext)
        from netbox_sync_plugin.config_schema import normalize
        payload = normalize({"NETBOX_URL": "https://netbox.test", "BMC_RANGES": ["192.0.2.10/32"]})
        payload.update({name: {"configured": True} for name in saved_versions})
        legacy.get_model("netbox_sync_plugin", "SyncConfigurationRevision").objects.using(
            database.alias).create(
                number=0, payload={**payload, "SITE_KEYWORD_MAP": [["legacy", "Legacy Site"]]},
                status="superseded")
        revision = legacy.get_model("netbox_sync_plugin", "SyncConfigurationRevision").objects.using(
            database.alias).create(number=1, payload=payload, status="active",
                                   credential_names=sorted(saved_versions))
        revision.credential_versions.set(legacy.get_model(
            "netbox_sync_plugin", "SyncCredentialVersion").objects.using(database.alias).all())
        legacy.get_model("netbox_sync_plugin", "SyncConfigurationState").objects.using(
            database.alias).create(key="default", current_revision=revision)

        apply_migration(executor.loader.get_migration(
            "netbox_sync_plugin", "0003_object_catalogs"), state, database)
        profile = SyncCollectorProfile.objects.using(database.alias).get(family="redfish")
        assert profile.addresses == ["192.0.2.10/32"]
        assert CredentialStore().decrypt_parts(profile.credential.current_version) == {
            "username": "legacy-user", "password": "legacy-password"}
        assert SyncCredential.objects.using(database.alias).get(name="NETBOX_TOKEN").kind == "api_token"
        assert SyncMapping.objects.using(database.alias).filter(kind="default_role").exists()
        for name, (version_uuid, ciphertext) in saved_versions.items():
            credential = SyncCredential.objects.using(database.alias).get(name=name)
            assert str(credential.current_version.uuid) == version_uuid
            assert credential.current_version.ciphertext == ciphertext
    finally:
        database.close()
        del connections.databases["catalog_upgrade"]
