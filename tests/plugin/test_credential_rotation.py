"""Explicit server-side key rotation preserves snapshots without disclosing values."""
import json
import os

import pytest
from django.core.management import CommandError, call_command
from django.db import connection

from netbox_sync_plugin.credentials import CredentialError, CredentialStore
from netbox_sync_plugin.models import (
    SyncConfigurationRevision, SyncConnectionTest, SyncCredential, SyncCredentialVersion, SyncRun,
)
from tests.plugin.configuration_test_support import django_user_model_fixture as django_user_model
from tests.plugin.test_credentials import configure_keys, synthetic_value


@pytest.fixture
def credential_tables(django_user_model):
    from core.models import Job
    models = (SyncConfigurationRevision, SyncCredential, SyncCredentialVersion,
              SyncRun, SyncConnectionTest)
    with connection.schema_editor() as editor:
        editor.create_model(django_user_model)
        editor.create_model(Job)
        for model in models:
            editor.create_model(model)
    yield
    with connection.schema_editor() as editor:
        for model in reversed(models):
            editor.delete_model(model)
        editor.delete_model(Job)
        editor.delete_model(django_user_model)


def test_rotation_reencrypts_all_versions_preserves_snapshots(
        monkeypatch, credential_tables, capsys):
    monkeypatch.setenv("NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY", "old")
    old = configure_keys(monkeypatch, old=True)
    store = CredentialStore()
    first = store.replace("NETBOX_TOKEN", synthetic_value(), actor=None)
    historical = store.replace("NETBOX_TOKEN", synthetic_value(), actor=None)
    other = store.replace("AE_API_KEY", synthetic_value(), actor=None)
    current = store.replace("STORAGE_PASS", synthetic_value(), actor=None)
    run = SyncRun.objects.create(trigger="manual", credential_versions={
        "NETBOX_TOKEN": first.pk, "AE_API_KEY": other.pk})
    check = SyncConnectionTest.objects.create(target="netbox", credential_versions={
        "NETBOX_TOKEN": historical.pk, "STORAGE_PASS": current.pk})
    values = {version.pk: store.decrypt(version)
              for version in (first, historical, other, current)}
    ids = {version.pk for version in (first, historical, other, current)}
    new = configure_keys(monkeypatch, old=old["old"], new=True)

    call_command("netbox_sync", "rotate-credentials")
    output = capsys.readouterr()
    assert "4" in output.out
    assert not output.err
    assert set(SyncCredentialVersion.objects.values_list("pk", flat=True)) == ids
    assert set(SyncCredentialVersion.objects.values_list("key_id", flat=True)) == {"new"}
    for version in SyncCredentialVersion.objects.all():
        assert CredentialStore().decrypt(version) == values[version.pk]
        assert values[version.pk] not in version.ciphertext
    run.refresh_from_db()
    check.refresh_from_db()
    assert run.credential_versions == {"NETBOX_TOKEN": first.pk, "AE_API_KEY": other.pk}
    assert check.credential_versions == {"NETBOX_TOKEN": historical.pk, "STORAGE_PASS": current.pk}
    assert SyncCredential.objects.get(name="NETBOX_TOKEN").current_version_id == historical.pk
    forbidden = [*values.values(), *old.values(), *new.values()]
    assert all(value not in output.out + output.err for value in forbidden)
    assert CredentialStore().rotate() == 0


def test_rotation_does_not_replace_current_version_mapping(monkeypatch, credential_tables):
    old = configure_keys(monkeypatch, old=True)
    historical = CredentialStore().replace("NETBOX_TOKEN", synthetic_value(), actor=None)
    configure_keys(monkeypatch, old=old["old"], new=True)
    replacement = CredentialStore().replace("NETBOX_TOKEN", synthetic_value(), actor=None)
    rotated = CredentialStore().rotate()
    assert rotated == 1
    assert SyncCredential.objects.get(name="NETBOX_TOKEN").current_version_id == replacement.pk
    historical.refresh_from_db()
    replacement.refresh_from_db()
    assert (historical.key_id, replacement.key_id) == ("new", "new")


def test_rotation_locks_history_before_reading_and_reencrypts_each_original_version(
        monkeypatch, credential_tables):
    old = configure_keys(monkeypatch, old=True)
    first = CredentialStore().replace("NETBOX_TOKEN", synthetic_value(), actor=None)
    configure_keys(monkeypatch, old=old["old"], new=True)
    original = CredentialStore.decrypt
    seen = []

    def rotate_selected_version(self, version):
        seen.append(version.pk)
        if len(seen) == 1:
            # Simulate a concurrent replacement of this locked version: rotation
            # must never preserve its newly installed plaintext under another ID.
            with connection.cursor() as cursor:
                cursor.execute(
                    f'UPDATE "{SyncCredentialVersion._meta.db_table}" '
                    'SET "key_id" = %s, "ciphertext" = %s WHERE "id" = %s',
                    ["new", self._keys["new"].encrypt(synthetic_value().encode()).decode(), version.pk])
        return original(self, version)

    monkeypatch.setattr(CredentialStore, "decrypt", rotate_selected_version)
    with pytest.raises(CredentialError, match="^Credential changed during rotation$"):
        CredentialStore().rotate()
    first.refresh_from_db()
    assert first.key_id == "old"
    assert seen == [first.pk]


def test_rotation_missing_old_key_fails_generically_without_mutation(
        monkeypatch, credential_tables, capsys):
    old = configure_keys(monkeypatch, old=True)
    version = CredentialStore().replace("NETBOX_TOKEN", synthetic_value(), actor=None)
    original = version.ciphertext
    monkeypatch.setenv("NETBOX_SYNC_ENCRYPTION_KEYS", json.dumps({"new": CredentialStore.generate_key()}))
    monkeypatch.setenv("NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY", "new")
    with pytest.raises(CredentialError, match="^Credential encryption key is unavailable$"):
        CredentialStore().rotate()
    with pytest.raises(CommandError) as failure:
        call_command("netbox_sync", "rotate-credentials")
    output = capsys.readouterr()
    assert str(failure.value) == "Credential rotation failed"
    assert version.ciphertext == original
    assert SyncCredentialVersion.objects.get(pk=version.pk).ciphertext == original
    for text in (str(failure.value), output.out, output.err):
        assert old["old"] not in text
        assert os_environ_not_logged(text)


def os_environ_not_logged(text):
    return os.environ["NETBOX_SYNC_ENCRYPTION_KEYS"] not in text


def test_rotation_missing_target_or_invalid_key_fails_generically(monkeypatch, capsys):
    for keys, active in (("{}", ""), ('{"old": "not-a-key"}', "missing"), ('{"old": "not-a-key"}', "old")):
        monkeypatch.setenv("NETBOX_SYNC_ENCRYPTION_KEYS", keys)
        monkeypatch.setenv("NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY", active)
        with pytest.raises(CommandError) as failure:
            call_command("netbox_sync", "rotate-credentials")
        assert str(failure.value) == "Credential rotation failed"
        assert keys not in str(failure.value)
    output = capsys.readouterr()
    assert output.out == "" and output.err == ""


def test_rotation_command_has_no_secret_or_generic_export_options(capsys):
    from netbox_sync_plugin.management.commands.netbox_sync import Command
    parser = __import__("argparse").ArgumentParser()
    Command().add_arguments(parser)
    with pytest.raises(SystemExit):
        parser.parse_args(["rotate-credentials", "--key", "do-not-accept"])
    with pytest.raises(SystemExit):
        parser.parse_args(["rotate-credentials", "--export"])
    with pytest.raises(SystemExit):
        parser.parse_args(["export-configuration"])
    output = capsys.readouterr()
    assert "do-not-accept" not in output.out
