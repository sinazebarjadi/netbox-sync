"""Credential encryption failures are safe, versioned, and rotation-aware."""
import json
import os
import uuid

import pytest
from django.contrib.auth import get_user_model
from django.core.exceptions import ImproperlyConfigured
from django.db import connection

from netbox_sync_plugin.credentials import CredentialError, CredentialStore
from netbox_sync_plugin.models import SyncCredential, SyncCredentialVersion


@pytest.fixture
def credential_tables():
    with connection.schema_editor() as editor:
        editor.create_model(get_user_model())
        editor.create_model(SyncCredential)
        editor.create_model(SyncCredentialVersion)
    yield
    with connection.schema_editor() as editor:
        editor.delete_model(SyncCredentialVersion)
        editor.delete_model(SyncCredential)
        editor.delete_model(get_user_model())


def configure_keys(monkeypatch, **keys):
    generated = {name: CredentialStore.generate_key() if enabled is True else enabled
                 for name, enabled in keys.items()}
    monkeypatch.setenv("NETBOX_SYNC_ENCRYPTION_KEYS", json.dumps(generated))
    monkeypatch.setenv("NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY", next(reversed(keys)))
    return generated


def synthetic_value():
    return uuid.uuid4().hex


def test_credentials_round_trip_rotation_missing_key_and_tamper(monkeypatch, credential_tables):
    keys = configure_keys(monkeypatch, old=True, current=True)
    store = CredentialStore()
    value = synthetic_value()
    first = store.replace("NETBOX_TOKEN", value, actor=None)
    assert store.decrypt(first) == value
    assert first.key_id == "current"
    assert first.ciphertext != value
    assert value not in repr(first) and value not in str(first)

    first.ciphertext = first.ciphertext[:-4] + "AAAA"
    with pytest.raises(CredentialError, match="^Credential decryption failed$") as failure:
        store.decrypt(first)
    assert value not in str(failure.value)

    monkeypatch.setenv("NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY", "old")
    historical = CredentialStore().replace("AE_API_KEY", synthetic_value(), actor=None)
    assert CredentialStore().decrypt(historical) is not None

    monkeypatch.setenv("NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY", "current")
    monkeypatch.setenv("NETBOX_SYNC_ENCRYPTION_KEYS", json.dumps({"current": keys["current"]}))
    with pytest.raises(CredentialError, match="^Credential encryption key is unavailable$"):
        CredentialStore().decrypt(historical)
    monkeypatch.setenv("NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY", "old")
    with pytest.raises(ImproperlyConfigured, match="^Credential encryption is not configured correctly$"):
        CredentialStore().replace("NETBOX_TOKEN", synthetic_value(), actor=None)

    configure_keys(monkeypatch, old=keys["old"], current=keys["current"])
    replacement = synthetic_value()
    second = CredentialStore().replace("NETBOX_TOKEN", replacement, actor=None)
    assert second.pk != first.pk
    assert SyncCredentialVersion.objects.count() == 3
    assert CredentialStore().decrypt(SyncCredentialVersion.objects.get(pk=first.pk)) == value
    assert SyncCredential.objects.get(name="NETBOX_TOKEN").current_version_id == second.pk


def test_rotation_reencrypts_versions_without_returning_plaintext(monkeypatch, credential_tables):
    configure_keys(monkeypatch, retired=True)
    store = CredentialStore()
    first = store.replace("NETBOX_TOKEN", synthetic_value(), actor=None)
    retired_key = json.loads(os.environ["NETBOX_SYNC_ENCRYPTION_KEYS"])["retired"]
    configure_keys(monkeypatch, retired=retired_key, replacement=True)
    assert CredentialStore().rotate() == 1
    first.refresh_from_db()
    assert first.key_id == "replacement"
    assert CredentialStore().decrypt(first) is not None


def test_credentials_error_paths_reject_secret_echo(monkeypatch, credential_tables):
    configure_keys(monkeypatch, current=True)
    store = CredentialStore()
    value = synthetic_value()
    for operation in (
        lambda: store.encrypt("UNKNOWN_SETTING", value),
        lambda: store.replace("NETBOX_TOKEN", "", actor=None),
        lambda: store.decrypt(None),
    ):
        with pytest.raises((CredentialError, ValueError)) as failure:
            operation()
        assert value not in str(failure.value)
        assert str(failure.value) in {
            "Unsupported credential name", "Credential value cannot be empty",
            "Credential decryption failed",
        }
    monkeypatch.setenv("NETBOX_SYNC_ENCRYPTION_KEYS", "not-json")
    with pytest.raises(ImproperlyConfigured, match="^Credential encryption is not configured correctly$"):
        CredentialStore()
    assert os.environ["NETBOX_SYNC_ENCRYPTION_KEYS"] == "not-json"
