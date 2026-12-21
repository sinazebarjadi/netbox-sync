"""Server-side authenticated encryption for immutable credential versions."""
import base64
import json
import os

from cryptography.fernet import Fernet, InvalidToken
from django.core.exceptions import ImproperlyConfigured
from django.db import connection, transaction
from django.utils import timezone

from .config_schema import SECRET_SPECS
from .models import SyncCredential, SyncCredentialVersion


class CredentialError(Exception):
    """Fixed public messages; underlying cryptographic errors stay private."""


class CredentialStore:
    def __init__(self):
        self._keys, self.active_key = self._load_keys()

    @staticmethod
    def generate_key():
        return Fernet.generate_key().decode("ascii")

    @staticmethod
    def _load_keys():
        try:
            configured = json.loads(os.environ.get("NETBOX_SYNC_ENCRYPTION_KEYS", ""))
            if not isinstance(configured, dict) or not configured:
                raise ValueError
            active = os.environ["NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY"]
            if not active or active not in configured:
                raise ValueError
            keys = {}
            for key_id, encoded in configured.items():
                if not isinstance(key_id, str) or not re_valid_key_id(key_id) or not isinstance(encoded, str):
                    raise ValueError
                if len(base64.urlsafe_b64decode(encoded.encode("ascii"))) != 32:
                    raise ValueError
                keys[key_id] = Fernet(encoded.encode("ascii"))
            return keys, active
        except (KeyError, TypeError, ValueError, json.JSONDecodeError, UnicodeError):
            raise ImproperlyConfigured("Credential encryption is not configured correctly") from None

    def encrypt(self, name, value):
        if name not in SECRET_SPECS:
            raise ValueError("Unsupported credential name")
        if not isinstance(value, str) or not value:
            raise ValueError("Credential value cannot be empty")
        try:
            token = self._keys[self.active_key].encrypt(value.encode("utf-8")).decode("ascii")
        except Exception:
            raise CredentialError("Credential encryption failed") from None
        return SyncCredentialVersion(key_id=self.active_key, ciphertext=token)

    def decrypt(self, version):
        if version is None:
            raise CredentialError("Credential decryption failed")
        key = self._keys.get(version.key_id)
        if key is None:
            raise CredentialError("Credential encryption key is unavailable")
        try:
            return key.decrypt(version.ciphertext.encode("ascii")).decode("utf-8")
        except (InvalidToken, ValueError, TypeError, UnicodeError):
            raise CredentialError("Credential decryption failed") from None

    def replace_parts(self, name, kind, parts, actor, database="default", _migration_backfill=False):
        if (isinstance(name, str) and name.strip() in SECRET_SPECS and not _migration_backfill):
            raise ValueError("Legacy logical credentials require their dedicated rotation service")
        if kind not in dict(__import__("netbox_sync_plugin.catalog_models", fromlist=["CREDENTIAL_KINDS"]).CREDENTIAL_KINDS):
            raise ValueError("Unsupported credential type")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("Credential name is required")
        expected = {"username_password": {"username", "password"},
                    "api_token": {"value"}, "api_key": {"value"}}[kind]
        if not isinstance(parts, dict) or set(parts) != expected or any(
                not isinstance(value, str) or not value for value in parts.values()):
            raise ValueError("Required credential values are missing")
        # One encrypted JSON document keeps username and password together and
        # prevents any secret material entering a public revision payload.
        candidate = self.encrypt("NETBOX_TOKEN", json.dumps(parts, ensure_ascii=False))
        candidate.structured = True
        with transaction.atomic(using=database):
            credential, _ = SyncCredential.objects.using(database).select_for_update().get_or_create(
                name=name.strip())
            # Legacy logical credentials retain their decryption and kind
            # semantics; reusable object links never change that contract.
            if credential.name not in SECRET_SPECS:
                credential.kind = kind
            candidate.credential = credential
            candidate.created_by = actor
            candidate.save(using=database)
            credential.current_version = candidate
            credential.replaced_at = timezone.now()
            credential.save(using=database, update_fields=("kind", "current_version", "replaced_at"))
        return credential

    def decrypt_parts(self, version):
        value = self.decrypt(version)
        if not version.structured:
            return {"value": value}
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError:
            return {"value": value}
        if not isinstance(parsed, dict):
            raise CredentialError("Credential decryption failed")
        return parsed

    def replace(self, name, value, actor):
        candidate = self.encrypt(name, value)
        with transaction.atomic():
            credential, _ = SyncCredential.objects.select_for_update().get_or_create(name=name)
            credential.kind = ("api_token" if name == "NETBOX_TOKEN" else
                               "api_key" if name == "AE_API_KEY" else "username_password")
            candidate.credential = credential
            candidate.created_by = actor
            candidate.save()
            credential.current_version = candidate
            credential.replaced_at = timezone.now()
            credential.save(update_fields=("kind", "current_version", "replaced_at"))
        return candidate

    def rotate(self):
        with transaction.atomic():
            versions = list(SyncCredentialVersion.objects.select_for_update().select_related("credential"))
            replacements = []
            for version in versions:
                if version.key_id == self.active_key:
                    continue
                value = self.decrypt(version)
                # Reusable names are not legacy logical settings; the generic
                # NetBox envelope label does not become plaintext or metadata.
                replacement = self.encrypt("NETBOX_TOKEN", value)
                replacement.structured = version.structured
                replacements.append((version, replacement))
            # The narrow model service permits only encryption-envelope changes
            # during this transaction; logical values and version IDs stay fixed.
            for version, replacement in replacements:
                # SELECT FOR UPDATE prevents replacement on supported databases.
                # The original envelope predicate also fails closed if a backend
                # cannot honor that lock or a writer changes the version anyway.
                with connection.cursor() as cursor:
                    cursor.execute(
                        f'UPDATE "{version._meta.db_table}" '
                        'SET "key_id" = %s, "ciphertext" = %s '
                        'WHERE "id" = %s AND "key_id" = %s AND "ciphertext" = %s',
                        [replacement.key_id, replacement.ciphertext, version.pk,
                         version.key_id, version.ciphertext])
                    if cursor.rowcount != 1:
                        raise CredentialError("Credential changed during rotation")
            return len(replacements)


def re_valid_key_id(value):
    return bool(value) and all(character.isalnum() or character in "-_" for character in value)
