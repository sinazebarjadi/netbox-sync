"""Encrypted char field using Fernet (cryptography is already in the venv).

Key is derived from Django's SECRET_KEY via PBKDF2, so no extra packages
or key files are needed. Works offline — important because the NetBox
server has no internet access.
"""
import base64
import hashlib

from cryptography.fernet import Fernet, InvalidToken
from django.conf import settings
from django.db import models


def _get_fernet() -> Fernet:
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        settings.SECRET_KEY.encode(),
        b"netbox_chat_user_ai_config",
        100_000,
    )
    return Fernet(base64.urlsafe_b64encode(digest))


class EncryptedCharField(models.CharField):
    """CharField transparently encrypted at rest with Fernet."""

    def from_db_value(self, value, expression, connection):
        if not value:
            return ""
        try:
            return _get_fernet().decrypt(value.encode()).decode()
        except (InvalidToken, ValueError):
            return ""  # unreadable — treat as unset

    def get_prep_value(self, value):
        value = super().get_prep_value(value)
        if not value:
            return ""
        return _get_fernet().encrypt(value.encode()).decode()
