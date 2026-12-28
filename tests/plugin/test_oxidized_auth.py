"""Unit tests for the nginx auth_request endpoint protecting /oxidized/."""
import pytest
from django.contrib.auth import get_user_model
from django.test import Client
from django.urls import reverse

from tests.plugin.configuration_test_support import (
    db_fixture as db,
    django_user_model_fixture as django_user_model,
    session_table,
    settings_fixture as native_urlconf,
)
from tests.plugin.test_configuration import configuration_tables


pytestmark = pytest.mark.usefixtures("configuration_tables", "native_urlconf", "session_table")


def _auth_url():
    return reverse("plugins:netbox_sync_plugin:oxidized_auth")


def _make_user(username, *, is_superuser=False):
    User = get_user_model()
    user, _ = User.objects.get_or_create(
        username=username,
        defaults={"is_superuser": is_superuser, "is_staff": is_superuser},
    )
    user.is_superuser = is_superuser
    user.is_staff = is_superuser
    user.save()
    return user


def test_oxidized_auth_requires_login():
    c = Client()
    resp = c.get(_auth_url(), HTTP_X_ORIGINAL_METHOD="GET", HTTP_X_ORIGINAL_URI="/oxidized/")
    assert resp.status_code == 401


def test_oxidized_auth_allows_superuser_full_access():
    c = Client()
    c.force_login(_make_user("ox_admin", is_superuser=True))
    for method, uri in (
        ("GET", "/oxidized/"),
        ("GET", "/oxidized/reload"),
        ("GET", "/oxidized/node/next/sw-01"),
        ("POST", "/oxidized/node/next/sw-01"),
    ):
        resp = c.get(_auth_url(), HTTP_X_ORIGINAL_METHOD=method, HTTP_X_ORIGINAL_URI=uri)
        assert resp.status_code == 200
        assert resp["X-Oxidized-Role"] == "admin"


@pytest.mark.parametrize("uri", (
    "/oxidized/",
    "/oxidized/nodes",
    "/oxidized/nodes.json",
    "/oxidized/node/show/sw-01",
    "/oxidized/node/fetch/HQ/sw-01",
    "/oxidized/node/version/diffs",
))
def test_oxidized_auth_allows_readonly_user_gets(uri):
    c = Client()
    c.force_login(_make_user("ox_reader", is_superuser=False))
    resp = c.get(_auth_url(), HTTP_X_ORIGINAL_METHOD="GET", HTTP_X_ORIGINAL_URI=uri)
    assert resp.status_code == 200
    assert resp["X-Oxidized-Role"] == "readonly"


@pytest.mark.parametrize("method,uri", (
    ("GET", "/oxidized/reload"),
    ("GET", "/oxidized/RELOAD?now=1"),
    ("GET", "/oxidized/node/next/sw-01"),
    ("GET", "/oxidized/node/%6eext/sw-01"),
    ("GET", "/oxidized/node/next/HQ/sw-01?force=1"),
    ("GET", "/oxidized/node/delete/sw-01"),
    ("GET", "/oxidized/admin"),
    ("GET", "/oxidized/admin/"),
    ("POST", "/oxidized/nodes"),
    ("PUT", "/oxidized/node/sw-01"),
    ("DELETE", "/oxidized/node/sw-01"),
))
def test_oxidized_auth_blocks_readonly_user_mutations_and_triggers(method, uri):
    c = Client()
    c.force_login(_make_user("ox_reader", is_superuser=False))
    resp = c.get(_auth_url(), HTTP_X_ORIGINAL_METHOD=method, HTTP_X_ORIGINAL_URI=uri)
    assert resp.status_code == 403


def test_oxidized_redirect_requires_login_and_redirects():
    target = reverse("plugins:netbox_sync_plugin:oxidized_redirect")
    anon = Client()
    assert anon.get(target).status_code == 302
    auth = Client()
    auth.force_login(_make_user("ox_reader", is_superuser=False))
    resp = auth.get(target)
    assert resp.status_code == 302
    assert resp["Location"] == "/oxidized/"
