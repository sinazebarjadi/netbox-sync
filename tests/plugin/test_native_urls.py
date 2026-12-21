"""Native configuration URL authorization and HTTP method boundaries."""
import pytest
from django.test import Client
from django.urls import reverse

from tests.plugin.configuration_test_support import (
    django_user_model_fixture as django_user_model, session_table,
    settings_fixture as native_urlconf,
)
from tests.plugin.test_configuration import configuration_tables  # noqa: F401


pytestmark = pytest.mark.usefixtures("configuration_tables", "native_urlconf", "session_table")
NAMESPACE = "plugins:netbox_sync_plugin:"
PAGE_NAMES = (
    "general_settings", "collectors", "mappings", "credentials",
    "connection_tests", "configuration_history",
)


@pytest.fixture
def users(django_user_model):
    normal = django_user_model.objects.create_user(username="ordinary", password="test-password")
    superuser = django_user_model.objects.create_superuser(username="admin", password="test-password")
    return normal, superuser


def url(name, revision_uuid=None):
    args = (revision_uuid,) if revision_uuid is not None else None
    return reverse(NAMESPACE + name, args=args)


@pytest.mark.parametrize("name", PAGE_NAMES)
def test_native_urls_require_superuser_and_method(name, users):
    normal, superuser = users
    target = url(name)
    response = Client().get(target)
    assert response.status_code == 302 and "/login/" in response["Location"]
    normal_client = Client()
    normal_client.force_login(normal)
    assert normal_client.get(target).status_code == 403
    assert normal_client.post(target, {}).status_code == 403
    admin_client = Client()
    admin_client.force_login(superuser)
    assert admin_client.get(target).status_code == 200
    expected_post = 405 if name == "configuration_history" else 200
    assert admin_client.post(target, {}).status_code == expected_post
    if name == "connection_tests":
        from netbox_sync_plugin.models import SyncConnectionTest
        assert not SyncConnectionTest.objects.exists()


def test_configuration_mutations_do_not_accept_get(users):
    _, superuser = users
    client = Client()
    client.force_login(superuser)
    for name, identifier in (("retry_activation", "00000000-0000-0000-0000-000000000000"),
                             ("clone_revision", "00000000-0000-0000-0000-000000000000")):
        target = url(name, identifier)
        response = client.get(target)
        assert response.status_code == 405


def test_operations_remains_independent_from_configuration_pages(users):
    normal, superuser = users
    client = Client()
    client.force_login(normal)
    assert client.get(url("general_settings")).status_code == 403
    client.force_login(superuser)
    assert client.get(url("operations")).status_code in (200, 403)


def test_url_names_and_native_menu_entries(users):
    assert url("general_settings") == "/plugins/netbox-sync/settings/general/"
    assert url("collectors") == "/plugins/netbox-sync/settings/collectors/"
    assert url("mappings") == "/plugins/netbox-sync/settings/mappings/"
    assert url("credentials") == "/plugins/netbox-sync/settings/credentials/"
    assert url("connection_tests") == "/plugins/netbox-sync/tests/"
    assert url("configuration_history") == "/plugins/netbox-sync/settings/history/"
    from netbox_sync_plugin.navigation import menu_items
    by_link = {item.link: item for item in menu_items}
    for name in PAGE_NAMES:
        item = by_link[NAMESPACE + name]
        assert item.staff_only and not item.permissions
    assert by_link[NAMESPACE + "operations"].permissions == ("netbox_sync_plugin.view_syncrun",)
