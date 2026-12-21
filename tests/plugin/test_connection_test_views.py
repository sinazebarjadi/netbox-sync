"""Native superuser connection-test form, history and no-web-execution tests."""
from pathlib import Path
from types import SimpleNamespace

import pytest
from django.test import Client
from django.urls import reverse

from netbox_sync_plugin.models import SyncConnectionTest, SyncConfigurationEvent, SyncRun
from tests.plugin.configuration_test_support import (
    db_fixture as db, django_user_model_fixture as django_user_model,
    session_table, settings_fixture as native_urlconf,
)
from tests.plugin.test_configuration import (
    activate_initial, configuration_tables, stored_credential,
)


pytestmark = pytest.mark.usefixtures("configuration_tables", "native_urlconf", "session_table")


def target():
    return reverse("plugins:netbox_sync_plugin:connection_tests")


def csrf(client):
    response = client.get(target())
    assert response.status_code == 200
    return response.cookies["csrftoken"].value


@pytest.fixture
def admin_client(db, django_user_model):
    user = django_user_model.objects.create_superuser(
        username="connection-admin", password="native-password")
    client = Client(enforce_csrf_checks=True)
    client.force_login(user)
    client.user = user
    return client


@pytest.fixture
def configured(admin_client, stored_credential):
    return activate_initial()


def test_anonymous_and_non_superuser_are_denied(db, django_user_model):
    client = Client()
    assert client.get(target()).status_code == 302
    user = django_user_model.objects.create_user(username="not-superuser")
    client.force_login(user)
    assert client.get(target()).status_code == 403
    assert client.post(target(), {"target": "netbox", "confirm": "yes"}).status_code == 403


def test_get_offers_only_saved_targets_and_does_no_web_connectivity(
        admin_client, configured, monkeypatch):
    from netbox_sync_plugin import testing

    called = []
    monkeypatch.setattr(testing, "run_connection_check",
                        lambda *args, **kwargs: called.append(args))
    monkeypatch.setattr("socket.create_connection",
                        lambda *args, **kwargs: pytest.fail("web network access forbidden"))
    response = admin_client.get(target())
    assert response.status_code == 200
    form = response.context_data["form"]
    assert set(dict(form.fields["target"].choices)) == {"netbox", "assetexplorer"}
    assert "cisco" not in dict(form.fields["target"].choices)
    contained = admin_client.post(target(), {"target": "cisco", "address": "192.0.2.1",
                                            "confirm": "yes", "csrfmiddlewaretoken": csrf(admin_client)})
    assert contained.status_code == 200 and contained.context_data["form"].errors
    assert called == [] and SyncConnectionTest.objects.count() == 0
    body = response.content.decode()
    assert "dummy-token" not in body and "ciphertext" not in body
    assert 'name="confirm" value="yes"' in body and "{% csrf_token %}" in Path(
        "netbox_sync_plugin/templates/netbox_sync_plugin/connection_tests.html").read_text(encoding="utf-8")


def test_get_filters_history_and_displays_only_sanitized_activity(admin_client, configured):
    check = SyncConnectionTest.objects.create(
        target="cisco", addresses=["192.0.2.1"], revision=configured,
        status="failed", summary="Connection check failed.")
    SyncConfigurationEvent.objects.create(revision=configured, kind="test",
                                          message="Connection test failed")
    response = admin_client.get(target(), {"target": "cisco", "status": "failed"})
    assert response.status_code == 200
    assert list(response.context_data["checks"]) == [check]
    body = response.content.decode()
    assert "Connection check failed" in body and "192.0.2.1" in body
    assert "Connection test failed" in body
    assert configured.payload == configured.__class__.objects.get(pk=configured.pk).payload
    assert SyncRun.objects.count() == 0


def test_csrf_and_explicit_confirmation_are_required(admin_client, configured):
    data = {"target": "netbox", "address": "", "confirm": "yes"}
    assert admin_client.post(target(), data).status_code == 403
    response = admin_client.post(target(), {**data, "confirm": "no",
                                             "csrfmiddlewaretoken": csrf(admin_client)})
    assert response.status_code == 200
    assert not SyncConnectionTest.objects.exists()
    assert response.context_data["form"].errors


def test_view_validates_address_without_free_form_hosts_and_enqueues_immutable_ids(
        admin_client, monkeypatch):
    field = SimpleNamespace(name="CISCO_RANGES", kind="cidr-list", default=["192.0.2.1/32"])
    current = SimpleNamespace(pk=9, payload={field.name: ["192.0.2.1/32"]})
    monkeypatch.setattr("netbox_sync_plugin.configuration_forms.PUBLIC_SPECS", {field.name: field})
    monkeypatch.setattr("netbox_sync_plugin.configuration.ConfigurationService.current",
                        lambda self: current)
    enqueued = []

    class Service:
        created = None

        def enqueue(self, target, addresses, requester, confirm):
            enqueued.append((target, addresses, requester, confirm))
            Service.created = SyncConnectionTest.objects.create(target=target, addresses=addresses)
            result = SimpleNamespace(pk=Service.created.pk, newly_enqueued=True)
            return result

    monkeypatch.setattr("netbox_sync_plugin.tests_views.ConnectionTestService", Service)
    for value in ("2001:db8::1", "not-an-ip", "192.0.2.200,192.0.2.1"):
        response = admin_client.post(target(), {
            "target": "cisco", "address": value, "confirm": "yes",
            "csrfmiddlewaretoken": csrf(admin_client)})
        assert response.status_code == 200 and not enqueued
    response = admin_client.post(target(), {
        "target": "cisco", "address": "192.0.2.1", "confirm": "yes",
        "csrfmiddlewaretoken": csrf(admin_client)})
    assert response.status_code == 302, getattr(response, "context_data", {}).get("form", {}).errors
    assert enqueued == [("cisco", ["192.0.2.1"], admin_client.user, True)]
    assert all(isinstance(value, (bool, list)) or value in ("cisco", admin_client.user)
               for value in enqueued[0])


def test_queue_failure_is_reported_without_secret_detail(admin_client, configured, monkeypatch):
    from netbox_sync_plugin import testing
    from netbox_sync_plugin.services import ConnectionTestService

    monkeypatch.setattr(ConnectionTestService, "_job_runner", lambda self: type(
        "FailingQueue", (), {"enqueue": staticmethod(
            lambda **kwargs: (_ for _ in ()).throw(RuntimeError("unpublished queue detail")))}))
    monkeypatch.setattr(testing, "run_connection_check",
                        lambda *args, **kwargs: pytest.fail("web probe forbidden"))
    response = admin_client.post(target(), {
        "target": "netbox", "confirm": "yes", "csrfmiddlewaretoken": csrf(admin_client)})
    assert response.status_code == 200
    assert "could not be queued" in response.content.decode()
    assert "unpublished queue detail" not in response.content.decode()
    assert SyncConnectionTest.objects.filter(status="failed").count() == 1


def test_queue_conflict_form_does_not_run_probe(admin_client, configured, monkeypatch):
    from django.core.exceptions import ValidationError
    from netbox_sync_plugin import testing

    monkeypatch.setattr("netbox_sync_plugin.tests_views.ConnectionTestService.enqueue",
                        lambda *args, **kwargs: (_ for _ in ()).throw(ValidationError(
                            "Another worker operation is active.")))
    monkeypatch.setattr(testing, "run_connection_check",
                        lambda *args, **kwargs: pytest.fail("web probe forbidden"))
    response = admin_client.post(target(), {
        "target": "netbox", "confirm": "yes", "csrfmiddlewaretoken": csrf(admin_client)})
    assert response.status_code == 200
    assert "active" in response.content.decode().lower()


def test_template_has_no_auto_refresh_credentials_or_raw_response_fields():
    template = Path("netbox_sync_plugin/templates/netbox_sync_plugin/connection_tests.html").read_text(
        encoding="utf-8")
    assert "base/layout.html" in template
    assert "http-equiv=\"refresh\"" not in template.lower() and "setInterval" not in template
    assert "csrf_token" in template and 'name="confirm" value="yes"' in template
    assert "<meta" not in template.lower() and "response_body" not in template
    assert "Connection tests run on the worker" in template
