"""Disposable object-catalog HTTP checks with every execution boundary blocked.

Run only against the synthetic tuning project. This script never invokes the
synchronizer, connection probes, schedule reconciliation, or activation worker.
"""
import json
import os
import secrets

from core.models import Job
from django.contrib.auth import get_user_model
from django.test import Client

from netbox_sync_plugin import catalog_views, configuration, configuration_views
from netbox_sync_plugin.catalog import primary_port_name
from netbox_sync_plugin.config_schema import FAMILY_SPECS, PUBLIC_SPECS
from netbox_sync_plugin.configuration import ConfigurationService
from netbox_sync_plugin.models import (
    SyncCollectorProfile, SyncConfigurationActivation, SyncConfigurationRevision,
    SyncConnectionTest, SyncCredential, SyncMapping, SyncRun, SyncState,
)


def no_execution(*args, **kwargs):
    raise AssertionError("Execution was attempted by the no-execution object check")


configuration.queue_activation = no_execution
configuration_views.queue_activation = no_execution
catalog_views.queue_activation = no_execution
actor = get_user_model().objects.get(username="acceptance-admin")
if not SyncConfigurationRevision.objects.exists():
    ConfigurationService().environment_import(actor, os.environ)
if ConfigurationService().current() is None:
    baseline_revision = SyncConfigurationRevision.objects.latest("number")
    assert baseline_revision.source == "import" and baseline_revision.status == "pending"
    # Direct reconciliation of a disabled schedule creates no recurring job.
    ConfigurationService(worker=True).activate(baseline_revision)
state = SyncState.objects.get(key="default")
assert state.schedule_enabled is False, "Scheduling must remain disabled"
assert ConfigurationService().current() is not None, "The synthetic baseline must be available for editing"
baseline = {
    "runs": SyncRun.objects.count(),
    "probes": SyncConnectionTest.objects.count(),
    "activations": SyncConfigurationActivation.objects.count(),
    "jobs": set(Job.objects.filter(status__in=("pending", "scheduled", "running")).values_list(
        "job_id", flat=True)),
}
client = Client(enforce_csrf_checks=True, HTTP_HOST="netbox:8080")
client.force_login(actor)


def post(route, data):
    page = client.get(route)
    assert page.status_code == 200, (route, page.status_code)
    token = page.cookies["csrftoken"].value
    response = client.post(route, {**data, "confirm": "yes", "csrfmiddlewaretoken": token})
    if response.status_code != 302:
        form = getattr(response, "context_data", {}).get("form")
        raise AssertionError((route, response.status_code, form.errors if form else "No form context"))
    return response


for route, text in (
    ("/plugins/netbox-sync/settings/general/", "Scheduling and history"),
    ("/plugins/netbox-sync/settings/credentials/", "Credentials"),
    ("/plugins/netbox-sync/settings/collectors/", "Collector profiles"),
    ("/plugins/netbox-sync/settings/mappings/", "Mappings"),
):
    response = client.get(route)
    assert response.status_code == 200
    assert text in response.content.decode()

suffix = secrets.token_hex(4)
credential_name = "Synthetic object credential " + suffix
secret_username = "synthetic-" + suffix
secret_password = secrets.token_urlsafe(24)
post("/plugins/netbox-sync/settings/credentials/add/", {
    "name": credential_name, "kind": "username_password",
    "username": secret_username, "password": secret_password,
})
credential = SyncCredential.objects.get(name=credential_name)
original_version = credential.current_version
assert original_version.structured is True

profile_name = "Synthetic object collector " + suffix
family = next((candidate for candidate in FAMILY_SPECS
               if not SyncCollectorProfile.objects.filter(family=candidate, enabled=True).exists()), None)
assert family is not None, "Run this fixture in a tuning project with an unused collector family."
username_name, password_name = [spec.name for spec in FAMILY_SPECS[family]["credentials"]]
primary_port = PUBLIC_SPECS[primary_port_name(family)].default
post("/plugins/netbox-sync/settings/collectors/add/", {
    "name": profile_name, "family": family, "enabled": "on",
    "credential": str(credential.uuid), "primary_port": str(primary_port),
    "addresses-TOTAL_FORMS": "1", "addresses-INITIAL_FORMS": "0",
    "addresses-MIN_NUM_FORMS": "0", "addresses-MAX_NUM_FORMS": "1000",
    "addresses-0-address": "198.18.0.1/32",
})
profile = SyncCollectorProfile.objects.get(name=profile_name)
first_revision = SyncConfigurationRevision.objects.latest("number")
assert first_revision.source == "catalog"
assert first_revision.secret_versions[username_name] == str(original_version.uuid)
assert first_revision.secret_versions[password_name] == str(original_version.uuid)

mapping_name = "Synthetic site keyword " + suffix
post("/plugins/netbox-sync/settings/mappings/add/?kind=site_keyword", {
    "kind": "site_keyword", "name": mapping_name, "key": "fixture-site-" + suffix,
    "value": "Synthetic Acceptance Site", "position": "0", "enabled": "on",
})
assert SyncMapping.objects.filter(name=mapping_name, kind="site_keyword").exists()

post(f"/plugins/netbox-sync/settings/credentials/{credential.uuid}/rotate/", {
    "name": credential.name, "kind": "username_password",
    "username": secret_username + "-rotated", "password": secrets.token_urlsafe(24),
})
credential.refresh_from_db()
assert credential.current_version.uuid != original_version.uuid
first_revision.refresh_from_db()
assert first_revision.secret_versions[username_name] == str(original_version.uuid)

# A later catalog save selects the new version without changing the old revision.
post(f"/plugins/netbox-sync/settings/collectors/{profile.uuid}/edit/", {
    "name": profile_name, "family": family, "enabled": "on",
    "credential": str(credential.uuid), "primary_port": str(primary_port),
    "addresses-TOTAL_FORMS": "1", "addresses-INITIAL_FORMS": "0",
    "addresses-MIN_NUM_FORMS": "0", "addresses-MAX_NUM_FORMS": "1000",
    "addresses-0-address": "198.18.0.1/32",
})
latest = SyncConfigurationRevision.objects.latest("number")
assert latest.secret_versions[username_name] == str(credential.current_version.uuid)
assert latest.secret_versions[password_name] == str(credential.current_version.uuid)
first_revision.refresh_from_db()
assert first_revision.secret_versions[username_name] == str(original_version.uuid)

for route in (
    "/plugins/netbox-sync/settings/credentials/",
    f"/plugins/netbox-sync/settings/collectors/{profile.uuid}/edit/",
    "/plugins/netbox-sync/settings/mappings/?kind=site_keyword",
    "/plugins/netbox-sync/settings/history/",
):
    content = client.get(route).content.decode()
    assert secret_password not in content and secret_username not in content

state.refresh_from_db()
assert state.schedule_enabled is False
assert SyncRun.objects.count() == baseline["runs"]
assert SyncConnectionTest.objects.count() == baseline["probes"]
assert SyncConfigurationActivation.objects.count() == baseline["activations"]
assert not SyncRun.objects.filter(status__in=("queued", "running")).exists()
assert not SyncConfigurationActivation.objects.filter(status__in=("queued", "running")).exists()
active_jobs = set(Job.objects.filter(status__in=("pending", "scheduled", "running")).values_list(
    "job_id", flat=True))
assert active_jobs == baseline["jobs"], "Object writes must not create or dispatch jobs"
assert not Job.objects.filter(status__in=("pending", "scheduled", "running"), name__icontains="sync").exists()
print(json.dumps({
    "object_http_crud": True,
    "exact_version_rotation_retained": True,
    "secret_redaction": True,
    "scheduling_disabled": True,
    "no_runs_probes_or_activations": True,
    "credential_uuid": str(credential.uuid),
    "collector_uuid": str(profile.uuid),
    "latest_revision": latest.number,
}))
