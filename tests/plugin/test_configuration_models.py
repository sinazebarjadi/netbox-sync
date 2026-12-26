"""Configuration history is immutable and legacy runs remain compatible."""
import pytest
from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.db import connection
from django.db.models.deletion import ProtectedError
from netbox_sync_plugin.catalog_models import SyncCollectorProfile, SyncMapping

from netbox_sync_plugin.models import (
    DeviceVulnerability, SyncConfigurationActivation, SyncConfigurationEvent,
    SyncConfigurationRevision, SyncConfigurationState, SyncConnectionTest,
    SyncCredential, SyncCredentialVersion, SyncRun, SyncState,
    VulnerabilityAdvisory, VulnerabilityScanRun, VulnerabilitySource,
    VulnerabilityState,
)


@pytest.fixture
def configuration_tables():
    from core.models import Job
    from django.contrib.auth.models import Group, Permission
    models = (
        SyncConfigurationRevision, SyncCredential, SyncCredentialVersion,
        SyncConfigurationState, SyncConfigurationActivation, SyncConfigurationEvent,
        SyncState, SyncRun, SyncConnectionTest, SyncCollectorProfile, SyncMapping,
        VulnerabilityState, VulnerabilitySource, VulnerabilityAdvisory,
        VulnerabilityScanRun, DeviceVulnerability,
    )
    with connection.schema_editor() as editor:
        editor.create_model(Permission)
        editor.create_model(Group)
        editor.create_model(get_user_model())
        editor.create_model(Job)
        for model in models:
            editor.create_model(model)
    yield
    with connection.schema_editor() as editor:
        for model in reversed(models):
            editor.delete_model(model)
        editor.delete_model(Job)
        editor.delete_model(get_user_model())
        editor.delete_model(Group)
        editor.delete_model(Permission)


def revision(**kwargs):
    return SyncConfigurationRevision.objects.create(
        number=kwargs.pop("number", 1), schema_version=1,
        payload={"NETBOX_URL": "https://netbox.test", "LOG_LEVEL": "INFO"},
        credential_names=["NETBOX_TOKEN"], source="form", **kwargs,
    )


def test_legacy_state_and_run_survive_configuration_relationships(configuration_tables):
    state = SyncState.objects.create(interval_minutes=60)
    run = SyncRun.objects.create(trigger="manual", requester=get_user_model().objects.create(username="legacy-user"))
    assert run.configuration_revision is None
    assert run.credential_versions == {}
    assert SyncState.objects.get().interval_minutes == 60
    assert "cancel_syncrun" in dict(SyncRun._meta.permissions)
    selected = revision()
    run.configuration_revision = selected
    run.credential_versions = {"NETBOX_TOKEN": selected.uuid.hex}
    run.cancellation_requested_by = get_user_model().objects.create(username="history-user")
    run.save()
    run.requester = run.cancellation_requested_by
    run.save()
    run.cancellation_requested_by.delete()
    run.refresh_from_db()
    assert run.requester is None and run.cancellation_requested_by is None
    assert run.configuration_revision == selected


def test_revision_and_credential_version_reject_mutation_and_deletion(configuration_tables):
    selected = revision()
    with pytest.raises(ValidationError, match="[Ii]mmutable"):
        selected.payload = {}
        selected.save()
    with pytest.raises(ValidationError, match="[Ii]mmutable"):
        SyncConfigurationRevision.objects.filter(pk=selected.pk).update(payload={})
    with pytest.raises(ValidationError, match="[Ii]mmutable"):
        selected.delete()
    with pytest.raises(ValidationError, match="[Ii]mmutable"):
        SyncConfigurationRevision.objects.filter(pk=selected.pk).delete()

    credential = SyncCredential.objects.create(name="NETBOX_TOKEN")
    version = SyncCredentialVersion.objects.create(
        credential=credential, key_id="current", ciphertext="opaque-test-token")
    credential.current_version = version
    credential.save()
    with pytest.raises(ValidationError, match="[Ii]mmutable"):
        version.ciphertext = "changed"
        version.save()
    with pytest.raises(ValidationError, match="[Ii]mmutable"):
        SyncCredentialVersion.objects.filter(pk=version.pk).update(ciphertext="changed")
    with pytest.raises(ValidationError, match="[Ii]mmutable"):
        version.delete()
    with pytest.raises(ValidationError, match="[Ii]mmutable"):
        SyncCredentialVersion.objects.filter(pk=version.pk).delete()
    with pytest.raises(ProtectedError):
        credential.delete()
    assert "opaque-test-token" not in str(version)
    assert "opaque-test-token" not in repr(version)


def test_revision_number_and_public_identifier_are_stable(configuration_tables):
    first = revision()
    second = revision(number=2, status="pending")
    assert first.uuid != second.uuid
    assert first.uuid.version == 4
    assert first.number == 1 and second.number == 2
    assert "token" not in first.payload
    state = SyncConfigurationState.objects.create(current_revision=first)
    assert state.current_revision == first


def test_activation_test_and_event_store_only_sanitized_public_metadata(configuration_tables):
    selected = revision()
    activation = SyncConfigurationActivation.objects.create(revision=selected, response="queued")
    event = SyncConfigurationEvent.objects.create(revision=selected, kind="apply", message="Configuration saved")
    check = SyncConnectionTest.objects.create(
        revision=selected, target="netbox", addresses=["192.0.2.1"], status="succeeded",
        summary="Connection succeeded", durations={"total": 0.1})
    assert activation.status == "queued"
    assert event.message == "Configuration saved"
    assert check.durations == {"total": 0.1}
