"""Revision persistence, redacted diffs and worker-confirmed activation."""
import pytest
import json
import uuid
from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.db import connection
from netbox_sync_plugin.catalog_models import (
    SyncCollectorProfile, SyncCollectorSourceOptions, SyncMapping,
)

from netbox_sync_plugin.configuration import ActivationError, ConfigurationService
from netbox_sync_plugin.models import (
    DeviceVulnerability, SyncConfigurationActivation, SyncConfigurationEvent,
    SyncConfigurationRevision, SyncConfigurationState, SyncConnectionTest,
    SyncCredential, SyncCredentialVersion, SyncFamilyResult, SyncIssue, SyncRun,
    SyncState, VulnerabilityAdvisory, VulnerabilityScanRun, VulnerabilitySource,
    VulnerabilityState,
)


@pytest.fixture(autouse=True)
def configuration_tables():
    from core.models import Job
    from django.contrib.auth.models import Group, Permission
    models = (
        SyncConfigurationRevision, SyncCredential, SyncCredentialVersion,
        SyncConfigurationState, SyncState, SyncRun, SyncFamilyResult, SyncIssue,
        SyncConfigurationActivation, SyncConnectionTest, SyncConfigurationEvent,
        SyncCollectorProfile, SyncCollectorSourceOptions, SyncMapping,
        VulnerabilityState, VulnerabilitySource, VulnerabilityAdvisory,
        VulnerabilityScanRun, DeviceVulnerability,
    )
    with connection.schema_editor() as editor:
        for model in (Permission, Group, get_user_model(), Job, *models):
            editor.create_model(model)
    yield
    with connection.schema_editor() as editor:
        for model in reversed(models):
            editor.delete_model(model)
        for model in (Job, get_user_model(), Group, Permission):
            editor.delete_model(model)


@pytest.fixture
def stored_credential(monkeypatch):
    from netbox_sync_plugin.credentials import CredentialStore
    monkeypatch.delenv("NETBOX_SYNC_ENCRYPTION_KEYS", raising=False)
    monkeypatch.delenv("NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY", raising=False)
    credential = SyncCredential.objects.create(name="NETBOX_TOKEN")
    credential.current_version = SyncCredentialVersion.objects.create(
        credential=credential, key_id="test", ciphertext=uuid.uuid4().hex)
    credential.save(update_fields=("current_version",))


def values(**overrides):
    from netbox_sync_plugin.config_schema import PUBLIC_SPECS
    result = {name: [] for name, spec in PUBLIC_SPECS.items() if spec.kind == "cidr-list"}
    result.update(NETBOX_URL="https://netbox.test", NETBOX_TOKEN=True)
    result.update(overrides)
    return result


def actor():
    return get_user_model().objects.create(username="configuration-operator")


class SuccessfulReconciliation:
    def __init__(self):
        self.calls = 0
    def reconcile_schedule(self, state):
        self.calls += 1
        state.last_enqueue_error = ""
        state.save(update_fields=("last_enqueue_error",))


class FailedReconciliation:
    def reconcile_schedule(self, state):
        state.last_enqueue_error = "Scheduling unavailable"
        state.save(update_fields=("last_enqueue_error",))
        return None


def activate_initial(service=None, **overrides):
    service = service or ConfigurationService(sync_service=SuccessfulReconciliation())
    selected = service.save(values(**overrides), actor=actor(), base_revision=None)
    return ConfigurationService(sync_service=service.sync_service, worker=True).activate(selected)


@pytest.mark.usefixtures("stored_credential")
def test_revision_redacted_diff_and_immutability():
    service = ConfigurationService()
    first = service.save(values(), actor=actor(), base_revision=None)
    stored = SyncConfigurationRevision.objects.get(pk=first.pk)
    assert stored.payload["NETBOX_TOKEN"] == {"configured": True}
    assert all("ciphertext" not in value for value in stored.payload.values() if isinstance(value, str))
    assert list(service.diff(first.payload, values(LOG_LEVEL="DEBUG"))) == [
        "LOG_LEVEL", "NETBOX_TOKEN",
    ]
    unchanged = dict(values())
    unchanged["NETBOX_TOKEN"] = "never-persist-this"
    assert service.diff(first.payload, unchanged) == {}
    with pytest.raises(ValidationError, match="[Ii]mmutable"):
        stored.status = "active"
        stored.save()


@pytest.mark.usefixtures("stored_credential")
def test_save_unchanged_payload_returns_current():
    service = ConfigurationService(sync_service=SuccessfulReconciliation())
    current = activate_initial(service)
    repeated = service.save(values(), actor=None, base_revision=current)
    assert repeated.pk == current.pk
    assert SyncConfigurationRevision.objects.count() == 1


@pytest.mark.usefixtures("stored_credential")
def test_save_canonicalizes_and_validates_complete_form_values():
    service = ConfigurationService()
    revision = service.save(values(interval_minutes="60"), actor=None, base_revision=None)
    assert revision.payload["interval_minutes"] == 60
    with pytest.raises(Exception) as failure:
        service.save(values(interval_minutes="0"), actor=None, base_revision=None)
    assert failure.value.errors == {
        "interval_minutes": ["Enter a valid value for this setting."]}
    assert SyncConfigurationRevision.objects.get() == revision


@pytest.mark.usefixtures("stored_credential")
def test_save_rejects_stale_base_revision():
    service = ConfigurationService(sync_service=SuccessfulReconciliation())
    original = activate_initial(service)
    newer = service.save(values(LOG_LEVEL="DEBUG"), actor=None, base_revision=original)
    with pytest.raises(ValidationError) as failure:
        service.save(values(LOG_LEVEL="INFO"), actor=None, base_revision=original)
    assert failure.value.messages == ["Configuration changed since it was opened."]
    assert SyncConfigurationState.objects.get().current_revision == newer


@pytest.mark.usefixtures("stored_credential")
def test_initial_save_is_worker_confirmed_not_active():
    service = ConfigurationService(sync_service=SuccessfulReconciliation())
    selected = service.save(values(), actor=actor(), base_revision=None)
    assert selected.status == "pending"
    assert service.current() is None
    assert SyncConfigurationActivation.objects.get(revision=selected).status == "queued"
    with pytest.raises(ActivationError, match=r"^Activation is available only on the worker\.$"):
        service.activate(selected)
    ConfigurationService(sync_service=service.sync_service, worker=True).activate(selected)
    selected.refresh_from_db()
    assert selected.status == "active" and service.current() == selected
    assert service.sync_service.calls == 1


@pytest.mark.usefixtures("stored_credential")
def test_schedule_activation_failure_keeps_previous():
    first = activate_initial()
    run = SyncRun.objects.create(trigger="manual", configuration_revision=first)
    service = ConfigurationService(sync_service=FailedReconciliation())
    candidate = service.save(values(interval_minutes=60), actor=None, base_revision=first)
    worker = ConfigurationService(sync_service=FailedReconciliation(), worker=True)
    with pytest.raises(ActivationError, match=r"^Schedule reconciliation failed\.$"):
        worker.activate(candidate)
    candidate.refresh_from_db()
    assert candidate.status == "failed"
    assert candidate.activation_error == "Schedule reconciliation failed"
    assert service.current() == first
    assert SyncState.objects.get().interval_minutes == 1440
    assert run.refresh_from_db() is None and run.configuration_revision == first
    assert SyncConfigurationActivation.objects.filter(revision=candidate, status="failed").exists()
    assert SyncConfigurationEvent.objects.filter(revision=candidate, kind="schedule_failed").exists()


@pytest.mark.usefixtures("stored_credential")
def test_nonscheduling_revision_applies_without_worker_reconciliation():
    reconciler = SuccessfulReconciliation()
    service = ConfigurationService(sync_service=reconciler)
    first = activate_initial(service)
    calls = reconciler.calls
    second = service.save(values(LOG_LEVEL="DEBUG", retention_runs=12),
                          actor=None, base_revision=first)
    assert second.status == "active" and service.current() == second
    assert reconciler.calls == calls
    state = SyncState.objects.get()
    assert state.retention_runs == 12 and state.schedule_enabled is False
    first.refresh_from_db()
    assert first.status == "superseded"


@pytest.mark.usefixtures("stored_credential")
def test_superseded_revision_requires_new_clone_not_direct_activation():
    service = ConfigurationService(sync_service=SuccessfulReconciliation())
    original = activate_initial(service)
    replacement = service.save(values(LOG_LEVEL="DEBUG"), actor=None, base_revision=original)
    assert replacement.status == "active"
    original.refresh_from_db()
    assert original.status == "superseded"
    with pytest.raises(ActivationError, match="Revision cannot be activated"):
        ConfigurationService(worker=True).activate(original)
    with pytest.raises(ValidationError, match="does not require activation"):
        service.retry_activation(replacement, None)


@pytest.mark.usefixtures("stored_credential")
def test_retry_activation_locks_credentials_without_nullable_join(monkeypatch):
    service = ConfigurationService(sync_service=SuccessfulReconciliation())
    first = activate_initial(service)
    candidate = service.save(values(schedule_enabled=True), actor=None, base_revision=first)
    from django.db import transaction
    from django.db.models.query import QuerySet
    evaluated = []
    fetch_all = QuerySet._fetch_all

    original_feature = connection.features.has_select_for_update

    def locking_feature(_compiler):
        return original_feature

    monkeypatch.setattr(type(connection.features), "has_select_for_update",
                        property(locking_feature))

    def observe_query(queryset):
        evaluated.append(queryset.query)
        # Compile the production query as PostgreSQL does, but execute on SQLite.
        monkeypatch.setattr(type(connection.features), "has_select_for_update",
                            property(lambda _compiler: False))
        try:
            return fetch_all(queryset)
        finally:
            monkeypatch.setattr(type(connection.features), "has_select_for_update",
                                property(locking_feature))

    monkeypatch.setattr(QuerySet, "_fetch_all", observe_query)
    with transaction.atomic():
        activation = service.retry_activation(candidate, actor=None)
        assert activation.revision == candidate
        locked = [query.sql_with_params()[0] for query in evaluated if query.select_for_update]
    assert locked
    assert all('LEFT OUTER JOIN "netbox_sync_plugin_synccredentialversion"' not in sql
               for sql in locked)


def test_activation_job_executes_worker_and_persists_success(stored_credential):
    from netbox_sync_plugin.jobs import SyncActivationJob
    revision = ConfigurationService().save(values(), actor=None, base_revision=None)
    activation = revision.activations.get()
    reconciler = SuccessfulReconciliation()
    job = SyncActivationJob.__new__(SyncActivationJob)
    job.service = ConfigurationService(sync_service=reconciler, worker=True)
    job.job = None
    job.run(revision_uuid=str(revision.uuid), activation_id=activation.pk)
    revision.refresh_from_db()
    activation.refresh_from_db()
    assert revision.status == "active" and activation.status == "succeeded"
    assert reconciler.calls == 1


def test_activation_queue_uses_job_enabled_sync_state(stored_credential, monkeypatch):
    from netbox_sync_plugin.configuration import queue_activation
    from netbox_sync_plugin.jobs import SyncActivationJob
    revision = ConfigurationService().save(values(), actor=None, base_revision=None)
    activation = revision.activations.get()
    calls = []
    monkeypatch.setattr(SyncActivationJob, "enqueue", raising=False, value=classmethod(
        lambda cls, **kwargs: calls.append(kwargs) or None))
    queue_activation(activation.pk)
    assert calls[0]["instance"] == SyncState.objects.get(key="default")
    assert calls[0]["activation_id"] == activation.pk


def test_queue_failure_marks_activation_and_revision_failed(stored_credential, monkeypatch):
    from netbox_sync_plugin.configuration import queue_activation
    from netbox_sync_plugin.jobs import SyncActivationJob
    revision = ConfigurationService().save(values(), actor=None, base_revision=None)
    activation = revision.activations.get()
    monkeypatch.setattr(SyncActivationJob, "enqueue", raising=False, value=classmethod(
        lambda cls, **kwargs: (_ for _ in ()).throw(RuntimeError("unpublished driver detail"))))
    queue_activation(activation.pk)
    revision.refresh_from_db()
    activation.refresh_from_db()
    assert activation.status == "failed"
    assert activation.response == "Activation could not be queued"
    assert revision.status == "failed"
    assert "unpublished driver detail" not in activation.response
