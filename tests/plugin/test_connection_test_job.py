"""Worker-only connection test queue, selection, execution and sanitization."""
from types import SimpleNamespace

import pytest
from django.core.exceptions import ValidationError

from core.models import Job

from netbox_sync.locking import RedisLockError
from netbox_sync_plugin.models import (
    SyncConnectionTest, SyncConfigurationRevision, SyncRun,
)
from tests.plugin.test_configuration import (
    activate_initial, configuration_tables, stored_credential,
)


pytestmark = pytest.mark.usefixtures("configuration_tables")


@pytest.fixture(autouse=True)
def disable_postgres_advisory_lock(monkeypatch):
    from netbox_sync_plugin import services
    monkeypatch.setattr(services, "_scheduling_lock", lambda: services.nullcontext())


class QueueRunner:
    calls = []
    fail = False

    @classmethod
    def enqueue(cls, **kwargs):
        cls.calls.append(kwargs)
        if cls.fail:
            raise RuntimeError("queue unavailable token=synthetic-failure")
        job = Job.objects.create(name="connection-test")
        job.args = tuple(kwargs.values())
        job.interval = None
        return job


@pytest.fixture(autouse=True)
def clear_runner():
    QueueRunner.calls = []
    QueueRunner.fail = False


def test_structured_revision_test_pins_logical_names_and_historical_version(monkeypatch, stored_credential):
    import json
    from netbox_sync_plugin.catalog import CatalogService
    from netbox_sync_plugin.configuration import ConfigurationService
    from netbox_sync_plugin.credentials import CredentialStore
    from netbox_sync_plugin.models import SyncCollectorProfile, SyncConfigurationState
    from netbox_sync_plugin.services import ConnectionTestService
    monkeypatch.setenv("NETBOX_SYNC_ENCRYPTION_KEYS", json.dumps({"test": CredentialStore.generate_key()}))
    monkeypatch.setenv("NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY", "test")
    store = CredentialStore()
    initial = activate_initial()
    operator = initial.created_by
    netbox = store.replace_parts("NetBox reusable", "api_token", {"value": "old-netbox"}, operator)
    credential = store.replace_parts(
        "Reader", "username_password", {"username": "old-user", "password": "old-pass"}, operator)
    state = SyncConfigurationState.objects.get_or_create(key="default")[0]
    state.netbox_credential = netbox
    state.save(update_fields=("netbox_credential",))
    SyncCollectorProfile.objects.create(
        name="Core", family="cisco", credential=credential,
        addresses=["192.0.2.1/32"], primary_port=22)
    revision = CatalogService().save_revision(operator, initial)
    from tests.plugin.test_configuration import SuccessfulReconciliation
    scheduling = SuccessfulReconciliation()
    scheduling.reconcile_schedule = lambda state: None
    ConfigurationService(sync_service=scheduling, worker=True).activate(revision)
    revision.activations.update(status="succeeded")
    store.replace_parts("NetBox reusable", "api_token", {"value": "new-netbox"}, operator)
    check = ConnectionTestService(job_runner=QueueRunner).enqueue("cisco", ["192.0.2.1"], None, True)
    assert set(check.credential_versions) == set(revision.credential_names)
    environment, _ = ConfigurationService().selected_for_run(check)
    assert environment["NETBOX_TOKEN"] == "old-netbox"
    assert environment["CISCO_USER"] == "old-user"
    assert environment["CISCO_PASS"] == "old-pass"


def test_test_is_worker_only_bounded_and_sanitized(monkeypatch, stored_credential):
    from netbox_sync_plugin import testing
    from netbox_sync_plugin.jobs import SyncTestJob
    from netbox_sync_plugin.services import ConnectionTestService

    from netbox_sync_plugin.credentials import CredentialStore
    monkeypatch.setattr(CredentialStore, "__init__", lambda self: None)
    monkeypatch.setattr(CredentialStore, "decrypt", lambda self, version: "dummy-token")
    current = activate_initial()
    connection = ConnectionTestService(job_runner=QueueRunner)
    check = connection.enqueue("netbox", [], None, True)
    assert check.status == "queued"
    assert QueueRunner.calls[0]["job_timeout"] == 60
    assert QueueRunner.calls[0]["connection_test_id"] == check.pk
    from netbox_sync_plugin.models import SyncState
    assert QueueRunner.calls[0]["instance"] == SyncState.objects.get(key="default")
    assert check.credential_versions == {
        name: str(version.uuid) for name, version in (
            (version.credential.name, version)
            for version in current.credential_versions.select_related("credential"))}
    assert "dummy-token" not in repr(QueueRunner.calls[0])

    lock = SimpleNamespace(released=0, release=lambda: setattr(lock, "released", 1))
    connection.sync_service.acquire_lock = lambda: lock
    job_runner = SyncTestJob.__new__(SyncTestJob)
    job_runner.service = connection
    selection = {}
    captured = {}

    def worker_check(target, addresses, environ, timeout):
        captured.update(target=target, addresses=addresses, environ=environ, timeout=timeout)
        return testing.TestOutcome("failed", "Connection check failed.")

    monkeypatch.setattr(testing, "run_connection_check", worker_check)
    from netbox_sync_plugin.configuration import ConfigurationService
    original = ConfigurationService.selected_for_run

    def selected(self, run):
        selection["check_id"] = run.pk
        return original(self, run)
    monkeypatch.setattr(ConfigurationService, "selected_for_run", selected)
    with pytest.raises(Exception):
        job_runner.run(connection_test_id=check.pk)
    check.refresh_from_db()
    assert selection == {"check_id": check.pk}
    assert captured["target"] == "netbox" and captured["addresses"] == []
    assert captured["timeout"] == 5
    assert captured["environ"]["NETBOX_TOKEN"] == "dummy-token"
    assert check.status == "failed" and check.summary == "Connection check failed."
    assert check.finished_at is not None and check.durations["total_seconds"] >= 0
    assert lock.released == 1


def test_worker_exception_releases_shared_lock_and_uses_constant_failure(
        monkeypatch, stored_credential):
    from netbox_sync_plugin import testing
    from netbox_sync_plugin.credentials import CredentialStore
    from netbox_sync_plugin.jobs import SyncTestJob
    from netbox_sync_plugin.services import ConnectionTestService

    monkeypatch.setattr(CredentialStore, "__init__", lambda self: None)
    monkeypatch.setattr(CredentialStore, "decrypt", lambda self, version: "dummy-token")
    activate_initial()
    check = ConnectionTestService(job_runner=QueueRunner).enqueue("netbox", [], None, True)
    lock = SimpleNamespace(released=False)
    lock.release = lambda: setattr(lock, "released", True)
    service = ConnectionTestService(job_runner=QueueRunner)
    monkeypatch.setattr(service.sync_service, "acquire_lock", lambda: lock)
    monkeypatch.setattr(testing, "run_connection_check", lambda *args, **kwargs: (_ for _ in ()).throw(
        RuntimeError("raw secret response must never be persisted")))
    job_runner = SyncTestJob.__new__(SyncTestJob)
    job_runner.service = service
    with pytest.raises(Exception):
        job_runner.run(connection_test_id=check.pk)
    check.refresh_from_db()
    assert check.status == "failed"
    assert check.summary == "Connection check could not be completed."
    assert "raw secret" not in check.summary and lock.released


def test_worker_selection_failure_finishes_with_sanitized_outcome(monkeypatch, stored_credential):
    from netbox_sync_plugin import testing
    from netbox_sync_plugin.configuration import ActivationError, ConfigurationService
    from netbox_sync_plugin.jobs import SyncTestJob
    from netbox_sync_plugin.services import ConnectionTestService

    activate_initial()
    service = ConnectionTestService(job_runner=QueueRunner)
    check = service.enqueue("netbox", [], None, True)
    lock = SimpleNamespace(released=False)
    lock.release = lambda: setattr(lock, "released", True)
    monkeypatch.setattr(service.sync_service, "acquire_lock", lambda: lock)
    monkeypatch.setattr(ConfigurationService, "selected_for_run",
                        lambda self, run: (_ for _ in ()).throw(ActivationError(
                            "Selected configuration credentials are unavailable.")))
    monkeypatch.setattr(testing, "run_connection_check",
                        lambda *args, **kwargs: pytest.fail("probe must not run"))
    service.execute(check)
    check.refresh_from_db()
    assert check.status == "failed"
    assert check.summary == "Connection check could not be completed."
    assert check.finished_at is not None and lock.released


def test_missing_key_initialization_finishes_connection_check(
        monkeypatch, stored_credential):
    from netbox_sync_plugin import testing
    from netbox_sync_plugin.configuration import ConfigurationService
    from netbox_sync_plugin.jobs import SyncTestJob
    from netbox_sync_plugin.services import ConnectionTestService

    activate_initial()
    check = ConnectionTestService(job_runner=QueueRunner).enqueue("netbox", [], None, True)
    monkeypatch.delenv("NETBOX_SYNC_ENCRYPTION_KEYS", raising=False)
    monkeypatch.setattr(testing, "run_connection_check",
                        lambda *args, **kwargs: pytest.fail("probe must not run"))
    job_runner = SyncTestJob.__new__(SyncTestJob)
    service = ConnectionTestService(job_runner=QueueRunner)
    lock = SimpleNamespace(released=False)
    lock.release = lambda: setattr(lock, "released", True)
    monkeypatch.setattr(service.sync_service, "acquire_lock", lambda: lock)
    job_runner.service = service
    with pytest.raises(Exception):
        job_runner.run(connection_test_id=check.pk)
    check.refresh_from_db()
    assert check.status == "failed"
    assert check.summary == "Connection check could not be completed."
    assert check.finished_at is not None
    assert lock.released


def test_queue_failure_and_active_run_rejection(monkeypatch, stored_credential):
    from netbox_sync_plugin.services import ConnectionTestService

    current = activate_initial()
    sync = SimpleNamespace(has_active_run=lambda: True, acquire_lock=lambda: None)
    with pytest.raises(ValidationError, match="active"):
        ConnectionTestService(sync_service=sync).enqueue("netbox", [], None, True)
    QueueRunner.fail = True
    check = ConnectionTestService(job_runner=QueueRunner).enqueue("netbox", [], None, True)
    assert check.status == "failed" and check.summary == "Connection check could not be queued."
    assert "synthetic-failure" not in check.summary
    assert check.newly_enqueued is False


def test_duplicate_test_dedup_and_queue_confirmation(stored_credential):
    from netbox_sync_plugin.services import ConnectionTestService

    activate_initial()
    service = ConnectionTestService(job_runner=QueueRunner)
    with pytest.raises(ValidationError, match="confirmation"):
        service.enqueue("netbox", [], None, False)
    first = service.enqueue("netbox", [], None, True)
    second = service.enqueue("netbox", [], None, True)
    assert second.pk == first.pk and second.newly_enqueued is False
    assert SyncConnectionTest.objects.count() == 1 and len(QueueRunner.calls) == 1
    first.status = "failed"
    first.save(update_fields=("status",))
    assert service.enqueue("netbox", [], None, True).pk != first.pk


@pytest.mark.parametrize("target,addresses", (
    ("unknown", []), ("netbox", ["192.0.2.1"]), ("cisco", []),
    ("cisco", ["192.0.2.1", "192.0.2.2"]), ("cisco", ["2001:db8::1"]),
))
def test_supported_targets_and_bad_input(target, addresses):
    from netbox_sync_plugin.services import ConnectionTestService
    with pytest.raises(ValidationError):
        ConnectionTestService(job_runner=QueueRunner).enqueue(target, addresses, None, True)


@pytest.mark.parametrize("status", ("queued", "running"))
def test_execution_lock_conflict_never_calls_connection_probe(status, monkeypatch, stored_credential):
    from netbox_sync_plugin.jobs import SyncTestJob
    from netbox_sync_plugin.services import ConnectionTestService
    from netbox_sync_plugin import testing

    activate_initial()
    check = ConnectionTestService(job_runner=QueueRunner).enqueue("netbox", [], None, True)
    check.status = status
    check.save(update_fields=("status",))
    service = ConnectionTestService(job_runner=QueueRunner)
    monkeypatch.setattr(service.sync_service, "acquire_lock",
                        lambda: (_ for _ in ()).throw(RedisLockError("busy")))
    monkeypatch.setattr(testing, "run_connection_check",
                        lambda *args, **kwargs: pytest.fail("probe must not run"))
    job_runner = SyncTestJob.__new__(SyncTestJob)
    job_runner.service = service
    with pytest.raises(Exception):
        job_runner.run(connection_test_id=check.pk)
    check.refresh_from_db()
    assert check.status == "failed" and check.summary == "Another worker operation is active."


def test_saved_range_selection_can_be_validated_without_decrypting_credentials():
    from netbox_sync_plugin.testing import ConnectionProbe, UnsupportedCheck, _selected_address

    probe = ConnectionProbe.registry["cisco"]
    public = {"CISCO_RANGES": "192.0.2.0/30"}
    assert _selected_address(
        probe, ["192.0.2.1"], public, require_credentials=False) == "192.0.2.1"
    with pytest.raises(UnsupportedCheck):
        _selected_address(probe, ["192.0.2.1"], public)


def test_worker_uses_pinned_revision_and_versions_after_configuration_changes(
        monkeypatch, stored_credential):
    from netbox_sync_plugin import testing
    from netbox_sync_plugin.configuration import ConfigurationService
    from netbox_sync_plugin.jobs import SyncTestJob
    from netbox_sync_plugin.services import ConnectionTestService

    current = activate_initial()
    service = ConnectionTestService(job_runner=QueueRunner)
    check = service.enqueue("netbox", [], None, True)
    selected = (object(), lambda value: value)

    def replacement(self, run):
        assert run.pk == check.pk and run.revision_id == current.pk
        assert run.credential_versions == check.credential_versions
        return selected

    monkeypatch.setattr(ConfigurationService, "selected_for_run", replacement)
    lock = SimpleNamespace(release=lambda: True)
    monkeypatch.setattr(service.sync_service, "acquire_lock", lambda: lock)
    captured = {}
    monkeypatch.setattr(testing, "run_connection_check",
                        lambda target, addresses, environ, timeout: captured.update(
                            environ=environ) or testing.TestOutcome(
                                "succeeded", "Connection check succeeded."))
    job_runner = SyncTestJob.__new__(SyncTestJob)
    job_runner.service = service
    job_runner.run(connection_test_id=check.pk)
    assert captured["environ"] is selected[0]
