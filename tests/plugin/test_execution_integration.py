from types import SimpleNamespace

from netbox_sync.worker import WorkerResult


def test_execute_uses_supported_worker_arguments(monkeypatch):
    from netbox_sync_plugin.services import SyncService

    monkeypatch.setattr(SyncService, "CancellationPredicate",
                        staticmethod(lambda run: False))
    service = SyncService()
    captured = {}
    lock = SimpleNamespace()
    monkeypatch.setattr(service, "acquire_lock", lambda: lock)
    monkeypatch.setattr(service, "heartbeat", lambda: None)
    monkeypatch.setattr(service, "persist_result", lambda run, result: None)
    monkeypatch.setattr(service, "run_subprocess", lambda **kwargs: captured.update(kwargs) or WorkerResult("succeeded", True))
    run = SimpleNamespace(pk=12, job=None, assetexplorer_state="pending",
                          save=lambda **kwargs: None)
    result = service.execute(run)
    assert result.succeeded
    assert captured["lock"] is lock
    assert captured["run_id"] == 12
    assert "job" not in captured


def test_execute_passes_selected_secrets_and_run_cancellation(monkeypatch):
    from netbox_sync_plugin import services
    from netbox_sync_plugin.configuration import ConfigurationService

    secret = "selected-synthetic-credential"
    environment = {"NETBOX_TOKEN": secret}
    captured = {}
    selected = object()
    log = type("Job", (), {"entries": []})()
    log.log = lambda record: log.entries.append(record.getMessage())
    run = SimpleNamespace(pk=19, job=log, assetexplorer_state="pending",
                          configuration_revision=selected,
                          save=lambda **kwargs: None)
    def redact(text):
        return text.replace(secret, "[redacted]")
    redact.redaction_values = (secret,)
    monkeypatch.setattr(ConfigurationService, "selected_for_run",
                        lambda self, run: (environment, redact))
    cancellation = {"requested": False}
    monkeypatch.setattr(services.SyncService, "CancellationPredicate",
                        staticmethod(lambda run: cancellation["requested"]))
    service = services.SyncService()
    monkeypatch.setattr(service, "acquire_lock", lambda: SimpleNamespace())
    monkeypatch.setattr(service, "heartbeat", lambda: None)
    monkeypatch.setattr(service, "persist_result", lambda run, result: None)
    monkeypatch.setattr(service, "run_subprocess", lambda **kwargs: captured.update(kwargs) or WorkerResult("succeeded", True))
    assert service.execute(run).succeeded
    assert captured["environment_overrides"] is environment
    assert "NETBOX_TOKEN" in captured["environment_overrides"]
    assert captured["redaction_values"] == (secret,)
    assert captured["cancellation_callback"]() is False
    cancellation["requested"] = True
    assert captured["cancellation_callback"]() is True
    captured["log_callback"](f"authentication failed for {secret}")
    assert log.entries == ["authentication failed for [redacted]"]


def test_cancellation_predicate_reads_only_the_selected_run(monkeypatch):
    from netbox_sync_plugin import services

    calls = []
    selected = SimpleNamespace(cancellation_requested_at=None)
    monkeypatch.setattr(services.SyncRun.objects, "filter",
                        lambda **kwargs: calls.append(kwargs) or SimpleNamespace(
                            values_list=lambda field, flat: SimpleNamespace(
                                first=lambda: selected.cancellation_requested_at)))
    run = SimpleNamespace(pk=47)
    selected.cancellation_requested_at = "confirmed"
    assert services.SyncService.CancellationPredicate(run) is True
    from netbox_sync_plugin.constants import RUN_STAGES
    assert calls == [{"pk": 47, "stage__in": RUN_STAGES}]
    selected.cancellation_requested_at = None
    assert services.SyncService.CancellationPredicate(run) is False


def test_lock_released_when_start_save_fails(monkeypatch):
    import pytest
    from netbox_sync_plugin.services import SyncService
    service = SyncService()
    released = []
    monkeypatch.setattr(service, "CancellationPredicate", lambda run: False)
    monkeypatch.setattr(service, "acquire_lock",
                        lambda: SimpleNamespace(release=lambda: released.append(True)))
    def fail(**kwargs):
        raise RuntimeError("database unavailable")
    with pytest.raises(RuntimeError, match="database unavailable"):
        service.execute(SimpleNamespace(save=fail))
    assert released == [True]
