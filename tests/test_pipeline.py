"""Combined discovery/AssetExplorer pipeline regression tests."""

import pytest

from netbox_sync import pipeline


@pytest.fixture(autouse=True)
def _configured_assetexplorer(monkeypatch):
    monkeypatch.setenv("AE_URL", "https://assetexplorer.test")
    monkeypatch.setenv("AE_API_KEY", "unit-test-placeholder")


def test_main_success_runs_assetexplorer_second(monkeypatch):
    calls = []
    monkeypatch.setattr(pipeline, "run_sync", lambda: calls.append("main"))
    monkeypatch.setattr(pipeline, "sync_assetexplorer", lambda: calls.append("assetexplorer"))

    result = pipeline.run_pipeline()

    assert calls == ["main", "assetexplorer"]
    assert result.main_succeeded is True
    assert result.assetexplorer_state == "succeeded"
    assert result.assetexplorer_succeeded is True
    assert result.succeeded is True
    assert result.partial is False


def test_main_exception_finalizes_active_families_and_reports_failure(monkeypatch):
    from netbox_sync import report
    reporter = report.RunReporter()
    reporter.start_family("servers")
    monkeypatch.setattr(pipeline, "run_sync",
                        lambda: (_ for _ in ()).throw(RuntimeError("main failed token=fake-pipeline-canary")))
    result = pipeline.run_pipeline(reporter=reporter)
    assert result.families["servers"]["status"] == "failed"
    assert "Synchronization failed" in result.summary
    assert "main failed" in result.summary
    assert "fake-pipeline-canary" not in result.summary


def test_main_exception_skips_assetexplorer(monkeypatch):
    calls = []
    monkeypatch.setattr(pipeline, "run_sync", lambda: (_ for _ in ()).throw(RuntimeError("main failed")))
    monkeypatch.setattr(pipeline, "sync_assetexplorer", lambda: calls.append("assetexplorer"))

    result = pipeline.run_pipeline()

    assert calls == []
    assert result.main_succeeded is False
    assert result.assetexplorer_state == "skipped"
    assert result.assetexplorer_succeeded is None
    assert result.succeeded is False
    assert result.partial is False
    assert result.failures


def test_assetexplorer_failure_is_partial(monkeypatch):
    monkeypatch.setattr(pipeline, "run_sync", lambda: None)
    monkeypatch.setattr(
        pipeline,
        "sync_assetexplorer",
        lambda: (_ for _ in ()).throw(RuntimeError("assetexplorer failed")),
    )

    result = pipeline.run_pipeline()

    assert result.main_succeeded is True
    assert result.assetexplorer_state == "failed"
    assert result.assetexplorer_succeeded is False
    assert result.succeeded is False
    assert result.partial is True
    assert len(result.failures) == 1


def test_unconfigured_assetexplorer_is_skipped_after_main(monkeypatch):
    monkeypatch.delenv("AE_URL")
    monkeypatch.delenv("AE_API_KEY")
    calls = []
    monkeypatch.setattr(pipeline, "run_sync", lambda: calls.append("main"))
    monkeypatch.setattr(pipeline, "sync_assetexplorer", lambda: calls.append("assetexplorer"))

    result = pipeline.run_pipeline()

    assert calls == ["main"]
    assert result.main_succeeded is True
    assert result.assetexplorer_state == "skipped"
    assert result.assetexplorer_succeeded is None
    assert result.succeeded is True
    assert result.partial is False


def test_keyboard_interrupt_is_not_swallowed(monkeypatch):
    monkeypatch.setattr(pipeline, "run_sync", lambda: (_ for _ in ()).throw(KeyboardInterrupt()))

    with pytest.raises(KeyboardInterrupt):
        pipeline.run_pipeline()


def test_assetexplorer_only_mode_runs_assetexplorer_without_discovery(monkeypatch):
    calls = []
    monkeypatch.setattr(pipeline, "run_sync", lambda: calls.append("main"))
    monkeypatch.setattr(pipeline, "sync_assetexplorer", lambda: calls.append("assetexplorer"))

    result = pipeline.run_pipeline(mode="assetexplorer")

    assert calls == ["assetexplorer"]
    assert result.main_succeeded is True
    assert result.assetexplorer_state == "succeeded"
    assert result.succeeded is True


def test_single_device_mode_delegates_to_single_device(monkeypatch):
    from netbox_sync import single_device
    calls = []
    monkeypatch.setattr(
        single_device, "sync_single_device",
        lambda ip, family=None, reporter=None: calls.append((ip, family)) or 0,
    )

    result = pipeline.run_pipeline(mode="single_device", target_ip="192.0.2.10", target_family="cisco")

    assert calls == [("192.0.2.10", "cisco")]
    assert result.succeeded is True


def test_standalone_cli_without_worker_flag_is_retired():
    assert pipeline.main([]) == 1


def test_vcenter_only_mode_runs_vcenter_sync(monkeypatch):
    from netbox_sync import vcenter_sync
    from netbox_sync.report import RunReporter
    calls = []
    monkeypatch.setenv("VCENTERS", "hq=vc.example.invalid")
    monkeypatch.setenv("VCENTER_USER", "vcuser")
    monkeypatch.setenv("VCENTER_PASS", "vcpass")
    monkeypatch.setattr(vcenter_sync, "sync_vcenter_all", lambda: calls.append("vcenter") or {
        "hq": {"vms": 5, "created": 2, "updated": 3},
    })
    reporter = RunReporter()
    result = pipeline.run_pipeline(mode="vcenter", reporter=reporter)
    assert calls == ["vcenter"]
    assert result.succeeded is True
    assert result.families["vcenter"]["counters"]["discovered"] == 5
    assert result.families["vcenter"]["counters"]["created"] == 2
    assert result.families["vcenter"]["counters"]["updated"] == 3
