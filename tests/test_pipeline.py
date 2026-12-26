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


def test_vcenter_write_failure_propagates_and_blocks_cleanup(monkeypatch):
    from netbox_sync import vcenter_sync as vs
    from netbox_sync.collectors import vcenter
    monkeypatch.setenv("NETBOX_SYNC_VCENTERS_JSON", "[{}]")
    monkeypatch.setattr(vs, "VCENTER_SYNC_ENABLED", True)
    monkeypatch.setattr(vs, "ensure_custom_fields", lambda: None)
    monkeypatch.setattr(vcenter, "collect_all", lambda: {"vc": [{"name": "bad"}]})
    def write(vm):
        if vm["name"] == "bad":
            raise RuntimeError("failed")
        return {"created": True}
    monkeypatch.setattr(vs, "sync_vm", write)
    swept = []
    monkeypatch.setattr(vs, "_sweep_deleted_vms",
                        lambda data, failed_vcenters: swept.extend(set(data) - set(failed_vcenters)) or {})
    result = pipeline.run_pipeline(mode="vcenter")
    assert not result.succeeded and not result.partial and result.failures
    assert not swept
    monkeypatch.setattr(vcenter, "collect_all", lambda: {"vc": [{"name": "bad"}, {"name": "ok"}]})
    assert pipeline.run_pipeline(mode="vcenter").partial
    monkeypatch.setattr(vcenter, "LAST_COLLECT_ERRORS", {"vc"})
    monkeypatch.setattr(vcenter, "collect_all", lambda: {"vc": []})
    assert not pipeline.run_pipeline(mode="vcenter").succeeded


def test_partial_stage_results_reach_pipeline(monkeypatch):
    monkeypatch.setenv("AE_URL", "https://ae.test")
    monkeypatch.setenv("AE_API_KEY", "dummy")
    monkeypatch.setattr(pipeline, "sync_assetexplorer", lambda: {"failed": 1, "completed": 1})
    monkeypatch.setattr(pipeline, "run_sync", lambda: {"vc": {"failed": 1}})
    for mode in ("assetexplorer", "discovery", "pipeline"):
        result = pipeline.run_pipeline(mode=mode)
        assert not result.succeeded and result.partial and result.failures
    monkeypatch.setattr(pipeline, "sync_assetexplorer", lambda: {"failed": 1, "completed": 0})
    assert not pipeline.run_pipeline(mode="assetexplorer").partial


def test_vcenter_missing_inventory_and_failed_counts(monkeypatch):
    from netbox_sync import vcenter_sync as vs
    from netbox_sync.report import RunReporter
    monkeypatch.setenv("NETBOX_SYNC_VCENTERS_JSON", "[{}]")
    monkeypatch.setattr(vs, "sync_vcenter_all", lambda: {})
    assert not pipeline.run_pipeline(mode="vcenter").succeeded
    monkeypatch.setattr(vs, "sync_vcenter_all", lambda: {"vc": {"vms": 4, "failed": 3, "created": 1}})
    result = pipeline.run_pipeline(mode="vcenter", reporter=RunReporter())
    assert result.partial
    assert result.families["vcenter"]["counters"]["failed"] == 3


def test_discovery_processing_failures_surface_in_run(monkeypatch):
    from netbox_sync.report import RunReporter
    reporter = RunReporter()
    def discovery():
        reporter.start_family("servers")
        reporter.record_processing_failure("servers", "192.0.2.1", "write failed")
        reporter.finish_family("servers")
    monkeypatch.setattr(pipeline, "run_sync", discovery)
    result = pipeline.run_pipeline(mode="discovery", reporter=reporter)
    assert not result.succeeded and result.failures
