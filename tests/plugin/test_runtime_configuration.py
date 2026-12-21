"""Managed child configuration is an isolated, immutable worker selection."""
import json
import os
import subprocess
import sys

import pytest

from netbox_sync_plugin.configuration import ConfigurationService
from netbox_sync_plugin.credentials import CredentialStore
from netbox_sync_plugin.models import SyncRun
from netbox_sync_plugin.services import SyncService
from tests.plugin.test_configuration import (
    activate_initial, configuration_tables, stored_credential, values,
)
from tests.plugin.test_configuration_views import encryption_keys

pytestmark = pytest.mark.usefixtures("configuration_tables")


def test_enqueue_captures_active_revision_and_cancelled_opt_in(stored_credential):
    class Runner:
        @classmethod
        def enqueue(cls, **kwargs):
            return None

    service = SyncService(job_runner=Runner)
    current = activate_initial()
    run = service.enqueue()
    assert run.configuration_revision == current
    run.cancellation_requested_at = run.queued_at
    run.save(update_fields=("cancellation_requested_at",))
    run.status = "running"
    run.save(update_fields=("status",))
    assert service.has_active_run() == run
    blocked = service.enqueue()
    assert blocked == run
    assert blocked.newly_enqueued is False
    run.status = "cancelled"
    run.save(update_fields=("status",))
    replacement = service.enqueue(allow_cancelled=True)
    assert replacement != run
    assert replacement.configuration_revision == current


def test_environment_translation_legacy_equivalence():
    from netbox_sync_plugin.config_schema import to_environment
    selected = values(
        BMC_RANGES=None, STORAGE_RANGES=[], SAN_RANGES=["192.0.2.32/29"],
        SITE_KEYWORD_MAP=[["alpha", "Site A:B"]],
        SITE_IP_MAP=[["192.0.2.0/24", "Site B"]],
        POWER_DEFAULT_WATTS_JSON={"DL380 Gen10": 600},
        RUCKUS_HA_MAP=[["192.0.2.40", "192.0.2.41", "192.0.2.42"]],
        schedule_enabled=True, include_assetexplorer=False,
        REDFISH_USER="  legacy-user  ", NETBOX_URL="https://netbox.test/")
    secrets = {
        "NETBOX_TOKEN": "synthetic-netbox-token",
        "REDFISH_USER": "  legacy-user  ",
        "REDFISH_PASS": "synthetic-redfish-password",
        "FORTIGATE_USER": "synthetic-fortinet-user",
        "FORTIGATE_PASS": "synthetic-fortinet-password",
    }
    environment, _ = to_environment(selected, secrets)
    names = sorted(environment)
    script = "import json, os, sys; print(json.dumps({name: os.environ.get(name) for name in json.loads(sys.argv[1])}))"
    result = subprocess.run([sys.executable, "-c", script, json.dumps(names)],
                            env={**os.environ, **environment, "NETBOX_SYNC_TESTING": "1"},
                            capture_output=True, text=True, check=True, timeout=30)
    assert json.loads(result.stdout) == environment

    reader = """import importlib, json, os, sys
os.environ.pop('NETBOX_SYNC_TESTING', None)
config = importlib.import_module('netbox_sync.config')
fields = ('BMC_RANGES','STORAGE_RANGES','SAN_RANGES','RUCKUS_HA_MAP',
          'POWER_WATTS','POWER_SYNC_ENABLED','FORTIWEB_USER','FORTIWEB_PASS',
          'SITE_KEYWORD_MAP', 'SITE_IP_MAP')
print(json.dumps({name: getattr(config, name) for name in fields}, default=str))
"""
    result = subprocess.run([sys.executable, "-c", reader], env={**os.environ, **environment},
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    parsed = json.loads(result.stdout[result.stdout.index("{"):])
    assert parsed["BMC_RANGES"] == ["192.0.2.0/27", "198.51.100.0/27"]
    assert parsed["STORAGE_RANGES"] == []
    assert parsed["SAN_RANGES"] == selected["SAN_RANGES"]
    assert parsed["RUCKUS_HA_MAP"] == "192.0.2.40:192.0.2.41,192.0.2.42"
    assert parsed["POWER_WATTS"] == {"dl380 gen10": 600}
    assert parsed["FORTIWEB_USER"] == secrets["FORTIGATE_USER"]
    assert parsed["FORTIWEB_PASS"] == secrets["FORTIGATE_PASS"]
    assert parsed["SITE_KEYWORD_MAP"] == [["alpha", "Site A:B"]]
    assert [[str(network), site] for network, site in parsed["SITE_IP_MAP"]] == [
        ["192.0.2.0/24", "Site B"]]


def test_run_selected_revision_ignores_later_edits_and_worker_environment(
        encryption_keys, monkeypatch):
    CredentialStore().replace("NETBOX_TOKEN", "selected-synthetic-token", None)
    first = activate_initial()
    run = SyncRun.objects.create(trigger="manual", configuration_revision=first)
    second = ConfigurationService().save(values(LOG_LEVEL="DEBUG"), None, first)
    monkeypatch.setenv("LOG_LEVEL", "ERROR")
    monkeypatch.setenv("NETBOX_TOKEN", "unselected-parent-value")
    before = os.environ.copy()
    environment, sanitize = ConfigurationService(worker=True).selected_for_run(run)
    assert environment["LOG_LEVEL"] == "INFO"
    assert second.payload["LOG_LEVEL"] == "DEBUG"
    assert os.environ == before
    assert "MCP_NETBOX_TOKEN" not in environment
    secret = environment["NETBOX_TOKEN"]
    assert sanitize(f"token={secret}") == "token=[redacted]"
    assert secret not in json.dumps(run.credential_versions)


def test_unexpected_worker_selection_error_releases_lock(monkeypatch):
    from types import SimpleNamespace

    run = SyncRun.objects.create(trigger="manual")
    lock = SimpleNamespace(released=False)
    lock.release = lambda: setattr(lock, "released", True)
    service = SyncService()
    monkeypatch.setattr(service, "acquire_lock", lambda: lock)
    monkeypatch.setattr(ConfigurationService, "selected_for_run",
                        lambda self, selected: (_ for _ in ()).throw(RuntimeError("unexpected")))
    monkeypatch.setattr(service, "run_subprocess",
                        lambda **kwargs: pytest.fail("child must not start"))
    with pytest.raises(RuntimeError, match="unexpected"):
        service.execute(run)
    assert lock.released is True


def test_worker_pins_versions_when_replaced(encryption_keys, monkeypatch):
    store = CredentialStore()
    store.replace("NETBOX_TOKEN", "first-synthetic-token", None)
    run = SyncRun.objects.create(trigger="manual", configuration_revision=activate_initial())
    service = SyncService()
    service.acquire_lock = lambda: type("Lock", (), {"release": lambda self: True})()
    service.persist_result = lambda run, result: None
    observed = []

    def execute(**kwargs):
        observed.append(kwargs)
        from netbox_sync.worker import WorkerResult
        return WorkerResult("succeeded", True)

    service.run_subprocess = execute
    service.execute(run)
    selected = run.credential_versions
    assert set(selected) == {"NETBOX_TOKEN"}
    assert "environment_overrides" in observed[0]
    assert observed[0]["environment_overrides"]["NETBOX_TOKEN"] == "first-synthetic-token"
    store.replace("NETBOX_TOKEN", "replacement-synthetic-token", None)
    service.execute(run)
    assert run.credential_versions == selected
    assert observed[1]["environment_overrides"] == observed[0]["environment_overrides"]


def test_missing_worker_key_fails_without_parent_environment_fallback(
        encryption_keys, monkeypatch):
    CredentialStore().replace("NETBOX_TOKEN", "unreadable-synthetic-secret", None)
    run = SyncRun.objects.create(trigger="manual", configuration_revision=activate_initial())
    monkeypatch.setenv("NETBOX_TOKEN", "unselected-parent-secret")
    monkeypatch.delenv("NETBOX_SYNC_ENCRYPTION_KEYS")
    called = []
    service = SyncService()
    service.acquire_lock = lambda: type("Lock", (), {"release": lambda self: True})()
    service.run_subprocess = lambda **kwargs: called.append(kwargs)
    result = service.execute(run)
    assert called == []
    assert result.summary == "Selected configuration credentials are unavailable."
    assert run.status == "failed"
    assert "unselected-parent-secret" not in run.summary


def test_worker_child_environment_overrides_only_synchronizer_settings(
        encryption_keys, monkeypatch, tmp_path):
    CredentialStore().replace("NETBOX_TOKEN", "stored-child-token", None)
    from types import SimpleNamespace
    from netbox_sync import worker
    monkeypatch.setenv("NETBOX_TOKEN", "stale-parent-token")
    monkeypatch.setenv("BMC_RANGES", "198.51.100.0/24")
    monkeypatch.setenv("MCP_NETBOX_TOKEN", "separate-mcp-token")
    captured = {}

    class Process:
        returncode = 0
        stdout = iter(())

        def wait(self, timeout=None):
            return self.returncode

    def start(command, **kwargs):
        captured.update(kwargs["env"])
        with open(command[command.index("--result-file") + 1], "w") as stream:
            json.dump({"succeeded": True, "counters": {}}, stream)
        return Process()

    monkeypatch.setattr(worker.subprocess, "Popen", start)
    run = SyncRun.objects.create(trigger="manual", configuration_revision=activate_initial())
    environment, _ = ConfigurationService(worker=True).selected_for_run(run)
    environment["NETBOX_TOKEN"] = "selected-child-token"
    result = worker.run_subprocess(
        lock=SimpleNamespace(release=lambda: True), result_directory=tmp_path,
        environment_overrides=environment)
    assert result.succeeded
    assert captured["NETBOX_TOKEN"] == "selected-child-token"
    assert captured["BMC_RANGES"] == ""
    assert captured["MCP_NETBOX_TOKEN"] == "separate-mcp-token"
    assert os.environ["NETBOX_TOKEN"] == "stale-parent-token"


def test_no_managed_revision_preserves_existing_legacy_environment():
    run = SyncRun.objects.create(trigger="manual")
    environment, sanitize = ConfigurationService(worker=True).selected_for_run(run)
    assert environment == {}
    assert sanitize("token=fake-log-secret") == "token=[redacted]"
