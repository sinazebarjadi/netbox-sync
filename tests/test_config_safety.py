"""Startup safety: no built-in scan targets, and no silently empty run."""
import importlib

import pytest

from netbox_sync import config


def test_unset_ranges_do_not_fall_back_to_documentation_addresses(monkeypatch):
    for name in config.RANGE_ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    reloaded = importlib.reload(config)
    assert reloaded.BMC_RANGES == []
    assert reloaded.STORAGE_RANGES == []
    assert reloaded.SAN_RANGES == []


def test_validate_config_refuses_a_run_without_any_scan_range(monkeypatch):
    for name in config.RANGE_ENV_VARS:
        monkeypatch.setenv(name, "")
    monkeypatch.delenv("NETBOX_SYNC_ACCEPTANCE_FIXTURES", raising=False)
    with pytest.raises(RuntimeError, match="scan range"):
        config._validate_config()


def test_validate_config_accepts_one_range_or_fixture_mode(monkeypatch):
    for name in config.RANGE_ENV_VARS:
        monkeypatch.setenv(name, "")
    monkeypatch.setenv("SAN_RANGES", "198.51.100.0/29")
    monkeypatch.delenv("NETBOX_SYNC_ACCEPTANCE_FIXTURES", raising=False)
    config._validate_config()

    monkeypatch.setenv("SAN_RANGES", "")
    monkeypatch.setenv("NETBOX_SYNC_ACCEPTANCE_FIXTURES", "1")
    config._validate_config()
