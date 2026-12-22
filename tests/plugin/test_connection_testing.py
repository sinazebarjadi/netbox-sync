"""Connection registry validates a saved endpoint and never range-scans."""
import pytest

from netbox_sync_plugin.testing import ConnectionProbe, TestOutcome, run_connection_check


def test_registry_declares_all_supported_targets():
    assert set(ConnectionProbe.registry) == {
        "netbox", "assetexplorer", "vcenter", "redfish", "storage", "san_switch", "cisco",
        "fortigate", "ruckus", "hikvision", "dahua", "unv", "fortiweb", "fmc", "unifi",
        "mikrotik",
    }
    assert run_connection_check("vcenter", [], {}) == TestOutcome(
        "unsupported", "Connection check is not configured.")


@pytest.mark.parametrize("target", (
    "redfish", "storage", "san_switch", "cisco", "fortigate", "ruckus", "hikvision",
    "dahua", "unv", "fortiweb", "fmc", "unifi", "mikrotik",
))
def test_unconfigured_or_disabled_target_is_unsupported(target):
    probe = ConnectionProbe.registry[target]
    for addresses in ([], ["192.0.2.33"], ["192.0.2.1", "192.0.2.2"]):
        outcome = run_connection_check(target, addresses, {probe.range_name: ""})
        assert outcome == TestOutcome("unsupported", "Connection check is not configured.")


def test_selected_endpoint_must_be_a_host_from_the_saved_range(monkeypatch):
    from netbox_sync.collectors import cisco

    called = []
    monkeypatch.setattr(cisco.CiscoSwitchSession, "__init__",
                        lambda *args, **kwargs: called.append((args, kwargs)))
    environment = {"CISCO_RANGES": "192.0.2.32/29", "CISCO_USER": "saved-user",
                   "CISCO_PASS": "saved-pass", "CISCO_PORT": "22"}
    for address in [None, "192.0.2.32", "192.0.2.39", "2001:db8::1", "not-an-address"]:
        outcome = run_connection_check("cisco", [address] if address else [], environment)
        assert outcome.status == "unsupported"
    assert called == []
    outcome = run_connection_check("cisco", ["192.0.2.33"] * 6, environment)
    assert outcome.status == "unsupported"
    assert called == []


def test_selected_low_address_is_validated_against_saved_range_not_preview(monkeypatch):
    from netbox_sync_plugin import testing

    checked = []
    monkeypatch.setattr(testing, "_session_check",
                        lambda probe, address, environ, timeout: checked.append(address))
    environment = {"CISCO_RANGES": "192.0.2.0/28", "CISCO_USER": "u", "CISCO_PASS": "p"}
    outcome = run_connection_check("cisco", ["192.0.2.12"], environment)
    assert outcome.status == "succeeded"
    assert checked == ["192.0.2.12"]


def test_netbox_uses_status_read_and_selected_token_only(monkeypatch):
    from netbox_sync_plugin import testing

    captured = {}
    response = type("Response", (), {"raise_for_status": lambda self: None})()

    def get(url, **kwargs):
        captured.update(url=url, **kwargs)
        return response

    monkeypatch.setattr(testing.requests, "get", get)
    environment = {"NETBOX_URL": "https://netbox.test/", "NETBOX_TOKEN": "selected-netbox-token"}
    outcome = run_connection_check("netbox", [], environment, timeout=2.5)
    assert outcome.status == "succeeded"
    assert captured == {
        "url": "https://netbox.test/api/status/",
        "headers": {"Authorization": "Token selected-netbox-token"},
        "timeout": (2.5, 2.5),
        "verify": False,
    }
    assert "selected-netbox-token" not in repr(outcome)


def test_assetexplorer_uses_one_bounded_asset_read_without_sync(monkeypatch):
    from netbox_sync_plugin import testing

    captured = {}
    response = type("Response", (), {"raise_for_status": lambda self: None})()

    def get(url, **kwargs):
        captured.update(url=url, **kwargs)
        return response

    from netbox_sync.collectors import assetexplorer
    monkeypatch.setattr(assetexplorer.requests, "get", get)
    outcome = run_connection_check("assetexplorer", [], {
        "AE_URL": "https://assets.test/", "AE_API_KEY": "selected-asset-key"}, timeout=3)
    assert outcome.status == "succeeded"
    assert captured["url"] == "https://assets.test/api/v3/assets"
    assert captured["headers"] == {"technician_key": "selected-asset-key"}
    assert captured["params"] == {"input_data": '{"list_info": {"row_count": 1, "start_index": 1}}'}
    assert captured["timeout"] == (3, 3)
    assert "selected-asset-key" not in repr(outcome)


@pytest.mark.parametrize("environment", ({}, {"NETBOX_URL": "https://netbox.test"}))
def test_missing_api_configuration_is_unsupported(environment):
    assert run_connection_check("netbox", [], environment).status == "unsupported"
    assert run_connection_check("assetexplorer", [], environment).status == "unsupported"
