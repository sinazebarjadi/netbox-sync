"""Canonical settings preserve legacy serialization without containing secrets."""
import ast
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from netbox_sync_plugin import config_schema as schema


ROOT = Path(__file__).parents[2]


def environment_names():
    tree = ast.parse((ROOT / "netbox_sync" / "config.py").read_text(encoding="utf-8"))
    return {
        node.args[0].value
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "os"
            and node.func.attr == "getenv"
            or isinstance(node.func, ast.Name)
            and node.func.id in {"_parse_ranges", "_env_bool", "_parse_power_watts"}
        )
        and node.args
        and isinstance(node.args[0], ast.Constant)
        and isinstance(node.args[0].value, str)
    }


def public_values():
    return schema.normalize({})


def test_registry_covers_runtime_variables():
    expected = (environment_names() - {"SYNC_LOCK_BACKEND", "NETBOX_SYNC_LOCK_FILE",
                                       "NETBOX_SYNC_ACCEPTANCE_FIXTURES",
                                       "NETBOX_SYNC_COLLECTOR_PROFILES_JSON"}) | {
        "SWITCH_STRICT_HOST_KEY", "schedule_enabled", "interval_minutes",
        "retention_runs", "max_issues_per_run", "issue_message_max_length",
        "worker_timeout", "include_assetexplorer",
    }
    assert set(schema.SETTING_SPECS) == expected
    assert len(schema.SETTING_SPECS) == len(set(schema.SETTING_SPECS))
    assert schema.SCHEMA_VERSION == 1
    with pytest.raises(FrozenInstanceError):
        schema.SETTING_SPECS["NETBOX_URL"].kind = "string"


def test_defaults_and_range_disable_reset_round_trip():
    values = public_values()
    assert values["BMC_RANGES"] == ["192.0.2.0/27", "198.51.100.0/27"]
    assert values["STORAGE_RANGES"] == ["192.0.2.16/32", "198.51.100.16/32"]
    assert values["SAN_RANGES"] == ["192.0.2.32/29", "198.51.100.32/29"]
    assert values["CISCO_RANGES"] == []
    assert values["SITE_KEYWORD_MAP"] == [["site1", "Site1"], ["site2", "Site2"]]
    assert values["POWER_DEFAULT_WATTS_JSON"] is None
    assert values["include_assetexplorer"] is True
    assert schema.redacted(values) == values

    disabled = schema.from_environment({"CISCO_RANGES": ""})
    assert disabled["CISCO_RANGES"] == []
    assert schema.to_environment(disabled, {})[0]["CISCO_RANGES"] == ""
    inherited, names = schema.to_environment(disabled, {"FORTIGATE_USER": "u", "FORTIGATE_PASS": "p"})
    assert inherited["FORTIWEB_USER"] == "u"
    assert inherited["FORTIWEB_PASS"] == "p"
    assert "FORTIWEB_USER" not in names and "FORTIWEB_PASS" not in names
    assert set(values).isdisjoint(names)


def test_every_public_registry_value_round_trips():
    values = public_values()
    values.update({
        "NETBOX_URL": "https://netbox.example/base",
        "AE_URL": "https://assets.example",
        "CISCO_RANGES": ["192.0.2.0/30"],
        "RUCKUS_HA_MAP": [["192.0.2.100", "192.0.2.101", "192.0.2.102"]],
        "SITE_KEYWORD_MAP": [["west", "West site"]],
        "SITE_IP_MAP": [["192.0.2.128/25", "West site"], ["192.0.2.0/24", "Default site"]],
        "POWER_DEFAULT_WATTS_JSON": {"model one": 125},
        "SWITCH_STRICT_HOST_KEY": True,
        "POWER_SYNC_ENABLED": False,
        "interval_minutes": 30,
        "worker_timeout": 600,
    })
    normalized = schema.normalize(values)
    environment, secret_names = schema.to_environment(normalized, {})
    assert secret_names == set()
    restored = schema.from_environment(environment)
    assert restored["NETBOX_URL"] == normalized["NETBOX_URL"]
    assert restored["CISCO_RANGES"] == normalized["CISCO_RANGES"]
    assert restored["RUCKUS_HA_MAP"] == normalized["RUCKUS_HA_MAP"]
    assert restored["SITE_KEYWORD_MAP"] == normalized["SITE_KEYWORD_MAP"]
    assert restored["SITE_IP_MAP"] == sorted(normalized["SITE_IP_MAP"], key=lambda pair: -int(pair[0].split("/")[1]))
    assert restored["POWER_DEFAULT_WATTS_JSON"] == normalized["POWER_DEFAULT_WATTS_JSON"]
    assert restored["SWITCH_STRICT_HOST_KEY"] is True
    assert restored["POWER_SYNC_ENABLED"] is False
    assert restored["interval_minutes"] == 30
    assert restored["worker_timeout"] == 600


def test_environment_preserves_unset_ranges_and_empty_legacy_maps():
    defaults = schema.from_environment({})
    assert defaults["BMC_RANGES"] == ["192.0.2.0/27", "198.51.100.0/27"]
    environment, _ = schema.to_environment(schema.from_environment({"BMC_RANGES": ""}), {})
    assert environment["BMC_RANGES"] == ""
    assert environment["SITE_KEYWORD_MAP"] == "site1:Site1,site2:Site2"
    assert environment["SITE_IP_MAP"] == ""
    assert "POWER_DEFAULT_WATTS_JSON" not in environment


@pytest.mark.parametrize("name,value", [
    ("BMC_RANGES", ["not-a-network"]),
    ("BMC_RANGES", ["2001:db8::/32"]),
    ("CISCO_RANGES", "192.0.2.0/24,invalid"),
    ("RUCKUS_PORT", 0),
    ("UNIFI_PORT", 65536),
    ("SCAN_WORKERS", 0),
    ("SCAN_WORKERS", 257),
    ("OFFLINE_THRESHOLD", 0),
    ("worker_timeout", 59),
    ("worker_timeout", 604801),
    ("interval_minutes", 0),
    ("retention_runs", 0),
    ("max_issues_per_run", 0),
    ("issue_message_max_length", 10001),
    ("POWER_DEFAULT_WATTS", -1),
    ("POWER_FEED_MAX_UTIL", 0),
    ("POWER_FEED_MAX_UTIL", 101),
])
def test_invalid_numeric_and_range_boundaries(name, value):
    errors = schema.validate({name: value}, set(schema.SECRET_SPECS))
    assert errors[name]


@pytest.mark.parametrize("value", [
    "http://user:password@netbox.example",
    "https://netbox.example/#fragment",
    "ftp://netbox.example",
    "not a URL",
])
def test_endpoint_urls_reject_embedded_credentials_fragments_and_schemes(value):
    assert schema.validate({"NETBOX_URL": value}, set(schema.SECRET_SPECS))["NETBOX_URL"]


@pytest.mark.parametrize("name,value", [
    ("SITE_KEYWORD_MAP", [["missing-site"]]),
    ("SITE_KEYWORD_MAP", [["duplicate", "One"], ["duplicate", "Two"]]),
    ("SITE_IP_MAP", [["bad-network", "Site"]]),
    ("SITE_IP_MAP", [["192.0.2.0/24", ""]]),
    ("SITE_KEYWORD_MAP", [["keyword:with-colon", "Site"]]),
    ("SITE_KEYWORD_MAP", [["keyword", "Site, B"]]),
    ("SITE_KEYWORD_MAP", [["keyword,with-comma", "Site"]]),
    ("SITE_IP_MAP", [["192.0.2.0/24", "Site, B"]]),
    ("RUCKUS_HA_MAP", [["one"]]),
    ("RUCKUS_HA_MAP", "one=one,two"),
    ("POWER_DEFAULT_WATTS_JSON", []),
    ("POWER_DEFAULT_WATTS_JSON", {"model": "not-a-number"}),
    ("POWER_DEFAULT_WATTS_JSON", {"model": -1}),
])
def test_invalid_structured_mappings(name, value):
    assert schema.validate({name: value}, set(schema.SECRET_SPECS))[name]


def test_boolean_normalization_log_level_and_secret_redaction():
    for raw in ("1", "true", "YES", "on", True):
        assert schema.normalize({"POWER_SYNC_ENABLED": raw})["POWER_SYNC_ENABLED"] is True
    for raw in ("0", "false", "no", "off", False):
        assert schema.normalize({"POWER_SYNC_ENABLED": raw})["POWER_SYNC_ENABLED"] is False
    assert schema.normalize({"LOG_LEVEL": " warn ", "STORAGE_AUTH_HASH": " MD5 "}) == {
        **public_values(), "LOG_LEVEL": "WARN", "STORAGE_AUTH_HASH": "md5",
    }
    assert schema.validate({"LOG_LEVEL": "TRACE"}, set())["LOG_LEVEL"]
    assert schema.validate({"STORAGE_AUTH_HASH": "sha1"}, set())["STORAGE_AUTH_HASH"]
    assert schema.validate({"POWER_SYNC_ENABLED": "perhaps"}, set())["POWER_SYNC_ENABLED"]
    credentials = schema.redacted({**public_values(), "NETBOX_TOKEN": "never-visible"})
    assert credentials["NETBOX_TOKEN"] == {"configured": True}
    assert "never-visible" not in repr(credentials)
    assert schema.validate({}, set())["NETBOX_TOKEN"]
    assert schema.validate({"CISCO_RANGES": ["192.0.2.1/32"]}, set())["CISCO_USER"]
    errors = schema.validate({"FORTIWEB_RANGES": ["192.0.2.1/32"]}, {"FORTIGATE_USER", "FORTIGATE_PASS"})
    assert "FORTIWEB_USER" not in errors and "FORTIWEB_PASS" not in errors


def test_import_and_unknown_fields_do_not_echo_values():
    values = schema.from_environment({"NETBOX_URL": "not a url", "UNRELATED_SETTING": "ignored"})
    assert "UNRELATED_SETTING" not in values
    errors = schema.validate({"UNKNOWN": "not visible"}, set())
    assert "not visible" not in repr(errors)
    assert schema.validate({"AE_URL": "https://assets.example"}, set())["AE_API_KEY"]


def test_runtime_schema_excludes_mcp_and_nvr_disk_controls():
    assert not any("MCP" in name or "HDD" in name or "DISK" in name for name in schema.SETTING_SPECS)


def test_vcenter_validation_and_round_trip():
    values = public_values()
    values["VCENTERS"] = "hq=vcenter-hq.example.com,dr=192.0.2.40"
    normalized = schema.normalize(values)
    assert normalized["VCENTERS"] == [["hq", "vcenter-hq.example.com"], ["dr", "192.0.2.40"]]
    env, _ = schema.to_environment(normalized, {"NETBOX_TOKEN": "tok", "VCENTER_USER": "u", "VCENTER_PASS": "p"})
    assert env["VCENTERS"] == "hq=vcenter-hq.example.com,dr=192.0.2.40"
    assert schema.from_environment(env)["VCENTERS"] == [["hq", "vcenter-hq.example.com"], ["dr", "192.0.2.40"]]
    assert "VCENTER_USER" in schema.validate({"VCENTERS": "hq=vc.example.com"}, {"NETBOX_TOKEN"})
    assert "VCENTERS" in schema.validate({"VCENTERS": "bad-entry"}, {"NETBOX_TOKEN"})


def test_mappings_form_fieldsets_include_ruckus_ha_map():
    from netbox_sync_plugin.configuration_forms import MappingsForm
    rendered_names = {name for _, names in MappingsForm.fieldsets for name in names}
    assert "RUCKUS_HA_MAP" in rendered_names
