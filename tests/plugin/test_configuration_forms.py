"""Native typed form adapters never expose write-only credentials."""
import uuid
from types import SimpleNamespace

import pytest
from django import forms
from django.template.loader import get_template

from netbox_sync_plugin.config_schema import normalize
from netbox_sync_plugin.forms import (
    CollectorsForm, CredentialsForm, GeneralSettingsForm, MappingsForm,
)


def public(**overrides):
    values = normalize({"BMC_RANGES": [], "STORAGE_RANGES": [], "SAN_RANGES": []})
    values.update(overrides)
    return values


def revision(**overrides):
    return SimpleNamespace(uuid=uuid.uuid4(), payload=public(
        NETBOX_TOKEN={"configured": True}, **overrides))


def test_forms_initial_values_and_blank_secrets():
    selected = revision(LOG_LEVEL="DEBUG")
    general = GeneralSettingsForm(revision=selected)
    assert general.initial["base_revision_id"] == selected.uuid
    assert general.initial["LOG_LEVEL"] == "DEBUG"
    assert general.initial["interval_minutes"] == 1440
    assert [name for name, _ in general.fieldsets] == [
        "Connections", "Execution", "Scheduling and history",
        "Inventory and power", "Virtualization and host cabling"]
    collectors = CollectorsForm(revision=selected)
    assert collectors.initial["BMC_RANGES"] == ""
    assert collectors.initial["BMC_RANGES_action"] == "disabled"
    mappings = MappingsForm(revision=selected)
    assert mappings.initial["SITE_KEYWORD_MAP"] == "site1:Site1,site2:Site2"
    assert mappings.initial["POWER_DEFAULT_WATTS_JSON"] is None
    credentials = CredentialsForm(revision=selected)
    assert isinstance(credentials.fields["NETBOX_TOKEN"].widget, forms.PasswordInput)
    assert credentials.fields["NETBOX_TOKEN"].widget.render_value is False
    assert credentials.fields["NETBOX_TOKEN"].initial is None
    rendered = str(credentials)
    assert "NETBOX_TOKEN" in rendered and "configured" in rendered.lower()
    assert "password" in rendered
    assert "NETBOX_SYNC_ENCRYPTION_KEYS" not in rendered
    blank = CredentialsForm(data={"NETBOX_TOKEN": ""}, revision=selected)
    assert blank.is_valid(), blank.errors
    assert blank.candidate_values()["NETBOX_TOKEN"] == {"configured": True}


def test_mapping_invalid_rows_and_empty_collectors():
    collectors = CollectorsForm(data={
        "BMC_RANGES_action": "enabled", "BMC_RANGES": "192.0.2.0/27,192.0.2.0/27",
        "STORAGE_RANGES_action": "disabled", "SAN_RANGES_action": "default",
    }, revision=revision())
    assert not collectors.is_valid()
    assert "BMC_RANGES" in collectors.errors
    valid = CollectorsForm(data={
        "BMC_RANGES_action": "enabled", "BMC_RANGES": "192.0.2.1/32, 192.0.2.2/32",
        "REDFISH_PORT": "443",
        "STORAGE_RANGES_action": "disabled", "SAN_RANGES_action": "default",
    }, revision=revision())
    assert valid.is_valid(), valid.errors
    candidate = valid.candidate_values()
    assert candidate["BMC_RANGES"] == ["192.0.2.1/32", "192.0.2.2/32"]
    assert candidate["STORAGE_RANGES"] == []
    assert candidate["SAN_RANGES"] == ["192.0.2.32/29", "198.51.100.32/29"]
    duplicate_sites = MappingsForm(data={
        "SITE_KEYWORD_MAP": "site1:Site1,site1:Other",
        "SITE_IP_MAP": "192.0.2.0/24:Site1",
    }, revision=revision())
    assert not duplicate_sites.is_valid() and "SITE_KEYWORD_MAP" in duplicate_sites.errors
    bad_power = MappingsForm(data={
        "SITE_KEYWORD_MAP": "site1:Site1", "SITE_IP_MAP": "",
        "POWER_DEFAULT_WATTS_JSON": '{"server": -1}',
    }, revision=revision())
    assert not bad_power.is_valid() and "POWER_DEFAULT_WATTS_JSON" in bad_power.errors
    duplicate_port = CollectorsForm(data={
        "BMC_RANGES_action": "disabled", "STORAGE_RANGES_action": "disabled",
        "SAN_RANGES_action": "disabled", "REDFISH_PORT": "0",
    }, revision=revision())
    assert not duplicate_port.is_valid() and "REDFISH_PORT" in duplicate_port.errors


def test_secret_character_roundtrip(caplog):
    submitted = " leading :$&%@ + \tUnicode-å-秘密-\\\"' "
    form = CredentialsForm(data={"NETBOX_TOKEN": submitted}, revision=revision())
    with caplog.at_level("DEBUG"):
        assert form.is_valid(), form.errors
    assert form.candidate_values()["NETBOX_TOKEN"] == submitted
    assert submitted not in caplog.text
    assert submitted not in str(form)
    assert form.candidate_values()["REDFISH_USER"] is None


def test_new_credentials_form_does_not_enable_default_collectors():
    form = CredentialsForm(data={"NETBOX_TOKEN": "synthetic"})
    assert form.is_valid(), form.errors
    assert form.candidate_values()["BMC_RANGES"] == []


def test_unknown_public_or_secret_fields_are_rejected():
    form = CredentialsForm(data={"NETBOX_TOKEN": "synthetic", "MCP_TOKEN": "unrelated"}, revision=revision())
    assert not form.is_valid()
    assert "MCP_TOKEN" in form.errors["__all__"][0]


def test_native_form_templates_and_assets_preserve_netbox_shell():
    from pathlib import Path
    root = Path("netbox_sync_plugin")
    for name in ("configuration_form.html", "collectors.html", "credentials.html"):
        template = (root / "templates/netbox_sync_plugin" / name).read_text(encoding="utf-8")
        assert template.startswith('{% extends "base/layout.html" %}')
        assert "{% csrf_token %}" in template
        assert "applies" in template.lower() and "not yet live" in template.lower()
        assert "control-center.css" in template
        assert "<fieldset" in template
    script = (root / "static/netbox_sync_plugin/control-center.js").read_text(encoding="utf-8")
    assert "data-mapping-add" in script and "data-mapping-remove" in script
    assert "fetch(" not in script and "password" not in script.lower()
    stylesheet = (root / "static/netbox_sync_plugin/control-center.css").read_text(encoding="utf-8")
    assert "var(--" in stylesheet and ":focus-visible" in stylesheet
    assert "@media" in stylesheet and "prefers-reduced-motion" in stylesheet


def test_partial_page_submission_retains_unrelated_configuration():
    selected = revision(LOG_LEVEL="DEBUG", SAN_RANGES=["192.0.2.32/29", "198.51.100.32/29"])
    form = GeneralSettingsForm(data={
        "NETBOX_URL": "https://netbox.test", "LOG_LEVEL": "INFO",
        "interval_minutes": "60", "worker_timeout": "86400",
        "retention_runs": "90", "max_issues_per_run": "500",
        "issue_message_max_length": "500", "STORAGE_AUTH_HASH": "sha256",
        "SCAN_WORKERS": "20", "OFFLINE_THRESHOLD": "2",
        "POWER_FEED_MAX_UTIL": "80", "POWER_DEFAULT_WATTS": "100",
    }, revision=selected)
    assert form.is_valid(), form.errors
    assert form.candidate_values()["BMC_RANGES"] == []
    assert form.candidate_values()["NETBOX_TOKEN"] == {"configured": True}
    assert form.candidate_values()["interval_minutes"] == 60
    assert form.candidate_values()["SAN_RANGES"] == ["192.0.2.32/29", "198.51.100.32/29"]


def test_initial_mapping_and_range_widgets_are_human_readable():
    selected = revision(BMC_RANGES=["192.0.2.1/32"])
    collectors = CollectorsForm(revision=selected)
    mappings = MappingsForm(revision=selected)
    assert "192.0.2.1/32" in str(collectors["BMC_RANGES"])
    assert "site1:Site1,site2:Site2" in str(mappings["SITE_KEYWORD_MAP"])
    assert "[[" not in str(mappings["SITE_KEYWORD_MAP"])


def test_templates_render_grouped_fields_without_credential_values():
    template = get_template("netbox_sync_plugin/collectors.html")
    rendered = template.render({
        "form": CollectorsForm(revision=revision()), "csrf_token": "test-token"})
    assert "BMC_RANGES" in rendered and "form-control" in rendered
    secret = uuid.uuid4().hex
    form = CredentialsForm(data={"NETBOX_TOKEN": secret}, revision=revision())
    rendered = get_template("netbox_sync_plugin/credentials.html").render(
        {"form": form, "csrf_token": "test-token"})
    assert secret not in rendered and 'type="password"' in rendered
    assert "Configured; leave blank" in rendered
    assert 'type="checkbox"' in rendered and 'name="confirm"' in rendered
    assert "I confirm replacement" in rendered
    from pathlib import Path
    connection = Path("netbox_sync_plugin/templates/netbox_sync_plugin/connection_tests.html").read_text(
        encoding="utf-8")
    assert 'type="checkbox"' in connection and 'name="confirm"' in connection
    assert "I confirm this read-only check" in connection


def test_object_control_center_has_compact_responsive_no_js_navigation():
    from pathlib import Path
    root = Path("netbox_sync_plugin")
    general = (root / "templates/netbox_sync_plugin/configuration_form.html").read_text(encoding="utf-8")
    objects = (root / "templates/netbox_sync_plugin/catalog_object_form.html").read_text(encoding="utf-8")
    assert "catalog_navigation.html" in general
    assert 'class="control-center-form-grid"' in objects
    stylesheet = (root / "static/netbox_sync_plugin/control-center.css").read_text(encoding="utf-8")
    assert "grid-template-columns: repeat(2, minmax(0, 1fr))" in stylesheet
    assert ".control-center-form-grid { grid-template-columns: 1fr; }" in stylesheet
    script = (root / "static/netbox_sync_plugin/control-center.js").read_text(encoding="utf-8")
    assert "fetch(" not in script


def test_packaging_covers_native_configuration_templates_and_assets():
    from pathlib import Path
    package = Path("pyproject.toml").read_text(encoding="utf-8")
    assert "templates/netbox_sync_plugin/*.html" in package
    assert "static/netbox_sync_plugin/*.css" in package
    assert "static/netbox_sync_plugin/*.js" in package
