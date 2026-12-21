"""Tests for fast-path formatting and permission-denied messaging."""
import importlib.util
from pathlib import Path


def _load():
    path = Path(__file__).resolve().parents[1] / "netbox_chat" / "fastpath.py"
    spec = importlib.util.spec_from_file_location("chat_fastpath_test", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_lookup_token_detection():
    f = _load()
    assert f.is_lookup_token("node-01") is True
    assert f.is_lookup_token("48512325") is True
    assert f.is_lookup_token("10.0.0.5") is True
    assert f.is_lookup_token("AA:BB:CC:00:00:01") is True
    assert f.is_lookup_token("hello world") is False
    assert f.is_lookup_token("hi") is False
    assert f.is_lookup_token("") is False


def test_format_device_card_has_key_fields():
    f = _load()
    text = f.format_device_card({
        "name": "srv-01", "site": "HQ", "role": "Server",
        "device_type": "DL380", "manufacturer": "HPE",
        "serial": "SN1", "asset_tag": "AT1", "status": "Active",
        "rack": "R1", "position": 10, "primary_ip4": "10.0.0.5/32",
    })
    for value in ("srv-01", "HQ", "Server", "DL380", "SN1", "AT1", "10.0.0.5/32"):
        assert value in text
    assert "مجوز" not in text


def test_format_device_card_notes_restricted_sections():
    f = _load()
    text = f.format_device_card(
        {"name": "srv-01", "site": "HQ", "permission_denied": ["ipam.ipaddress"]})
    assert "srv-01" in text
    assert "IP" in text and "مجوز" in text


def test_permission_message_maps_stems_to_labels():
    f = _load()
    msg = f.permission_message(["ipam.ipaddress", "ipam.vlan"])
    assert "IP" in msg and "VLAN" in msg and "مجوز" in msg


def test_format_device_card_includes_inventory_matches():
    f = _load()
    text = f.format_device_card({
        "name": "srv-01",
        "component_matches": [{"component": "HDD 1.8TB", "serial": "SN9"}],
    })
    assert "HDD 1.8TB" in text and "SN9" in text
