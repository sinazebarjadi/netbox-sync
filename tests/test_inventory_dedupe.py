"""Write tests for the planned inventory-dedupe helpers (red first)."""
import importlib.util
from pathlib import Path

from netbox_sync import utils as netbox_utils


def _load_dedupe():
    return netbox_utils


def test_invalid_serial_unchanged_for_real_and_locator_values():
    """_invalid_serial stays the generic filter; gen9-dimm locator values are
    still collected per host (the dedupe logic leaves duplicate live copies)."""
    u = _load_dedupe()
    assert u._invalid_serial("") is True
    assert u._invalid_serial("N/A") is True
    assert u._invalid_serial("Unknown") is True
    assert u._invalid_serial("DISK-SN-0001") is False
    assert u._invalid_serial("S5G0NC0W200062") is False
    assert u.plan_inventory_dedupe(
        [{"id": 1, "device_id": 10, "last_updated": "2026-12-14 20:49:33"},
         {"id": 2, "device_id": 11, "last_updated": "2026-12-14 20:47:01"}],
        warehouse_ids={10652})[0] == []


def test_dedupe_plan_keeps_active_and_drops_extra_warehouse():
    u = _load_dedupe()
    items = [
        {"id": 1, "device_id": 10652, "last_updated": "2026-10-06 23:34:44"},  # warehouse, older
        {"id": 2, "device_id": 15056, "last_updated": "2026-12-14 20:52:49"},  # active device
    ]
    delete, kept = u.plan_inventory_dedupe(items, warehouse_ids={10652})
    assert delete == [1]            # stale warehouse copy removed
    assert kept[0]["id"] == 2       # active record kept


def test_dedupe_plan_uses_single_warehouse_id():
    u = _load_dedupe()
    items = [
        {"id": 1, "device_id": 10652, "last_updated": "2026-10-06 23:34:44"},
        {"id": 2, "device_id": 10652, "last_updated": "2026-12-15 01:20:25"},
    ]
    delete, kept = u.plan_inventory_dedupe(items, warehouse_id=10652)
    assert kept[0]["id"] == 2
    assert delete == [1]


def test_dedupe_plan_sorts_netbox_datetime_strings():
    u = _load_dedupe()
    items = [
        {"id": 1, "device_id": 10652, "last_updated": "2026-10-06T23:34:44.000Z"},
        {"id": 2, "device_id": 10652, "last_updated": "2026-12-15T01:20:25.123Z"},
    ]
    delete, kept = u.plan_inventory_dedupe(items, warehouse_ids={10652})
    assert kept[0]["id"] == 2
    assert delete == [1]


def test_dedupe_plan_prefers_newest_warehouse_copy():
    u = _load_dedupe()
    items = [
        {"id": 1, "device_id": 10652, "last_updated": "2026-10-06 23:34:44"},
        {"id": 2, "device_id": 10652, "last_updated": "2026-12-15 01:20:25"},
    ]
    delete, kept = u.plan_inventory_dedupe(items, warehouse_ids={10652})
    assert kept[0]["id"] == 2
    assert delete == [1]


def test_dedupe_plan_never_deletes_real_device_records():
    """Two real devices report the same serial: keep both, delete nothing."""
    u = _load_dedupe()
    items = [
        {"id": 1, "device_id": 8937, "last_updated": "2026-12-12 00:37:56"},
        {"id": 2, "device_id": 11718, "last_updated": "2026-12-14 20:46:19"},
    ]
    delete, kept = u.plan_inventory_dedupe(items, warehouse_ids={10652})
    assert delete == []
    assert {k["id"] for k in kept} == {1, 2}


def test_dedupe_plan_keeps_active_even_when_warehouse_is_newer():
    u = _load_dedupe()
    items = [
        {"id": 1, "device_id": 10652, "last_updated": "2026-12-15 01:20:25"},
        {"id": 2, "device_id": 9001, "last_updated": "2026-01-01 00:00:00"},
    ]
    delete, kept = u.plan_inventory_dedupe(items, warehouse_ids={10652})
    assert kept[0]["id"] == 2
    assert delete == [1]
