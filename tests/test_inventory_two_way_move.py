"""Inventory must move BOTH ways, actively and visibly.

Required behaviour (user spec):
  1. An item the device no longer reports -> MOVE it to Warehouse-Stock-HQ.
     Even when the warehouse already holds a stale copy of that serial, the
     item must end up in the warehouse (refreshed) and the move must be
     recorded — never silently deleted from the device.
  2. An item the device now reports that exists only in the warehouse ->
     delete the warehouse copy and CREATE it on the device.
"""
from types import SimpleNamespace

import pytest

import netbox_sync.netbox as nbx
import netbox_sync.change_log as cl
from tests.test_inventory_dedupe_sync import InvEP, Rec, _item, _setup_recording


def _rec(r, name):
    r.device.name = name
    return r


def test_removed_item_moves_even_when_warehouse_has_stale_copy(monkeypatch):
    """Device no longer reports S1; a stale S1 copy already sits in the
    warehouse. The device copy must move into the warehouse and the move must
    be recorded (CRITICAL: today it is deleted and nothing is logged)."""
    on_dev = _rec(Rec(1, "S1", 7), "host-7")          # on the scanned device
    in_wh = _rec(Rec(2, "S1", 99, "2025-01-01T00:00:00Z"), "Warehouse-Stock-HQ")
    ep = InvEP([on_dev, in_wh]).attach()
    cl, rows = _setup_recording(monkeypatch, ep)      # warehouse_id=99
    try:
        # device reports NO inventory
        nbx.sync_inventory(7, {}, live_device_ids={7})
    finally:
        cl._WRITER = None

    alive = [i for i in ep.items if not i.deleted]
    wh_copies = [i for i in alive if i.device.id == 99]
    dev_copies = [i for i in alive if i.device.id == 7]

    assert dev_copies == [], "the item must leave the device"
    assert len(wh_copies) == 1, f"exactly one warehouse copy expected, got {wh_copies}"
    assert ep.created, "the item must be re-created in the warehouse (fresh data)"

    moves = [r for r in rows if r["action"] == "moved"]
    assert len(moves) == 1, f"the move must be recorded, rows={rows}"
    assert moves[0]["after"] == "Warehouse-Stock-HQ"
    assert "S1" in moves[0]["object_desc"]


def test_removed_item_moves_to_warehouse_when_no_copy(monkeypatch):
    """Baseline: no warehouse copy yet -> plain move, recorded."""
    on_dev = _rec(Rec(1, "S1", 7), "host-7")
    ep = InvEP([on_dev]).attach()
    cl, rows = _setup_recording(monkeypatch, ep)
    try:
        nbx.sync_inventory(7, {}, live_device_ids={7})
    finally:
        cl._WRITER = None
    alive = [i for i in ep.items if not i.deleted]
    assert [i.device.id for i in alive] == [99]
    assert [r["action"] for r in rows] == ["moved"]


def test_installed_item_replaces_warehouse_copy_with_device_record(monkeypatch):
    """Device now reports S1, which only exists in the warehouse: the warehouse
    copy must be deleted and a record created on the device."""
    in_wh = _rec(Rec(2, "S1", 99), "Warehouse-Stock-HQ")
    ep = InvEP([in_wh]).attach()
    cl, rows = _setup_recording(monkeypatch, ep)
    try:
        nbx.sync_inventory(7, {"S1": _item("S1")}, live_device_ids={7})
    finally:
        cl._WRITER = None

    alive = [i for i in ep.items if not i.deleted]
    assert [i.device.id for i in alive] == [7], "the device must own the item now"
    assert ep.created and ep.created[0]["device"] == 7
    assert ep.created[0]["serial"] == "S1"
    assert 2 in ep.deleted_ids, "the warehouse copy must be deleted"


def test_unchanged_item_on_device_is_not_touched(monkeypatch):
    """No false positives: a device item that is still reported stays put."""
    on_dev = _rec(Rec(1, "S1", 7), "host-7")
    ep = InvEP([on_dev]).attach()
    cl, rows = _setup_recording(monkeypatch, ep)
    try:
        nbx.sync_inventory(7, {"S1": _item("S1")}, live_device_ids={7})
    finally:
        cl._WRITER = None
    assert ep.deleted_ids == []
    assert ep.created == []
    assert rows == []
