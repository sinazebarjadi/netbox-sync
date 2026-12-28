"""Unit tests for the inventory-item reconciliation in sync_inventory.

Covers the duplicate-serial fix: every serial is looked up in one bulk query
(serial=<list>); duplicates in Warehouse-Stock-HQ and on devices not scanned in
this run are dropped; records on live devices are kept.
"""
from types import SimpleNamespace

import pytest

import netbox_sync.netbox as nbx
from netbox_sync import utils as u
import netbox_sync.change_log as cl


@pytest.fixture(autouse=True)
def _no_wire(monkeypatch):
    import pynetbox.core.query

    def _boom(*a, **kw):
        raise AssertionError("network call attempted")

    monkeypatch.setattr(pynetbox.core.query.Request, "_make_call", _boom)


class Rec:
    def __init__(self, id, serial, device_id, last_updated="2026-01-01T00:00:00Z", name="Item"):
        self.id = id
        self.serial = serial
        self.device = SimpleNamespace(id=device_id)
        self.last_updated = last_updated
        self.name = name
        self.deleted = False

    @property
    def device_id(self):
        return self.device.id


class InvEP:
    def __init__(self, items):
        self.items = list(items)
        self.filter_calls = []
        self.created = []
        self.updated = []
        self.deleted_ids = []
        self._next = 9000

    def _alive(self):
        return [i for i in self.items if not i.deleted]

    def _delete_rec(self, rec):
        if not rec.deleted:
            rec.deleted = True
            self.deleted_ids.append(rec.id)

    def attach(self):
        for it in self.items:
            it.delete = lambda _it=it: self._delete_rec(_it)
        return self

    def filter(self, **kw):
        self.filter_calls.append(kw)
        if "serial" in kw:
            wanted = {str(s).strip() for s in kw["serial"]}
            return [i for i in self._alive() if str(i.serial or "").strip() in wanted]
        return [i for i in self._alive() if i.device.id == kw.get("device_id")]

    def update(self, payloads):
        payloads = payloads if isinstance(payloads, list) else [payloads]
        self.updated.extend(payloads)
        for p in payloads:
            for i in self._alive():
                if i.id == p.get("id"):
                    for k, v in p.items():
                        if k != "id":
                            if k == "device":
                                i.device = SimpleNamespace(id=v)
                            else:
                                setattr(i, k, v)
        return True

    def create(self, payloads):
        payloads = payloads if isinstance(payloads, list) else [payloads]
        self.created.extend(payloads)
        for p in payloads:
            self._next += 1
            rec = Rec(self._next, p.get("serial"), p.get("device"), name=p.get("name", "Item"))
            self.items.append(rec)
            rec.delete = lambda _it=rec: self._delete_rec(_it)
        return True

    def delete(self, payloads):
        ids = {p["id"] if isinstance(p, dict) else p for p in payloads}
        for it in self._alive():
            if it.id in ids:
                self._delete_rec(it)
        return True


def _setup(monkeypatch, ep, warehouse_id=99):
    monkeypatch.setattr(nbx, "get_netbox", lambda: SimpleNamespace(
        dcim=SimpleNamespace(inventory_items=ep)))
    monkeypatch.setattr(nbx, "get_or_create_manufacturer", lambda name: 5)
    monkeypatch.setattr(nbx, "_get_or_create_warehouse_device", lambda api: warehouse_id)


def _item(serial, name="Item"):
    return {"name": name, "manufacturer": "HPE", "part_number": "PN",
            "serial": serial, "description": "", "role": 4}


def test_duplicate_serials_use_one_bulk_serial_query(monkeypatch):
    items = [
        Rec(1, "A", 7),
        Rec(2, "B", 7, "2026-01-01"),
        Rec(3, "B", 7, "2026-02-01"),   # newer same-device duplicate wins
        Rec(4, "C", 99),                # stale warehouse copy
        Rec(5, "C", 7),                 # live copy on the scanned device
    ]
    ep = InvEP(items).attach()
    _setup(monkeypatch, ep)
    nbx.sync_inventory(7, {"A": _item("A"), "B": _item("B"), "C": _item("C")},
                       live_device_ids={7})

    serial_filters = [c for c in ep.filter_calls if set(c) == {"serial"}]
    assert len(serial_filters) == 1
    assert {"A", "B", "C"} <= set(serial_filters[0]["serial"])
    # same-device duplicate B: the newer record survives, the older is deleted
    assert 2 in ep.deleted_ids and 3 not in ep.deleted_ids
    # warehouse duplicate of C is gone, live copy untouched
    assert 4 in ep.deleted_ids and 5 not in ep.deleted_ids
    # A updated in place, nothing created
    assert {p["id"] for p in ep.updated} == {1, 3, 5}
    assert ep.created == []


def test_active_device_record_is_never_deleted_without_evidence(monkeypatch):
    ep = InvEP([Rec(1, "D", 8937), Rec(2, "D", 11718)]).attach()
    _setup(monkeypatch, ep)
    nbx.sync_inventory(7, {})   # scanned device 7 has no items, sees no serials
    assert ep.deleted_ids == []


def test_serial_moves_from_unscanned_device_to_current(monkeypatch):
    """A disk serial still recorded on an old host (not scanned this run) and
    on the new host being scanned must not stay duplicated; the stale record is
    dropped and the live one survives."""
    ep = InvEP([
        Rec(12284, "DISK-SN-0001", 8937, "2026-12-12T00:37:56Z", name="DISK-SN-0001 (1800 GB)"),
        Rec(16702, "DISK-SN-0001", 11718, "2026-12-14T20:46:19Z", name="HDD 1.8TB"),
    ]).attach()
    _setup(monkeypatch, ep)
    # simulate the rescan of the new host (device 11718); old host 8937 is offline
    nbx.sync_inventory(11718, {"DISK-SN-0001": _item("DISK-SN-0001", "HDD 1.8TB")},
                       live_device_ids={11718})
    alive = [i for i in ep.items if not i.deleted]
    assert len(alive) == 1
    assert alive[0].device.id == 11718
    assert alive[0].serial == "DISK-SN-0001"


def test_live_device_duplicate_is_not_reclaimed(monkeypatch):
    """When another *successfully scanned* device reports the same serial,
    leave its record alone (don't ping-pong between two live devices)."""
    ep = InvEP([
        Rec(1, "DUP", 8, "2026-12-14T20:00:00Z"),
    ]).attach()
    _setup(monkeypatch, ep)
    nbx.sync_inventory(7, {"DUP": _item("DUP")}, live_device_ids={7, 8})
    assert ep.deleted_ids == []
    # current device gets its own record; live device 8 keeps theirs
    assert len(ep.created) == 1 and ep.created[0]["device"] == 7
    assert {i.device.id for i in ep._alive()} == {7, 8}


def test_warehouse_duplicate_copy_is_removed_for_live_serial(monkeypatch):
    ep = InvEP([
        Rec(10, "S1", 99, "2026-12-15T01:20:25Z"),
        Rec(11, "S1", 7, "2026-12-14T20:00:00Z"),
    ]).attach()
    _setup(monkeypatch, ep)
    nbx.sync_inventory(7, {"S1": _item("S1")}, live_device_ids={7})
    assert ep.deleted_ids == [10]
    assert [i.id for i in ep._alive()] == [11]


# ── change-log recording ────────────────────────────────────────────────────

def _setup_recording(monkeypatch, ep, warehouse_id=99):
    import netbox_sync.change_log as cl
    rows = []
    cl._WRITER = rows.append
    cl._reset_for_tests()

    class Dev:
        def __init__(self, name):
            self.name = name

    api = SimpleNamespace(dcim=SimpleNamespace(
        inventory_items=ep,
        devices=SimpleNamespace(get=lambda id=None, **kw: Dev(f"host-{id}")),
    ))
    monkeypatch.setattr(nbx, "get_netbox", lambda: api)
    monkeypatch.setattr(nbx, "get_or_create_manufacturer", lambda name: 5)
    monkeypatch.setattr(nbx, "_get_or_create_warehouse_device", lambda api: warehouse_id)
    return cl, rows


def test_inventory_move_is_recorded(monkeypatch):
    old = Rec(1, "S1", 8)
    old.device.name = "host-8"
    ep = InvEP([old]).attach()
    cl, rows = _setup_recording(monkeypatch, ep)
    try:
        nbx.sync_inventory(7, {"S1": _item("S1")}, live_device_ids={7})
    finally:
        cl._WRITER = None
    assert len(rows) == 1
    row = rows[0]
    assert row["category"] == "inventory" and row["action"] == "moved"
    assert row["device"] == "host-7" and row["peer_device"] == "host-8"
    assert row["before"] == "host-8" and row["after"] == "host-7"
    assert "S1" in row["object_desc"]


def test_stale_inventory_move_to_warehouse_is_recorded(monkeypatch):
    cur = Rec(2, "S2", 7)
    cur.device.name = "host-7"
    ep = InvEP([cur]).attach()
    cl, rows = _setup_recording(monkeypatch, ep)
    try:
        nbx.sync_inventory(7, {}, live_device_ids={7})
    finally:
        cl._WRITER = None
    assert len(rows) == 1
    row = rows[0]
    # An item leaving a device for the warehouse is a MOVE, not a removal.
    assert row["category"] == "inventory" and row["action"] == "moved"
    assert row["after"] == "Warehouse-Stock-HQ"
    assert row["peer_device"] == "Warehouse-Stock-HQ"
    assert row["device"] == "host-7"
    assert row["details"].get("to_warehouse") is True


def test_unchanged_inventory_records_nothing(monkeypatch):
    cur = Rec(3, "S3", 7)
    cur.device.name = "host-7"
    ep = InvEP([cur]).attach()
    cl, rows = _setup_recording(monkeypatch, ep)
    try:
        nbx.sync_inventory(7, {"S3": _item("S3")}, live_device_ids={7})
    finally:
        cl._WRITER = None
    assert rows == []


def test_duplicate_deletions_are_not_recorded(monkeypatch):
    """Removing duplicate serial copies is internal housekeeping, not an
    inventory change: it must never appear in the change log."""
    old = Rec(1, "S1", 7, "2026-01-01T00:00:00Z")   # older same-device copy
    new = Rec(2, "S1", 7, "2026-02-01T00:00:00Z")   # freshest copy survives
    wh = Rec(3, "S2", 99)                            # stale warehouse copy
    live = Rec(4, "S2", 7)                           # live copy on scanned device
    for r in (old, new, wh, live):
        r.device.name = "host-7" if r.device.id == 7 else "Warehouse-Stock-HQ"
    ep = InvEP([old, new, wh, live]).attach()
    cl, rows = _setup_recording(monkeypatch, ep)
    try:
        nbx.sync_inventory(7, {"S1": _item("S1"), "S2": _item("S2")},
                           live_device_ids={7})
    finally:
        cl._WRITER = None
    # duplicates were deleted, but nothing is logged
    assert 1 in ep.deleted_ids and 3 in ep.deleted_ids
    assert rows == []
