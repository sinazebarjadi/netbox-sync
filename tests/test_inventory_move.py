"""Unit tests for the bulk move helper used by sync_inventory.

NetBox bulk PATCH cannot change `device`, so a move is create-on-target (fresh
id, same serial) followed by delete of the old record: a failure in the create
half leaves the original untouched (no data loss).
"""
from types import SimpleNamespace

import netbox_sync.netbox as nbx


class EP:
    def __init__(self, fail_create=False):
        self.calls = []
        self.created_payloads = []
        self.deleted_payloads = []
        self.fail_create = fail_create

    def create(self, payloads):
        if self.fail_create:
            raise RuntimeError("boom")
        self.calls.append(("create", len(payloads)))
        self.created_payloads.extend(payloads)
        return True

    def delete(self, payloads):
        self.calls.append(("delete", len(payloads)))
        self.deleted_payloads.extend(payloads)
        return True


def _api(ep):
    return SimpleNamespace(dcim=SimpleNamespace(inventory_items=ep))


def _assignments(n=2):
    return {100 + i: {"id": 100 + i, "device": 5 + i, "name": "Item",
                      "manufacturer": 3, "part_id": "P", "serial": f"S{i}",
                      "description": ""} for i in range(n)}


def test_move_items_creates_then_deletes_without_reusing_id():
    ep = EP()
    a = _assignments(2)
    assert nbx._move_inventory_items(_api(ep), [100, 101], a) is True
    assert [c[0] for c in ep.calls] == ["create", "delete"]
    assert sorted(p["serial"] for p in ep.created_payloads) == ["S0", "S1"]
    assert sorted(p["device"] for p in ep.created_payloads) == [5, 6]
    # ids are NetBox-generated, never sent in the create payload
    assert all("id" not in p for p in ep.created_payloads)
    assert sorted(p["id"] for p in ep.deleted_payloads) == [100, 101]


def test_move_items_batches_create_then_delete_per_chunk():
    ep = EP()
    a = _assignments(1500)
    assert nbx._move_inventory_items(_api(ep), list(a), a) is True
    assert ep.calls == [("create", 1000), ("delete", 1000),
                        ("create", 500), ("delete", 500)]
    assert len(ep.created_payloads) == 1500


def test_move_items_create_failure_keeps_old_records():
    ep = EP(fail_create=True)
    a = _assignments(2)
    assert nbx._move_inventory_items(_api(ep), [100, 101], a) is False
    assert ep.deleted_payloads == []      # nothing deleted if create failed
