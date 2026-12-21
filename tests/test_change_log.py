import netbox_sync.change_log as cl


def test_start_run_returns_short_id_and_is_stable():
    cl._reset_for_tests()
    rid = cl.start_run()
    assert len(rid) == 12
    assert cl.current_run_id() == rid


def test_record_calls_writer_with_expected_row():
    rows = []
    cl._WRITER = rows.append
    cl._reset_for_tests()
    rid = cl.start_run()
    try:
        cl.record("inventory", "moved", "host-a", device_id=1, peer_device="host-b",
                  object_desc="HDD 1.8TB serial=DISK-1", before="host-a",
                  after="host-b", details={"item_id": 42})
    finally:
        cl._WRITER = None
    assert rows == [{
        "category": "inventory", "action": "moved", "device": "host-a",
        "device_id": 1, "peer_device": "host-b",
        "object_desc": "HDD 1.8TB serial=DISK-1", "before": "host-a",
        "after": "host-b", "details": {"item_id": 42}, "run_id": rid,
        "source": "netbox-sync",
    }]


def test_writer_failure_never_raises():
    def boom(row):
        raise RuntimeError("db down")
    cl._WRITER = boom
    try:
        cl.record("cable", "created", "dev")
    finally:
        cl._WRITER = None
    assert True


def test_no_writer_is_a_noop():
    cl._WRITER = None
    cl.record("ip", "changed", "dev")


def test_record_truncates_long_text():
    rows = []
    cl._WRITER = rows.append
    try:
        cl.record("cable", "created", "d" * 300, object_desc="x" * 400,
                  before="y" * 400, after="z" * 400, peer_device="p" * 300)
    finally:
        cl._WRITER = None
    row = rows[0]
    assert len(row["device"]) == 128 and len(row["object_desc"]) == 255
    assert len(row["before"]) == 255 and len(row["after"]) == 255
    assert len(row["peer_device"]) == 128


def test_unknown_category_or_action_is_dropped():
    rows = []
    cl._WRITER = rows.append
    try:
        cl.record("bogus", "moved", "dev")
        cl.record("cable", "bogus-action", "dev")
    finally:
        cl._WRITER = None
    assert rows == []


def test_writer_gives_up_when_both_paths_fail(monkeypatch):
    def boom(_row):
        raise RuntimeError("unavailable")

    monkeypatch.setattr(cl, "_write_orm", boom)
    monkeypatch.setattr(cl, "_write_db", boom)
    monkeypatch.setattr(cl, "_ORM_AVAILABLE", None)
    monkeypatch.setattr(cl, "_WRITER", cl._default_writer)
    cl._default_writer({"category": "cable"})   # must not raise
    assert cl._WRITER is False
