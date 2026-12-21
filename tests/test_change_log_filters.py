"""Tests for the change-log page helpers (filters and CSV rendering)."""
import datetime
import importlib.util
from pathlib import Path
from types import SimpleNamespace


def _load():
    path = Path(__file__).resolve().parents[1] / "netbox_chat" / "changelog_utils.py"
    spec = importlib.util.spec_from_file_location("chat_changelog_utils_test", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_build_filters_ignores_empty_and_unknown_values():
    c = _load()
    assert c.build_filters({}) == {}
    assert c.build_filters({"device": " ", "category": "nope"}) == {}
    f = c.build_filters({"from": "2026-12-01", "to": "2026-12-31",
                         "category": "cable", "device": "sw"})
    assert f["category"] == "cable"
    assert f["device__icontains"] == "sw"
    assert f["created_at__date__gte"] == datetime.date(2026, 12, 1)
    assert f["created_at__date__lte"] == datetime.date(2026, 12, 31)


def test_build_filters_rejects_bad_dates():
    assert _load().build_filters({"from": "not-a-date"}) == {}


def test_csv_rows_include_header_and_values():
    c = _load()
    rec = SimpleNamespace(
        created_at=datetime.datetime(2026, 12, 16, 5, 0, 0,
                                     tzinfo=datetime.timezone.utc),
        category="inventory", action="moved", device="host-b",
        peer_device="host-a", object_desc="HDD serial=S1",
        before="host-a", after="host-b", details={"item_id": 4})
    rows = c.csv_rows([rec])
    assert rows[0][:3] == ["Time (Tehran)", "Category", "Action"]
    assert rows[1][1] == "inventory" and rows[1][2] == "moved"
    assert "S1" in rows[1][5]
    assert rows[1][-1].startswith("{")


def test_csv_text_has_bom_and_crlf():
    c = _load()
    rec = SimpleNamespace(
        created_at=datetime.datetime(2026, 12, 16, 5, 0, 0,
                                     tzinfo=datetime.timezone.utc),
        category="cable", action="created", device="host",
        peer_device="sw", object_desc="a <-> b", before="", after="x",
        details=None)
    text = c.csv_text([rec])
    assert text.startswith("\ufeff")
    assert "\r\n" in text


def test_filter_params_split_search():
    c = _load()
    filters = c.build_filters({"category": "cable", "q": "disk"})
    assert filters["category"] == "cable"
    assert "q" not in filters
