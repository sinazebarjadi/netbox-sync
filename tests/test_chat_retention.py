"""Tests for the 30-day chat-history retention task."""
import datetime
import importlib.util
from pathlib import Path

UTC = datetime.timezone.utc


def _load():
    path = Path(__file__).resolve().parents[1] / "netbox_sync" / "chat_retention.py"
    spec = importlib.util.spec_from_file_location("chat_retention_test", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FakeCursor:
    def __init__(self, owner):
        self.owner = owner

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql, params=None):
        self.owner.calls.append((sql, params))
        self.rowcount = self.owner.counts[len(self.owner.calls) - 1]


class FakeConn:
    def __init__(self, counts):
        self.counts = counts
        self.calls = []
        self.committed = False

    def cursor(self):
        return FakeCursor(self)

    def commit(self):
        self.committed = True


def test_cutoff_is_days_before_now():
    r = _load()
    now = datetime.datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
    assert r.cutoff(30, now=now) == datetime.datetime(2026, 11, 16, 12, 0, tzinfo=UTC)


def test_prune_deletes_messages_then_empty_old_sessions():
    r = _load()
    conn = FakeConn(counts=[9, 2])
    out = r.prune_chat_history(30, connect=lambda: conn,
                               now=datetime.datetime(2026, 12, 16, tzinfo=UTC))
    assert out == {"messages": 9, "sessions": 2}
    assert conn.committed is True
    assert "netbox_chat_chatmessage" in conn.calls[0][0]
    assert "netbox_chat_chatsession" in conn.calls[1][0]
    # cutoff is 2026-11-16 for a 30-day window
    assert conn.calls[0][1][0].date() == datetime.date(2026, 11, 16)


def test_prune_returns_error_instead_of_raising():
    r = _load()

    def boom():
        raise RuntimeError("db down")

    out = r.prune_chat_history(30, connect=boom)
    assert "error" in out
