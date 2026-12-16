"""Change recorder for the sync — writes rows the change-log page shows.

No Django import at module load: the writer is resolved lazily so the sync
works on machines where the NetBox plugin is not installed (records are then
logged at DEBUG and dropped). Every recording failure is swallowed; the sync
must never fail because of history bookkeeping.
"""
import json
import logging
import os
import threading
import uuid

log = logging.getLogger(__name__)

# Kept in sync with netbox_chat.models.ChangeRecord (validated before writing).
CATEGORIES = ("inventory", "cable", "ip", "status")
ACTIONS = ("moved", "added", "removed", "created", "changed", "online",
           "offline", "synced")

MAX_DEVICE = 128
MAX_OBJECT = 255
MAX_VALUE = 255

_RUN_ID = None
_WRITER = None          # None = writer not resolved yet; False = unavailable
_WRITER_LOCK = threading.Lock()
_WRITER_FAILED_LOGGED = False
_ORM_AVAILABLE = None
_DB_CONN = None

_DEFAULT_CONFIG = "/opt/netbox/netbox/netbox/configuration.py"
_COLUMNS = ("created_at, category, action, device, device_id, peer_device, "
            "object_desc, before, after, details, run_id, source")


def _write_orm(row):
    import django
    from django.apps import apps
    if not apps.ready:
        django.setup()
    from netbox_chat.models import ChangeRecord
    ChangeRecord.objects.create(**row)


def _db_config():
    import runpy
    path = os.environ.get("NETBOX_CONFIGURATION", _DEFAULT_CONFIG)
    cfg = runpy.run_path(path)
    db = cfg["DATABASES"]["default"]
    return {
        "dbname": db.get("NAME") or "netbox",
        "user": db.get("USER") or "netbox",
        "password": db.get("PASSWORD") or "",
        "host": db.get("HOST") or "localhost",
        "port": db.get("PORT") or 5432,
    }


def _write_db(row):
    """Direct INSERT fallback for the sync venv (no Django installed)."""
    global _DB_CONN
    import psycopg
    if _DB_CONN is None or getattr(_DB_CONN, "closed", False):
        _DB_CONN = psycopg.connect(**_db_config())
    details = json.dumps(row["details"], ensure_ascii=False) if row["details"] else None
    try:
        with _DB_CONN.cursor() as cur:
            cur.execute(
                f"INSERT INTO netbox_chat_changerecord ({_COLUMNS}) "
                "VALUES (now(), %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s)",
                (row["category"], row["action"], row["device"], row["device_id"],
                 row["peer_device"], row["object_desc"], row["before"],
                 row["after"], details, row["run_id"], row["source"]))
        _DB_CONN.commit()
    except Exception:
        try:
            _DB_CONN.close()
        except Exception:
            pass
        _DB_CONN = None
        raise


def _default_writer(row):
    """Persist one row through Django ORM when available, else direct DB.

    The nightly sync runs in its own venv without Django; NetBox's DB is
    reachable, so the fallback keeps the page populated there too.
    """
    global _WRITER, _WRITER_FAILED_LOGGED, _ORM_AVAILABLE
    with _WRITER_LOCK:
        if _ORM_AVAILABLE is not False:
            try:
                _write_orm(row)
                _ORM_AVAILABLE = True
                _WRITER = _default_writer
                return
            except Exception:
                _ORM_AVAILABLE = False
        try:
            _write_db(row)
            _WRITER = _default_writer
        except Exception as e:
            _WRITER = False
            if not _WRITER_FAILED_LOGGED:
                log.debug(f"change log writer unavailable: {e}")
                _WRITER_FAILED_LOGGED = True


def _writer():
    global _WRITER
    if _WRITER is None:
        _WRITER = _default_writer
    return _WRITER


def _reset_for_tests():
    global _RUN_ID
    _RUN_ID = None


def start_run():
    global _RUN_ID
    _RUN_ID = uuid.uuid4().hex[:12]
    return _RUN_ID


def current_run_id():
    return _RUN_ID or start_run()


def _cut(value, limit):
    s = "" if value is None else str(value)
    return s[:limit]


def record(category, action, device, *, device_id=None, peer_device=None,
           object_desc="", before="", after="", details=None,
           source="netbox-sync"):
    """Record one detected change. Never raises.

    ``run_id`` groups all records produced by one sync run.
    """
    if category not in CATEGORIES or action not in ACTIONS:
        log.debug(f"change log: drop unknown category/action {category}/{action}")
        return None
    row = {
        "category": category,
        "action": action,
        "device": _cut(device, MAX_DEVICE),
        "device_id": device_id if isinstance(device_id, int) else None,
        "peer_device": _cut(peer_device, MAX_DEVICE) or None,
        "object_desc": _cut(object_desc, MAX_OBJECT),
        "before": _cut(before, MAX_VALUE),
        "after": _cut(after, MAX_VALUE),
        "details": details if isinstance(details, dict) else None,
        "run_id": current_run_id(),
        "source": source,
    }
    try:
        _writer()(row)
    except Exception as e:      # writer must never break the sync
        log.debug(f"change log write failed: {e}")
    return row


def flush():
    """Reserved for future batching; current writer is row-at-a-time."""
    return None
