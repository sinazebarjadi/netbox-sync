"""Change recorder for the sync — writes rows the change-log page shows.

No Django import at module load: the writer is resolved lazily so the sync
works on machines where the NetBox plugin is not installed (records are then
logged at DEBUG and dropped). Every recording failure is swallowed; the sync
must never fail because of history bookkeeping.
"""
import logging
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


def _default_writer(row):
    """Persist one row through Django ORM (NetBox's configured settings)."""
    global _WRITER, _WRITER_FAILED_LOGGED
    with _WRITER_LOCK:
        if _WRITER is False:
            return
        try:
            import django
            try:
                from django.apps import apps
                if not apps.ready:
                    django.setup()
            except Exception:
                django.setup()
            from netbox_chat.models import ChangeRecord
            ChangeRecord.objects.create(**row)
            _WRITER = _default_writer
        except Exception as e:
            # plugin not installed / DB unavailable: stop trying for this process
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
