"""Delete chat history older than N days (default 30) to keep NetBox small.

Runs both from Django (NetBox) and from the nightly sync venv, which has no
Django: the latter uses a direct psycopg connection with NetBox's DB config.
Failures are returned, never raised — retention must not break a sync run.
"""
import datetime
import logging
import os

log = logging.getLogger(__name__)

DEFAULT_DAYS = 30

_SQL_MESSAGES = ("DELETE FROM netbox_chat_chatmessage "
                 "WHERE created_at < %s")
_SQL_SESSIONS = (
    "DELETE FROM netbox_chat_chatsession s "
    "WHERE s.updated_at < %s AND NOT EXISTS ("
    "  SELECT 1 FROM netbox_chat_chatmessage m WHERE m.session_id = s.id)")


def cutoff(days=DEFAULT_DAYS, now=None):
    """UTC timestamp before which records are considered expired."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    return now - datetime.timedelta(days=int(days))


def _connect():
    import psycopg

    from netbox_sync.change_log import _db_config

    return psycopg.connect(**_db_config())


def prune_chat_history(days=None, connect=None, now=None):
    """Delete expired messages and empty old sessions.

    Returns {"messages": n, "sessions": n} or {"error": "..."}.
    """
    try:
        days = int(days if days is not None
                   else os.getenv("CHAT_RETENTION_DAYS", DEFAULT_DAYS))
    except (TypeError, ValueError):
        days = DEFAULT_DAYS
    ts = cutoff(days, now=now)
    own = connect is None
    conn = None
    try:
        conn = (connect or _connect)()
        with conn.cursor() as cur:
            cur.execute(_SQL_MESSAGES, (ts,))
            messages = cur.rowcount if cur.rowcount and cur.rowcount > 0 else 0
            cur.execute(_SQL_SESSIONS, (ts,))
            sessions = cur.rowcount if cur.rowcount and cur.rowcount > 0 else 0
        conn.commit()
        return {"messages": messages, "sessions": sessions}
    except Exception as e:
        log.debug(f"chat retention failed: {e}")
        return {"error": str(e)}
    finally:
        if own and conn is not None:
            try:
                conn.close()
            except Exception:
                pass
