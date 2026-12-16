"""Pure helpers for the change-log page (no Django imports; unit-testable)."""
import csv
import datetime
import io
import json

CATEGORIES = ("inventory", "cable", "ip", "status")
CATEGORY_LABELS = {
    "inventory": "Inventory",
    "cable": "Cable",
    "ip": "IP",
    "status": "Status",
}

CSV_HEADER = ["Time (Tehran)", "Category", "Action", "Device", "Peer",
              "Object", "From", "To", "Details"]


def _parse_date(value):
    try:
        return datetime.datetime.strptime(str(value).strip(), "%Y-%m-%d").date()
    except (TypeError, ValueError):
        return None


def build_filters(params):
    """Translate GET parameters into Django ORM filter kwargs."""
    params = params or {}
    out = {}
    frm = _parse_date(params.get("from"))
    to = _parse_date(params.get("to"))
    if frm:
        out["created_at__date__gte"] = frm
    if to:
        out["created_at__date__lte"] = to
    cat = (params.get("category") or "").strip()
    if cat in CATEGORIES:
        out["category"] = cat
    dev = (params.get("device") or "").strip()
    if dev:
        out["device__icontains"] = dev
    return out


def format_local(dt, to_local=None):
    """Show a timestamp in local time; accepts a converter from the view."""
    if dt is None:
        return ""
    if to_local is not None:
        dt = to_local(dt)
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def csv_rows(records, to_local=None):
    rows = [list(CSV_HEADER)]
    for r in records:
        details = getattr(r, "details", None)
        try:
            details_txt = json.dumps(details, ensure_ascii=False, sort_keys=True) \
                if details else ""
        except (TypeError, ValueError):
            details_txt = str(details or "")
        rows.append([
            format_local(getattr(r, "created_at", None), to_local),
            getattr(r, "category", "") or "",
            getattr(r, "action", "") or "",
            getattr(r, "device", "") or "",
            getattr(r, "peer_device", "") or "",
            getattr(r, "object_desc", "") or "",
            getattr(r, "before", "") or "",
            getattr(r, "after", "") or "",
            details_txt,
        ])
    return rows


def csv_text(records, to_local=None):
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\r\n")
    writer.writerows(csv_rows(records, to_local))
    return "\ufeff" + buf.getvalue()
