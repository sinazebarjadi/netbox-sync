"""Operational Tags, JournalEntries, and running-config drift detection.

Records lightweight audit trails on NetBox devices:
  - extras.Tag: `netbox-sync`, `ha-cluster`, `stacked-switch`,
    `config-drifted`, `offline-by-sync` (always preserving manual user tags).
  - Running-config / state SHA-256 stored in `config_sha256` custom field
    with volatile lines (timestamps, counters, encrypted secret salts) stripped.
  - extras.JournalEntry posted only on meaningful state transitions:
    baseline config captured, config drift detected, recovery from offline,
    or offlined by sync.
"""
import hashlib
import json
import re

from netbox_sync.config import log
from netbox_sync.netbox import get_netbox

MANAGED_TAGS = {
    "netbox-sync": ("netbox-sync", "00838f", "Managed by netbox-sync automation"),
    "ha-cluster": ("ha-cluster", "673ab7", "High-Availability cluster member"),
    "stacked-switch": ("stacked-switch", "1e88e5", "Virtual Chassis stack member"),
    "config-drifted": ("config-drifted", "ff9800", "Running configuration changed on last sync"),
    "offline-by-sync": ("offline-by-sync", "e53935", "Marked offline by netbox-sync"),
}

_VOLATILE_LINE_PATTERNS = (
    re.compile(r"^\s*!\s*(Last configuration change|NVRAM config last updated|Time:|Running configuration).*$", re.IGNORECASE),
    re.compile(r"^\s*(Building configuration|Current configuration\s*:).*$", re.IGNORECASE),
    re.compile(r"^\s*ntp\s+clock-period\s+.*$", re.IGNORECASE),
    re.compile(r"^\s*#(conf_file_ver|buildno|config-version)=.*$", re.IGNORECASE),
    re.compile(r"^\s*#\s+[A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d+.*by\s+RouterOS.*$", re.IGNORECASE),
    re.compile(r"^\s*#\s*\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+by\s+RouterOS.*$", re.IGNORECASE),
)

_SECRET_SUB_PATTERNS = (
    (re.compile(r"(set\s+(?:password|psksecret|secret|private-key|key|passwd)\s+ENC\s+)\S+", re.IGNORECASE), r"\1<REDACTED>"),
    (re.compile(r"(\b(?:secret|password|key|pre-shared-key)\s+[5789]\s+)\S+", re.IGNORECASE), r"\1<REDACTED>"),
)

_OPS_CACHE = {}


def reset_ops_caches():
    """Clear per-run Tag cache."""
    _OPS_CACHE.clear()


def sanitize_and_hash_config(payload):
    """Return deterministic 64-char SHA-256 hex digest of config text or structured dict."""
    if payload is None:
        return None
    if isinstance(payload, (dict, list)):
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    else:
        lines = []
        for raw_line in str(payload).splitlines():
            line = raw_line.rstrip()
            if not line.strip():
                continue
            if any(p.match(line) for p in _VOLATILE_LINE_PATTERNS):
                continue
            for pat, repl in _SECRET_SUB_PATTERNS:
                line = pat.sub(repl, line)
            lines.append(line)
        if not lines:
            return None
        canonical = "\n".join(lines)
    return hashlib.sha256(canonical.encode("utf-8", errors="replace")).hexdigest()


def ensure_tag(api, slug):
    """Get-or-create one managed NetBox Tag; returns {'name': ..., 'slug': ...} or None."""
    spec = MANAGED_TAGS.get(slug)
    if not spec:
        return None
    tags_ep = getattr(getattr(api, "extras", None), "tags", None)
    if tags_ep is None:
        return None
    cache = _OPS_CACHE.setdefault((id(api), "tags"), {})
    if slug in cache:
        return cache[slug]
    name, color, desc = spec
    rec = tags_ep.get(slug=slug) or tags_ep.get(name=name)
    if not rec:
        rec = tags_ep.create({
            "name": name,
            "slug": slug,
            "color": color,
            "description": desc,
        })
    ref = {"name": getattr(rec, "name", name), "slug": getattr(rec, "slug", slug)}
    cache[slug] = ref
    return ref


def _extract_tag_refs(raw_tags):
    """Normalize existing Tag records/dicts on a NetBox device into (slug_set, refs_list)."""
    refs = []
    slugs = set()
    for t in (raw_tags or ()):
        if isinstance(t, dict):
            slug = str(t.get("slug") or t.get("name") or "").strip().lower()
            name = str(t.get("name") or slug).strip()
        else:
            slug = str(getattr(t, "slug", None) or getattr(t, "name", "") or "").strip().lower()
            name = str(getattr(t, "name", slug) or slug).strip()
        if slug:
            slugs.add(slug)
            refs.append({"name": name, "slug": slug})
    return slugs, refs


def _post_journal(api, dev_id, kind, comments):
    ep = getattr(getattr(api, "extras", None), "journal_entries", None)
    if ep is None or not dev_id or not comments:
        return False
    try:
        ep.create({
            "assigned_object_type": "dcim.device",
            "assigned_object_id": int(dev_id),
            "kind": kind if kind in ("info", "success", "warning", "danger") else "info",
            "comments": str(comments),
        })
        return True
    except Exception as exc:
        log("DEBUG", f"  JournalEntry create skipped for device {dev_id}: {exc}")
        return False


def _status_str(dev):
    val = getattr(dev, "status", None)
    if isinstance(val, dict):
        return str(val.get("value") or val.get("label") or "").lower()
    v = getattr(val, "value", None)
    return str(v if v is not None else (val or "")).lower()


def record_device_ops(
    dev_id,
    *,
    family=None,
    status="active",
    ha_clustered=False,
    stacked=False,
    config_payload=None,
    drift_summary=None,
    previous_status=None,
    api=None,
):
    """Reconcile managed tags, config_sha256 drift check, and event JournalEntries."""
    if not dev_id:
        return {"drifted": False, "baseline": False, "tags_updated": False, "journals": 0}
    api = api or get_netbox()
    extras = getattr(api, "extras", None)
    if extras is None or (
        getattr(extras, "tags", None) is None
        and getattr(extras, "journal_entries", None) is None
        and config_payload is None
    ):
        return {"drifted": False, "baseline": False, "tags_updated": False, "journals": 0}

    dev = api.dcim.devices.get(id=dev_id)
    if dev is None:
        return {"drifted": False, "baseline": False, "tags_updated": False, "journals": 0}

    cf = dict(getattr(dev, "custom_fields", None) or {})
    old_hash = str(cf.get("config_sha256") or "").strip()
    new_hash = sanitize_and_hash_config(config_payload)
    drifted = bool(old_hash and new_hash and new_hash != old_hash)
    baseline = bool((not old_hash) and new_hash)

    prev_stat = str(previous_status or _status_str(dev) or "").lower()
    recovered = (prev_stat == "offline" and str(status).lower() == "active")

    desired_slugs = {"netbox-sync"}
    if ha_clustered:
        desired_slugs.add("ha-cluster")
    if stacked:
        desired_slugs.add("stacked-switch")
    if drifted:
        desired_slugs.add("config-drifted")
    if str(status).lower() == "offline":
        desired_slugs.add("offline-by-sync")

    upd = {"id": dev_id}
    need_upd = False
    if new_hash and new_hash != old_hash:
        cf["config_sha256"] = new_hash
        upd["custom_fields"] = cf
        need_upd = True

    tags_updated = False
    if getattr(extras, "tags", None) is not None:
        cur_slugs, cur_refs = _extract_tag_refs(getattr(dev, "tags", None))
        manual_refs = [r for r in cur_refs if r["slug"] not in MANAGED_TAGS]
        managed_refs = []
        for s in sorted(desired_slugs):
            ref = ensure_tag(api, s)
            if ref:
                managed_refs.append(ref)
        target_slugs = {r["slug"] for r in manual_refs} | {r["slug"] for r in managed_refs}
        if target_slugs != cur_slugs:
            upd["tags"] = manual_refs + managed_refs
            need_upd = True
            tags_updated = True

    if need_upd:
        try:
            api.dcim.devices.update([upd])
        except Exception as exc:
            log("DEBUG", f"  device ops update skipped for {dev_id}: {exc}")
            tags_updated = False

    journals = 0
    label = family or "device"
    if drifted:
        msg = f"Configuration drift detected ({label}): SHA-256 {old_hash[:12]} -> {new_hash[:12]}"
        if drift_summary:
            msg += f" ({drift_summary})"
        if _post_journal(api, dev_id, "warning", msg):
            journals += 1
    elif baseline:
        if _post_journal(api, dev_id, "info", f"Initial configuration baseline captured ({label}): SHA-256 {new_hash[:12]}"):
            journals += 1
    if recovered:
        if _post_journal(api, dev_id, "success", f"Device recovered to active during {label} sync"):
            journals += 1

    return {
        "drifted": drifted,
        "baseline": baseline,
        "tags_updated": tags_updated,
        "journals": journals,
        "config_sha256": new_hash,
    }


def record_device_offlined(dev_id, *, label="Device", api=None):
    """Apply `offline-by-sync` tag and post a warning JournalEntry when offlined."""
    api = api or get_netbox()
    res = record_device_ops(dev_id, family=label, status="offline", api=api)
    _post_journal(api, dev_id, "warning", f"{label} marked offline by netbox-sync after missing consecutive scans")
    return res
