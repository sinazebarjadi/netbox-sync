# Change Log Page (internal tracking) — Design

> Sanitized: no real hostnames/IPs/serials in this document.

## Intent
A single page in NetBox that shows what changed across the automated estate and
when: inventory items moved between devices, cables created/moved/removed,
management IP changes and device status flips (online/offline). It is for
internal follow-up and must be filterable and exportable to CSV.

## Why not NetBox's own changelog
NetBox 4.5 (prod) no longer ships the `changelog` app (`CHANGELOG_ENABLED`,
`ChangeLog` model all gone) and `JournalEntry` has no rows for devices or
interfaces. We must record the changes ourselves at the moment the sync
detects them.

## Goals
- Record each detected change with: timestamp (displayed in Asia/Tehran),
  category, affected device(s), from → to, and a human-readable detail.
- One page listing records newest-first with filters: date range, category,
  device (substring), text search.
- CSV export of the filtered set.
- Recording never breaks a sync run (any failure is logged, not raised).
- Idempotent per run: a re-run that detects no change records nothing.

## Non-goals / anti-goals
- Not a full NetBox audit trail (no per-field diff of every model).
- No retention policy in this iteration (volume is small, ~ thousands/year).
- No writing into NetBox JournalEntry (different model, no global filtering).
- No changes to sync reconciliation behaviour itself.

## Approach (chosen by the user)
New module in this repo: `netbox_sync/change_log.py` with a tiny SQLAlchemy-free
recorder that talks to the same NetBox database the sync already targets through
a Django model owned by the existing `netbox_chat` plugin
(`netbox_chat.models.ChangeRecord`). The recorder is imported lazily and is a no-op
when the model is unavailable (sync keeps working on a host without the plugin).

Recording points (each already knows the before/after):
1. `sync_inventory` — inventory item moved from one device to another,
   restored from the warehouse, or removed to the warehouse.
2. `_run_attachment_cabling_pass` / `sync_camera_cable` /
   `sync_host_ethernet` / `sync_ilo_cabling` — new cable, cable moved.
3. `ensure_primary_ip` — management IP changed.
4. Existing offline markers (`mark_*_offline`, `_check_offline`) — status flip.

## The record
| Field | Type | Notes |
|---|---|---|
| `created_at` | DateTimeField | server-side auto_now_add (UTC storage) |
| `category` | CharField(32) | `inventory`, `cable`, `ip`, `status` |
| `action` | CharField(32) | `moved`, `added`, `removed`, `created`, `deleted`, `changed`, `online`, `offline` |
| `device` | CharField(128) | primary affected device name |
| `device_id` | IntegerField(null) | for linking when the device exists |
| `peer_device` | CharField(128) | second affected device (move target / cable peer) |
| `object_desc` | CharField(255) | the thing that changed (serial + name, cable ends, IP) |
| `before` | CharField(255) | previous value / location |
| `after` | CharField(255) | new value / location |
| `details` | JSONField | extra structured data (IDs, VLANs, MAC…, run id) |
| `run_id` | CharField(40) | groups records of one sync run |

Shown in the UI: local time (Tehran), category badge, action, device(+link),
object, before → after, details JSON (collapsible).

## Page
Route: `plugins/ai-chat/changelog/` (plugin URL namespace), template
`netbox_chat/changelog.html` extending `base/layout.html`, gated by
`login_required` (LOGIN_REQUIRED = True in prod settings).
Filters via GET: `from`, `to` (dates), `category`, `device` (icontains),
`q` (search in object_desc/before/after/peer_device/details), `page`.
Pagination 50 rows. "Export CSV" link keeps the same query params and hits
`plugins/ai-chat/changelog/export/` returning `text/csv` with a BOM
(Excel-friendly) and localized timestamps.

## Testing
`tests/test_change_log.py`: pure helpers (row building, filter→queryset dict,
CSV row rendering, local-time formatting) tested without Django. Recording calls
in sync are guarded and covered by an existing-style fake (no DB).
