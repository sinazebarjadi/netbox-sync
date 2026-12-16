# Change Log (internal tracking) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Record every change the sync detects (inventory moves, cable changes, IP changes, status flips) and show them on one filterable, CSV-exportable NetBox page.

**Architecture:** A Django model `ChangeRecord` inside the existing `netbox_chat` plugin stores the records; a tiny dependency-free recorder in `netbox_sync/change_log.py` writes them into that table through Django ORM (NetBox settings already configured), never raising into the sync. The sync calls the recorder only after it has decided a change happened. The page is a plugin view with GET filters and a CSV export of the same filtered set.

**Tech Stack:** Python 3.12, Django 5 (NetBox 4.5), pynetbox (sync side), pytest.

**Spec:** `docs/superpowers/specs/2026-12-16-change-log-design.md`

## Global Constraints
- Records are stored UTC and displayed in `settings.TIME_ZONE` (`Asia/Tehran`).
- Recorder failures are logged and swallowed; sync results must not change.
- No change is recorded twice for one run (recorder keys on run id + content).
- Only our own (`netbox-sync`) paths are recorded; manual cables/edits are not.
- The plugin page requires login (`login_required`).
- Never delete or alter existing NetBox records as part of this feature.
- CSV export must carry UTF-8 BOM and `;`-free comma CSV so Excel opens Persian correctly.

## Review Focus
- A sync host without the plugin installed must still complete (recorder no-ops).
- A run that detects nothing must write zero rows.
- A moved disk must be recorded once, naming both hosts, not as delete+create.
- Duplicate runs (same data) must not duplicate the page.
- CSV of a filtered view must contain exactly the filtered rows, not the full table.

---

### Task 1: Recorder core (`netbox_sync/change_log.py`)

**Files:**
- Create: `netbox_sync/change_log.py`
- Test: `tests/test_change_log.py`

**Interfaces:**
- Produces:
  - `start_run() -> str` — returns a run id (uuid4 hex, 12 chars) and stores it for the process.
  - `record(category, action, device, *, device_id=None, peer_device=None, object_desc="", before="", after="", details=None, source="netbox-sync")` — one call per detected change; keyword-only after `device`.
  - `current_run_id() -> str`
  - `flush()` — no-op hook for tests/future batching.
  - `_reset_for_tests()` — clears the in-process run id.
  - module level `_WRITER` — callable used to persist (`None` means no plugin available → records are only logged at DEBUG).

- [ ] **Step 1: Write the failing tests**

```python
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
    cl.record("inventory", "moved", "host-a", device_id=1, peer_device="host-b",
              object_desc="HDD 1.8TB serial=DISK-1", before="host-a", after="host-b",
              details={"item_id": 42})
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
    cl.record("cable", "created", "dev")
    assert True   # reaching here means the exception was swallowed


def test_no_writer_is_a_noop():
    cl._WRITER = None
    cl.record("ip", "changed", "dev")   # must not raise


def test_record_truncates_long_text():
    rows = []
    cl._WRITER = rows.append
    cl.record("cable", "created", "d" * 300, object_desc="x" * 400,
              before="y" * 400, after="z" * 400, peer_device="p" * 300)
    row = rows[0]
    assert len(row["device"]) == 128 and len(row["object_desc"]) == 255
    assert len(row["before"]) == 255 and len(row["after"]) == 255
    assert len(row["peer_device"]) == 128
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/test_change_log.py -v`
Expected: FAIL — `ModuleNotFoundError: netbox_sync.change_log`

- [ ] **Step 3: Implement `netbox_sync/change_log.py`**

Write the module with: `_WRITER` starting as the lazy default writer
`_default_writer` (imports `django`, calls `django.setup()` once under a lock,
imports `netbox_chat.models.ChangeRecord`, `objects.create(**row)`; on
`ImportError`/`OperationalError` sets `_WRITER=None` and logs once);
`_RUN_ID = None`; `start_run()` → `uuid4().hex[:12]`; `current_run_id()`
(auto-starting if unset); `record(...)` building the row with the truncation
limits above and wrapping the writer call in `try/except` + `log("DEBUG")`;
`flush()` returning None; `_reset_for_tests()` setting `_RUN_ID = None` (and
leaving `_WRITER` alone).

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/test_change_log.py -v`
Expected: PASS (5 passed)

- [ ] **Step 5: Commit**

```bash
git add netbox_sync/change_log.py tests/test_change_log.py
git commit -m "feat(change-log): recorder core with safe writer and run ids"
```

---

### Task 2: `ChangeRecord` model + migration + writer glue

**Files:**
- Modify: `netbox_chat/models.py` (append `ChangeRecord`)
- Create: `netbox_chat/migrations/0005_changerecord.py`
- Test: `tests/test_change_log.py` (add DB-free row→dict/writer wiring test)

**Interfaces:**
- Consumes: `_WRITER` protocol from Task 1 (`writer(row: dict)`).
- Produces: `ChangeRecord` fields `created_at, category, action, device, device_id, peer_device, object_desc, before, after, details, run_id, source` and `Meta.ordering = ['-created_at', '-id']`, plus `CATEGORIES` (list of slugs: `inventory, cable, ip, status`) and `ACTIONS` (list: `moved, added, removed, created, changed, online, offline, synced`). Also `indexes` on `created_at`, `category`, `device`, `run_id`.
- Produces: `netbox_sync.change_log.allow(host)` — returns True only when the NetBox settings module is importable and the table exists (checked lazily, cached); used by sync to skip cheaply.

- [ ] **Step 1: Write the failing test**

```python
def test_record_writer_skips_unknown_category():
    rows = []
    cl._WRITER = rows.append
    cl.record("bogus", "moved", "dev")
    assert rows == []          # validated against CATEGORIES before write
```

(`cl.record` validates `category in CATEGORIES` and `action in ACTIONS`; the
allowed values live in `change_log` as constants mirroring the model.)

- [ ] **Step 2: Run it and watch it fail** — `pytest tests/test_change_log.py -k unknown_category -v` → FAIL (row written).

- [ ] **Step 3: Add constants + validation to `change_log.py`, and create the model + migration**

Validation goes before the writer call. Model mirrors the design table;
`device_id` is a plain `IntegerField(db_index=True, null=True)` (not a FK: the
device may be deleted later and the history must survive).

- [ ] **Step 4: Run full tests**

Run: `pytest tests/ -q`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add netbox_chat/models.py netbox_chat/migrations/0005_changerecord.py netbox_sync/change_log.py tests/test_change_log.py
git commit -m "feat(change-log): ChangeRecord model, migration and category validation"
```

---

### Task 3: Record inventory moves and warehouse movements

**Files:**
- Modify: `netbox_sync/netbox.py` (`sync_inventory`)
- Test: `tests/test_inventory_dedupe_sync.py` (assert recorder called)

**Interfaces:**
- Consumes: `change_log.record`, `change_log.start_run` (Task 1).
- Produces: nothing new for later tasks.

Where in `sync_inventory`: after `moves[keep.id] = payload` is decided and the
`_move_inventory_items` call succeeds, record one row per moved id:
category `inventory`, action `moved` (when moving to another device) or
`removed` (to the warehouse), `device` = the destination device name, `before`
= source device name, `object_desc` = `f"{name} serial={serial}"`.

For the same-device duplicate cleanup record action `removed` with
`before == after == device name` and `details={"reason": "duplicate"}`.

- [ ] **Step 1: Write the failing test** — extend the `InvEP` fake with a
  capture list and assert one row per move with `category="inventory"`,
  `action="moved"`, correct `before`/`after`, by monkeypatching
  `change_log._WRITER` to append.
- [ ] **Step 2: Run it (fails — nothing recorded).**
- [ ] **Step 3: Add the guarded calls** (`try/except` around the recorder block).
- [ ] **Step 4: Run `pytest tests/test_inventory_dedupe_sync.py -v` → PASS.**
- [ ] **Step 5: Commit** — `feat(change-log): record inventory moves between devices`.

---

### Task 4: Record cable create/move in every cabling path

**Files:**
- Modify: `netbox_sync/collectors/cisco.py` (`sync_camera_cable`, `sync_device_cable`)
- Modify: `netbox_sync/host_cabling.py` (`_reconcile_cable`)
- Test: `tests/test_change_log.py` (unit) + existing cabling tests still pass

**Interfaces:**
- Consumes: `change_log.record`.
- Produces: `_reconcile_cable` gains keyword arg `log_change=True`; all existing
  callers keep working unchanged.

Rules: create → action `created`; a move (endpoints changed) → `moved`;
`before` = previous label, `after` = new label; `device` = the host/end device
name, `peer_device` = switch name; `object_desc` = `"iface <-> switch port"`.

- [ ] **Step 1: Write failing tests** — fake API capturing created/updated
  cables; assert one recorder row per create and per move, and none when the
  cable was already correct (idempotent re-run).
- [ ] **Step 2: Run (fails).**
- [ ] **Step 3: Implement the guarded recorder calls in the three functions.**
- [ ] **Step 4: Run cabling + new tests → PASS.**
- [ ] **Step 5: Commit** — `feat(change-log): record cable creation and moves`.

---

### Task 5: Record mgmt IP changes and status flips

**Files:**
- Modify: `netbox_sync/netbox.py` (`ensure_primary_ip`, `_mark_offline`, `_check_offline`)
- Test: `tests/test_change_log.py`

Rules: IP set/changed → category `ip`, action `changed`, `before` = old
primary IP (or empty), `after` = new; status flip via `_mark_offline` →
category `status`, action `offline`; `_check_offline` reset path records
`online` only when the device was previously missing (miss count > 0).

- [ ] **Step 1: failing test** (recorder capture around `_mark_offline` with a fake API).
- [ ] **Step 2: run (fails).**
- [ ] **Step 3: implement guarded `record` calls.**
- [ ] **Step 4: run `pytest tests/ -q` → PASS.**
- [ ] **Step 5: Commit** — `feat(change-log): record mgmt IP changes and status flips`.

---

### Task 6: The page + filters + CSV export

**Files:**
- Create: `netbox_chat/changelog.py` (query builder + CSV rendering, pure functions)
- Create: `netbox_chat/templates/netbox_chat/changelog.html`
- Modify: `netbox_chat/views.py` (add `changelog`, `changelog_export`)
- Modify: `netbox_chat/urls.py`, `netbox_chat/navigation.py`
- Test: `tests/test_change_log_filters.py`

**Interfaces:**
- Consumes: `ChangeRecord` (Task 2).
- Produces:
  - `build_filters(params: dict) -> dict` — only non-empty filters; keys
    `created_at__date__gte/__lte`, `category`, `device__icontains`, `q` is
    expanded by `search_qs(qs, q)`.
  - `filter_records(qs, params) -> QuerySet`
  - `csv_rows(records) -> list[list[str]]` — header + rows, timestamps
    localized with `timezone.localtime`, Persian-safe.
  - `csv_text(records) -> str` — `\ufeff` BOM + `\r\n` lines.
  - Toasts: page shows count and active filters.

Page layout: header `Change Log` + "Export CSV" button (preserves query
string); filter bar (from/to date, category select, device text, search text,
Apply/Reset); table columns `زمان (تهران) | دسته | تغییر | تجهیز | آیتم |
قبل → بعد | جزئیات`; rows link device to its NetBox page when `device_id`
resolves; pagination 50.

- [ ] **Step 1: Write failing tests** for `build_filters`, `csv_rows`,
  `csv_text` (BOM + CRLF), and `filter_records` with a list-backed fake QuerySet.
- [ ] **Step 2: Run (fails).**
- [ ] **Step 3: Implement `changelog.py` helpers, views, template, urls and nav item.**
- [ ] **Step 4: Run `pytest tests/test_change_log_filters.py -q` → PASS.**
- [ ] **Step 5: Commit** — `feat(change-log): filterable page with CSV export`.

---

### Task 7: Deploy + live verification

**Files:** none (operational)

- [ ] **Step 1:** deploy `netbox_sync/change_log.py`, `netbox_sync/netbox.py`,
  `netbox_sync/collectors/cisco.py`, `netbox_sync/host_cabling.py`,
  `netbox_chat/` (models, migration 0005, changelog.py, views, urls, nav,
  template) to prod; run `manage.py migrate netbox_chat`.
- [ ] **Step 2:** restart NetBox; open `plugins/ai-chat/changelog/` and check
  the empty state + filters render.
- [ ] **Step 3:** run one real inventory sync for a server and confirm a row
  appears only if something changed; re-run immediately and confirm no new rows
  (idempotency).
- [ ] **Step 4:** export CSV with a date/device filter and confirm the row count
  matches the filtered page.
- [ ] **Step 5:** commit any deploy fixups; push `main`.
