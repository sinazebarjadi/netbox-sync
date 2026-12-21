# Object-Based Control Center Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace monolithic credentials, collectors, and mappings forms with reusable, independent configuration objects linked to encrypted credential versions and immutable revisions.

**Architecture:** Add catalog database models as the editable source of truth and compile them into the existing synchronizer schema/reformat/activation pipeline. Keep `CredentialStore` envelope encryption and run version pinning. Introduce list/add/edit/rotate/delete controller patterns shared by catalog resources, retaining backwards-compatible URLs and legacy form/service usage.

**Tech Stack:** Python >=3.10, Django/NetBox, pytest, PostgreSQL/SQLite-compatible migrations, native NetBox templates, vanilla CSS and progressive-enhancement JavaScript.

**Spec:** `docs/superpowers/specs/2026-12-06-object-based-control-center.md`

## Global Constraints

- Secret fields are write-only and never rendered; only encrypted credential versions may be persisted.
- Existing revisions, version snapshots, and worker payload semantics must remain valid.
- Every write path is POST + CSRF + superuser; no web process initiates device connections.
- No production connectivity, live synchronization, inventory writes, or production deployment.
- Use the existing isolated worktree and synthetic local tuning stack only.

## Review Focus

- An obsolete revision referencing an older credential version retains a usable clone and run snapshot; tested in Task 2 and Task 4.
- An enabled duplicate collector-type profile, overlapping address, and incompatible API credential are rejected safely; tested in Tasks 1–3.
- Rename, rotation, and deletion of a referenced object must not leave worker resolution broken; tested in Tasks 2 and 4.
- Blank rows, incorrect formset management data, and arbitrary DOM-injected fields are rejected without writing; tested in Task 3.
- Legacy data migration must not lose or replace credential ciphertext, and an already-initialized legacy database must migrate successfully; tested in Task 1 and final acceptance.

### Task 1: Catalog Models and Safe Backfill

**Files:**
- Create `netbox_sync_plugin/catalog_models.py` and `catalog.py`
- Modify `configuration_models.py`, `models.py`, `credentials.py`
- Create `migrations/0003_object_catalogs.py`
- Test `tests/plugin/test_object_catalogs.py`, `test_configuration_migrations.py`

**Interfaces:** `SyncCredential.kind` (`username_password`, `api_token`, `api_key`); `SyncCollectorProfile.credential -> SyncCredential`; `ConfigurationService.save(..., secret_versions: dict[str, str] | None = None)`; `CredentialStore.replace_parts(credential_name, kind, parts, actor)`.

- [ ] Write failing tests for catalog create/edit constraints, protected referenced deletion, address validation, collector credential compatibility, and legacy revision backfill. Assert no credential ciphertext or version UUID is altered.
- [ ] Run `pytest tests/plugin/test_object_catalogs.py -q`; expect missing-model errors.
- [ ] Implement typed catalog models, metadata helpers, and migration. Define `SyncMapping` (`kind`, `name`, `key`, `value`, `secondary_value`, `position`, `enabled`) and `encoded()` on profiles/mappings; use existing `_normalize_valid` through a focused catalog serializer.
- [ ] Extend encrypted credential storage for structured values without changing existing ciphertext handling; migration backfills profiles, mappings, credential kinds and usages from newest-to-oldest revisions.
- [ ] Run focused model/migration tests plus `test_configuration_models.py`; expect PASS.
- [ ] Commit `feat: add configuration object catalogs`.

### Task 2: Catalog Serialization and Revision Compatibility

**Files:** Modify `catalog.py`, `configuration.py`, `config_schema.py` only if required, `models.py`; tests `test_object_catalogs.py`, `test_configuration.py`, `test_runtime_configuration.py`.

**Interfaces:** `CatalogService.catalog_values(payload: dict | None = None) -> dict`; `CatalogService.candidate_values(...)`; `SyncConfigurationRevision.secret_versions` JSON mapping of legacy logical secret name to credential-version UUID (read-only after save); `CatalogService.save_revision(actor, base_revision=None, payload=None)`.

- [ ] Write failing tests that two collectors merge ranges into a legacy payload, delete preserves credential references, mapping objects serialize round-trip, and two runs pin different rotated credential versions.
- [ ] Run focused tests; expect missing service/field errors.
- [ ] Implement compilation and projection methods. Save a complete existing canonical candidate through `ConfigurationService`, preserving scheduling/activation semantics. Record immutable per-secret version refs and resolve those exactly for runs, using legacy version snapshots when object metadata is absent.
- [ ] Record per-revision `catalog_payload` sufficient for cloning older catalogs without including usernames, plaintext, ciphertext, or usernames in rendered values.
- [ ] Run all configuration and runtime tests; expect PASS.
- [ ] Commit `feat: compile object catalogs into immutable revisions`.

### Task 3: Reusable Object Forms and Controllers

**Files:** Create `catalog_forms.py`, `catalog_views.py`, `templates/netbox_sync_plugin/catalog_list.html`, `catalog_object_form.html`, `credential_form.html`, and small form row includes. Modify `forms.py`, `urls.py`, `configuration_views.py`.

**Interfaces:** list `credentials`, `collectors`, `mappings`; edit `credential_add`, `credential_edit`, `credential_rotate`, `credential_delete`, `collector_add`, `collector_edit`, `collector_delete`, `mapping_add`, `mapping_edit`, `mapping_delete`; `CatalogController` owns common confirmation and revision-save redirects.

- [ ] Write failing tests for collector credential filtering, multi-address rows, typed mapping forms, secret blank retention, explicit rotation confirmation, protected deletion, invalid management forms, and all CRUD POST requests with CSRF/authorization.
- [ ] Run `pytest tests/plugin/test_object_catalog_views.py -q`; expect failures because routes and forms do not exist.
- [ ] Implement Django forms and a single table-backed addresses formset; use individual mapping fields rather than serialized input. Controller transactions update catalog rows then create revisions, with clear list-of-errors handling and no network access.
- [ ] Confirm CSS/table/form markup identifies each object, used-by metadata, edit/rotate/delete actions, and no secret values or usernames in responses.
- [ ] Run object view tests plus old configuration-view tests; expect PASS.
- [ ] Commit `feat: manage reusable configuration objects`.

### Task 4: Compact General Settings, Mapping Navigation, and Documentation

**Files:** Modify `configuration_forms.py`, `configuration_form.html`, `control-center.css`, `control-center.js`, `navigation.py`, `docs/netbox-sync-plugin.md`; test `test_configuration_forms.py`, `test_object_catalog_views.py`.

- [ ] Write failing assertions for the four General Settings sections, object navigation, typed mapping sublists, responsive two-column edit layout, no JavaScript/fetch requirement for basic edits, and documentation of migration/revision semantics.
- [ ] Run the focused presentation tests; expect FAIL.
- [ ] Implement accessible responsive cards/tables using existing design tokens and native NetBox shell. Preserve no-JS operation and reduced-motion/focus-visible support.
- [ ] Run configuration form and catalog view tests; expect PASS.
- [ ] Commit `feat: simplify sync configuration presentation`.

### Task 5: Regression, Review, and Disposable Functional Refresh

**Files:** Update only docs/tests if gaps are found. Rebuild ignored `dist/` artifacts; do not commit credentials/runtime state.

- [ ] Run full local `pytest -q`; expect the baseline 729-pass suite plus new tests, with only the opt-in live MCP skip.
- [ ] Run `python -m build`, Django system check, `makemigrations --check --dry-run`, and a secret scan of affected templates/templates source.
- [ ] Produce an independent whole-branch review; resolve confirmed critical/important findings through new failing tests.
- [ ] Start a fresh disposable object-catalog tuning project on `127.0.0.1` using the built wheel and synthetic fixtures only. Apply the real `0001`→`0003` migration path, bootstrap, collect static assets, and verify object lists/forms/credential links/worker health via text/DOM HTTP checks.
- [ ] Confirm scheduling remains disabled and no sync/job/probe was dispatched. Leave the tuning stack and its generated credentials ready for user review; no push or merge without explicit confirmation.
