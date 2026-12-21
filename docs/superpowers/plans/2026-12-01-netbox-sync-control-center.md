# NetBox Sync Native Control Center Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add fully native NetBox plugin configuration, encrypted credential management, worker-executed synchronization controls, connection tests, and immutable redacted history without changing the existing reconciliation engine.

**Architecture:** A declarative schema bridges typed Django forms to existing environment-based synchronization settings. Immutable public revisions and separately encrypted credential versions feed selected worker snapshots; the fresh subprocess still uses the existing engine. Focused plugin views/templates extend `base/layout.html` and never create another application shell.

**Tech Stack:** Python 3.10+, Django 5.2-compatible plugin code, NetBox Community 4.5.1, PostgreSQL/Redis/RQ, `pynetbox`, `cryptography` Fernet, pytest, existing disposable Docker acceptance harness.

**Spec:** `docs/superpowers/specs/2026-12-01-netbox-sync-control-center-design.md`

## Global Constraints

- All product functionality belongs in `netbox_sync_plugin`, extends NetBox `base/layout.html`, and uses `/plugins/netbox-sync/`; no SPA, independent frontend shell, or new web service.
- Do not modify NetBox core, replace `pynetbox` reconciliation with ORM writes, or alter identity/adoption/HA/offline/collision/inventory/cabling semantics.
- Preserve main `run_sync()` before AssetExplorer and existing CLI/MCP behavior. MCP stays GET-only with a separate token the control center never manages.
- Never expose plaintext/ciphertext secrets, keys, authorization headers, secret-bearing errors, or credential values in responses, history, logs, artifacts, docs, tests, or package builds.
- Generate independent runtime synthetic test/key values within test fixtures; never log them, store them in committed files, or put generated secret values in committed test assertions/output artifacts. Non-equality/redacted-status assertions are sufficient alongside the existing credential-absence test contract.
- Configuration/history/test/import URLs require an authenticated superuser. Operations view/run and the new `cancel_syncrun` permission are independent.
- No web-request discovery, vendor connection attempts, inline recurring schedule reconciliation, or `.env` generation.
- Production connectivity/deployment remains prohibited. Each task's commit step needs explicit user approval before it is run; planning does not authorize those future commits.

## Review Focus

1. Cryptography/backend exceptions can echo submitted secrets: persistence/import must publish only constant sanitized messages, never raw exception text. (`test_credentials_error_paths_reject_secret_echo`, Task 2.)
2. Changed operator intent mid-save, concurrent credential replacement, and queue failures: candidate state must be validated/committed atomically and worker-selected snapshots must remain deterministic. (`test_save_rejects_stale_base_revision`, Task 3; `test_worker_pins_versions_when_replaced`, Task 6.)
3. Special characters, empty maps/ranges, whitespace, booleans, integer bounds, inherited FortiWeb credentials, and missing values: translation must be lossless without accidentally enabling collectors. (`test_schema_round_trip_and_boundaries`, Task 1; `test_environment_translation_legacy_equivalence`, Task 6.)
4. Direct URLs are not protected by hiding menu links: every read, import, apply, test, and cancel action requires explicit method/CSRF/permission checks. (`test_native_urls_require_superuser_and_method`, Task 5; `test_cancel_permission_and_confirmation`, Task 10.)
5. Native NetBox behavior differs from isolated Django stubs: real migrations, recurring jobs, queue dispatch, HTML shell, security policy pages, and worker cleanup must be accepted in the disposable NetBox 4.5.1 stack. (`test_control_center_acceptance_assets_exist`, Task 12.)

## File Map

- `netbox_sync_plugin/config_schema.py`: complete typed public/secret setting registry, normalization, validation, defaults, category forms metadata, legacy environment parsing and redaction helpers.
- `netbox_sync_plugin/models.py`, `configuration_models.py`, migration `0002`: existing run/state plus revisions, credentials/versions, activations, tests, events, cancellation and new permissions.
- `netbox_sync_plugin/credentials.py`: Fernet key loading, encryption/decryption, constant sanitized errors, immutable version replacement, rotation service.
- `netbox_sync_plugin/configuration.py`: revision diff/save/import services, activation state, selected runtime resolver, redaction sanitizer.
- `netbox_sync_plugin/forms.py` and `configuration_forms.py`: page form facades, repeated mapping rows and collector fieldsets, write-only credential fields.
- `netbox_sync_plugin/views.py`, `configuration_views.py`, `tests_views.py`, `cancellation_views.py`: Operations view preserving current tests; superuser configuration, tests, and cancellation boundaries.
- `netbox_sync_plugin/templates/netbox_sync_plugin/{configuration_form,collectors,credentials,connection_tests,configuration_history,configuration_confirm}.html` and `static/netbox_sync_plugin/control-center.{css,js}`: native NetBox pages only.
- `netbox_sync_plugin/services.py`, `jobs.py`, `testing.py`: selected-snapshot enqueue, worker activation, serializer-only connection checks, cancellation callback.
- `netbox_sync/worker.py`: optional child environment/sanitizer/cancellation support with unchanged legacy defaults.
- `tests/plugin/`: tests grouped by same interface boundaries; `acceptance/checks/control_center.py`, `control_center_visual.py`: disposable only.

---

### Task 1: Complete typed configuration schema

**Files:**
- Create `netbox_sync_plugin/config_schema.py`
- Create `tests/plugin/test_config_schema.py`

**Interfaces:**
- Produces immutable `SettingSpec` records via `SCHEMA_VERSION=1`, `SETTING_SPECS`, `PUBLIC_SPECS`, `SECRET_SPECS`, `FAMILY_SPECS`; `normalize(values: Mapping) -> dict`, `validate(values: Mapping, configured_secrets: Collection[str]) -> dict[str,list[str]]`, `from_environment(environ: Mapping) -> dict`, `to_environment(values: Mapping, secrets: Mapping) -> tuple[dict[str,str],set[str]]`, and `redacted(values: Mapping) -> dict`.
- `values` uses public values keyed by existing variable names; `credentials` contains `{name:{configured:bool}}`, never a version ciphertext or plaintext. Setting types are bool/int/port/CIDR-list/string/map/JSON/URL/secret.
- Defaults for three base ranges preserve the legacy default values; every optional range defaults to `[]`. Public-only tuples/maps preserve their existing Python defaults; `FORTIWEB_USER/PASS` absence falls back to FortiGate in translation.

- [ ] **Step 1: Write failing schema completeness and boundary tests.** `test_registry_covers_runtime_variables` checks the actual `netbox_sync.config` settings including `SWITCH_STRICT_HOST_KEY` (discovered during planning), AE, every family and every schedule/retention/plugin field; `test_schema_round_trip_and_boundaries` checks CIDR syntax, 1–65535 ports, positive bounded worker/rate/retention values, invalid map rows, URL credentials/fragments, JSON types, log levels, bool normalization, and every registry key round-tripped; `test_runtime_schema_excludes_mcp_and_nvr_disk_controls` checks they are absent.
- [ ] **Step 2: Run `pytest tests/plugin/test_config_schema.py -v`; confirm failure because the module is absent.**
- [ ] **Step 3: Implement the registry with declarative specs and no Django forms/models imports.** Reuse legacy default/map constants where needed without importing collection modules. One parser/serializer per type; validation returns field messages and raises no raw user-value exceptions. Document explicit `None` versus `""` range behavior.
- [ ] **Step 4: Run `pytest tests/plugin/test_config_schema.py tests/plugin/test_execution_integration.py -v`; confirm schema tests pass and existing defaults remain compatible.**
- [ ] **Step 5: Present this focused commit for approval:** `feat: add typed NetBox sync configuration schema`.

### Task 2: Encrypted credential versions and models

**Files:**
- Create `netbox_sync_plugin/credentials.py`
- Create `netbox_sync_plugin/configuration_models.py`
- Modify `netbox_sync_plugin/models.py`, `netbox_sync_plugin/__init__.py`, `tests/plugin/conftest.py`
- Create `tests/plugin/test_credentials.py`, `tests/plugin/test_configuration_models.py`
- Add `cryptography>=42` to `requirements.txt` and `pyproject.toml`
- Migration is generated in this task before forms/runtime consume the models.

**Interfaces:**
- `CredentialStore.encrypt(name:str,value:str)->SyncCredentialVersion`, `decrypt(version:SyncCredentialVersion)->str`, `replace(name:str,value:str,actor)->SyncCredentialVersion`, `rotate()->int`.
- server-owned `NETBOX_SYNC_ENCRYPTION_KEYS` encodes the active JSON key mapping and `NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY` names the active key; keys are URL-safe base64 32-byte Fernet keys. The dev test fixture constructs independent synthetic values at runtime.
- `SyncConfigurationRevision(uuid,number,schema_version,payload,credential_versions,created_by,source,status,activation_error,pending)`. `SyncCredential(name,current_version)` and immutable `SyncCredentialVersion(uuid,credential,key_id,ciphertext,created_at)`; no reusable plaintext model field. A revision stores only public JSON and an M2M of credential UUIDs plus non-secret names.
- `SyncConfigurationActivation(job,revision,status,response)`, `SyncConfigurationEvent(revision,actor,kind,message)`, `SyncConnectionTest(job,requester,revision,target,status,summary,durations)`, `SyncRun.configuration_revision`, `SyncRun.credential_versions`, cancellation fields and `cancellation_requested_by`.

- [ ] **Step 1: Write `test_credentials_round_trip_rotation_missing_key_and_tamper`** including a missing pre-replacement key error, rotation retaining history, independent synthetic keys, and wrong-key refusal. Write `test_credentials_error_paths_reject_secret_echo` for encryption/decryption/replace/import class exceptions: save/event/summary allow only fixed categories and never submitted strings.
- [ ] **Step 2: Write migration tests showing a legacy `SyncState` and `SyncRun` survive `0002` without resets; model `save()`, `delete()`, queryset bulk-update and bulk-delete cannot edit/delete revisions or versions; user deletion sets actor null.**
- [ ] **Step 3: Run both test modules and `pytest tests/plugin/test_models.py -v`; expect import/column failures for new interfaces.**
- [ ] **Step 4: Implement Fernet with authenticated tokens and immutable version rows. Settings parser rejects malformed/multi-active keys generically, and no key/ciphertext appears in model `__str__`, repr or error. `replace` rotates current pointer and stores one immutable new version, never mutates plaintext in-place.**
- [ ] **Step 5: Add models and nullable run relationships; `on_delete=PROTECT` retains history. Store only names, non-secret metadata, ciphertext and key ID. Add `cancel_syncrun` permission without changing existing Operations permissions. Use `makemigrations netbox_sync_plugin` with the isolated fixture, review the resulting `0002`, then test `migrate` and `makemigrations --check --dry-run`.**
- [ ] **Step 6: Run `pytest tests/plugin/test_credentials.py tests/plugin/test_configuration_models.py tests/plugin/test_models.py -v`; expect pass. Verify test HTML/model serialization never includes submitted secret.**
- [ ] **Step 7: Present commit for approval:** `feat: store encrypted credentials and immutable sync revisions`.

### Task 3: Revision save, one-time import, activation and diff services

**Files:**
- Create `netbox_sync_plugin/configuration.py`
- Create `tests/plugin/test_configuration.py`, `tests/plugin/test_configuration_import.py`

**Interfaces:**
- `ConfigurationService.current() -> SyncConfigurationRevision|None`: resolves the requested singleton safely with `get_or_create(key="default")`, assigns `current_revision` only from an explicitly active saved revision, and ignores any pending candidate for backward-compatible legacy runtime.
- `ConfigurationService.save(values:Mapping, actor, base_revision:SyncConfigurationRevision|None, source="form") -> SyncConfigurationRevision`, `diff(left,right)->dict`, `retry_activation(revision,actor)->SyncConfigurationActivation`, `activate(revision)->SyncConfigurationRevision`, `environment_import(actor,environ)->SyncConfigurationRevision`, `import_preview(environ)->list[{name,category,configured}]`.
- `save` creates a `pending` revision and `SyncConfigurationActivation` when scheduling changes (including the first managed revision); only after confirmation does that revision become active/current. For a subsequent save with byte-identical effective schedule/public `SyncState` fields, it can activate immediately with its explicit desired-state note because existing scheduling/retention changes take desired effect without an unnecessary recurring-job transaction. Neither path calls queue/network APIs inline.
- `activate` is worker-only and must finish `SyncService.reconcile_schedule()` before setting current; it updates `SyncState` desired scheduling/history fields under the shared scheduling lock and avoids recursive schedule reconciliation for a non-scheduling activation. The advisory lock request must itself be inside the outer database transaction used by `enqueue` and activation or explicitly `atomic=False` when no transaction is active; otherwise a nested atomic savepoint cannot safely order PostgreSQL lock acquisition with RQ on-commit callbacks.

- [ ] **Step 1: Write `test_revision_redacted_diff_and_immutability` asserting public changes only, `test_save_unchanged_payload_returns_current`, `test_save_rejects_stale_base_revision`, `test_initial_save_is_worker_confirmed_not_active`, and `test_schedule_activation_failure_keeps_previous` (no arbitrary system-specific failure fixture).**
- [ ] **Step 2: Write `test_import_preview_and_transaction_never_expose_values` covering empty environment, invalid required credentials, process-environment import in web process only when its deployment provides those variables, confirmed empty maps, and refusal once any revision exists. When web and worker environments differ, instruct the operator to perform the explicit import in the environment that has the intended legacy values, then saves remain managed. Import exception paths use fixed event text.**
- [ ] **Step 3: Run both modules; expect absent-service failure.**
- [ ] **Step 4: Implement atomic saves, optimistic base revision locking, deterministic canonical JSON/diff and event messages by stable variable names. No exception strings derived from submitted values enter event payload. Import reads synchronizer variables only and never imports MCP, encryption, database, Redis or unrelated environment data.**
- [ ] **Step 5: Implement `SyncConfigurationActivation` record/result and separate `jobs.SyncActivationJob`; queue insertion failure marks activation failed rather than eternal pending. No automatic activation at app startup. Keep prior runs' revision pointer unchanged.**
- [ ] **Step 6: Run both new modules and `pytest tests/plugin/test_jobs.py tests/plugin/test_services.py -v`; expect all pass with preserved scheduling defaults.**
- [ ] **Step 7: Present commit for approval:** `feat: version and activate sync configuration`.

### Task 4: Native configuration forms and grouped templates

**Files:**
- Create `netbox_sync_plugin/configuration_forms.py`
- Create `netbox_sync_plugin/forms.py` as a small public facade
- Create `templates/.../configuration_form.html`, `collectors.html`, `credentials.html`
- Create `static/.../control-center.css`, `control-center.js`
- Create `tests/plugin/test_configuration_forms.py`
- `configuration_forms.py` implements the page-specific fieldsets while the facade exposes those classes to views.

**Interfaces:**
- `GeneralSettingsForm`, `CollectorsForm`, `MappingsForm`, `CredentialsForm` expose `candidate_values() -> dict`, `initial_values(revision)->dict` and grouped fieldsets. Submission carries hidden `base_revision_id` UUID.
- Regular public fields use normal typed Django inputs; collector ranges explicitly distinguish disabled empty list and reset-to-default. Mapping form entries use ordered site keyword rows, CIDR/site rows, and power model/positive-watts rows. Secret form inputs use `PasswordInput(render_value=False)` and blank means retain.
- Credential fields are labelled only by logical key/name/category and configuration timestamp; current values never enter widget attributes or contexts.

- [ ] **Step 1: Write `test_forms_initial_values_and_blank_secrets` ensuring no initial secret reaches `str(form)`; `test_mapping_invalid_rows_and_empty_collectors` prove duplicate maps/ports/ranges rejected; `test_secret_character_roundtrip` accepts any supported characters without logging or encoding transforms.**
- [ ] **Step 2: Run `pytest tests/plugin/test_configuration_forms.py -v`; expect absent-form failure.**
- [ ] **Step 3: Build separate forms around Task 1 specs. Do not embed an ignore-unknown-fields escape hatch. Use native accessible labels/help/error text, semantic `fieldset`s, server-handled mapping-row actions, and JS only to add/remove/reorder nonsecret rows.**
- [ ] **Step 4: Templates extend `base/layout.html`, render NetBox-native content/title blocks, CSRF for every POST and display constant applies-not-yet-live wording. No product sidebar/header/rebranding from the discarded mockup.**
- [ ] **Step 5: Create static assets with responsive focus/hover, native NetBox spacing/variables, no external dependencies. `control-center.js` validates only UI presentation and does not carry secret data.**
- [ ] **Step 6: Run form tests plus `pytest tests/plugin/test_views.py tests/test_packaging.py -v`; expect pass and package-data recognizes the new templates/static assets.**
- [ ] **Step 7: Present commit for approval:** `feat: add native sync configuration forms`.

### Task 5: Superuser form views and environment import

**Files:**
- Create `netbox_sync_plugin/configuration_views.py`
- Modify `netbox_sync_plugin/forms.py`, `netbox_sync_plugin/urls.py`, `netbox_sync_plugin/navigation.py`, `netbox_sync_plugin/configuration.py`
- Create `templates/.../configuration_confirm.html`, `configuration_history.html`
- Create `tests/plugin/test_configuration_views.py`, `tests/plugin/test_native_urls.py`

**Interfaces:**
- `GeneralSettingsView`, `CollectorsView`, `MappingsView`, `CredentialsView`, `ImportConfigurationView`, `ConfigurationHistoryView`, `RetryActivationView`, all `FormView`/`View`, not object-edit APIs.
- `ConfigurationService.save` consumes complete merged forms and the immutable hidden base UUID. Every URL `name` uses existing `plugins:netbox_sync_plugin:` namespace; credential POST includes `confirm=yes` and a non-reusable list of submitted write-only variables in the request only.
- Revision clone is a superuser-confirmed POST that calls `save` with source `clone` and creates a new revision, never edit-in-place.

- [ ] **Step 1: Write `test_native_urls_require_superuser_and_method` for every new direct URL and method, including anonymous redirect and authenticated normal-user 403. Verify `superuser` with/without Operations permission sees only intended pages and `view_syncrun` sees only Operations.**
- [ ] **Step 2: Write `test_form_post_invalid_valid_stale` including CSRF with `Client(enforce_csrf_checks=True)`; `test_credentials_post_blank_retains_and_new_value_creates_version`; `test_import_preview_and_post_confirmed` not available after first revision; `test_history_public_diff_and_clone` ensures ciphertext/plaintext excluded.**
- [ ] **Step 3: Run both modules; expected import/reverse failures before implementation.**
- [ ] **Step 4: Implement authenticated-superuser `AccessMixin` dispatch returning anonymous redirect/403 for known users, no API auto-registration. Context contains redacted public revisions, statuses and diffs only. CSRF on all modification/import/clone/retry, no side effects on GET.**
- [ ] **Step 5: Wire Settings/Collectors/Mappings/Credentials/Tests/History menu entries using native `PluginMenuItem`; permission metadata should reflect superuser UI restrictions while the server remains authoritative. Canonical paths match the spec table.**
- [ ] **Step 6: Run `pytest tests/plugin/test_configuration_views.py tests/plugin/test_native_urls.py -v`; expect pass; additionally assert no source/network client call happens in test requests.**
- [ ] **Step 7: Present commit for approval:** `feat: expose native NetBox sync configuration pages`.

### Task 6: Selected configuration enqueue and environment translation

**Files:**
- Modify `netbox_sync_plugin/services.py`, `netbox_sync_plugin/jobs.py`, `netbox_sync_plugin/configuration.py`
- Create `tests/plugin/test_runtime_configuration.py`
- Modify relevant service/job run tests

**Interfaces:**
- `ConfigurationService.selected_for_run(run)->tuple[dict[str,str],Callable[[str],str]]`: selected revision payload plus full secret-sanitizer callback, empty fallback only when no managed revision exists.
- `SyncService.enqueue(..., allow_cancelled:bool=False)` must preserve the default that a cancelled current run still blocks other runs. The existing Run form remains identical when only `run` permission is granted; only a confirmed cancellation-aware run form sets the opt-in flag. Never automatically retry just because a run was cancelled. retains current caller unless Task 10 permits cancellation; creates run with active revision pointer. `SyncActivationJob` Task 3 activation is queued only after apply.
- NetBox `JobRunner.handle` can swallow `JobFailed`; `SyncTestJob` and `SyncActivationJob` explicitly persist terminal failed/unsupported/cancelled state inside `run()` before allowing NetBox to finish its own job lifecycle. The acceptance suite verifies terminal database states, not RQ exit codes alone.
- `SyncService.execute` obtains public environment plus secret values in the worker parent, pins `{logical_name:version_uuid}` in `run.credential_versions` on first execution, and resolves exactly these on retry.

- [ ] **Step 1: Write `test_environment_translation_legacy_equivalence`: subprocess import of `netbox_sync.config` compares each emitted legacy variable value including quoted commas/colons, empty/`None` ranges, JSON, whitespace, booleans and FortiWeb inherited credentials. `test_run_selected_revision_ignores_later_edits_and_worker_environment` checks worker parent `os.environ` unchanged.**
- [ ] **Step 2: Write `test_worker_pins_versions_when_replaced` for first-execution selection and retry; missing key after enqueue fails sanitized without falling back to worker `.env`. `test_no_managed_revision_preserves_existing_legacy_environment`.**
- [ ] **Step 3: Run `pytest tests/plugin/test_runtime_configuration.py -v`; expect failure before pinned runtime support.**
- [ ] **Step 4: Implement `selected_for_run` with constant safe missing-error messages and `redact(text,secrets)`. Public settings override synchronizer environment variables for managed child only, MCP/Redis/Django credentials remain untouched. No secrets in RQ arguments/job data or parent env.**
- [ ] **Step 5: Extend `SyncRun` before enqueue with revision and `SyncService.execute` to pin versions transactionally before child creation. Existing run snapshots/return counters unchanged. Recurring queued job uses latest active revision at job execution/enqueue and stores it on `SyncRun`.**
- [ ] **Step 6: Run new tests and `pytest tests/plugin/test_services.py tests/plugin/test_jobs.py tests/plugin/test_execution_integration.py -v`; expect all pass.**
- [ ] **Step 7: Present commit for approval:** `feat: execute sync with versioned configuration`.

### Task 7: Fresh-process secret sanitization and child configuration

**Files:**
- Modify `netbox_sync/worker.py`
- Modify `netbox_sync_plugin/services.py`
- Modify `tests/test_worker.py`, `tests/plugin/test_execution_integration.py`

**Interfaces:**
- `run_subprocess(..., environment_overrides:Mapping[str,str]|None=None, redaction_values:Collection[str]=(), cancellation_callback:Callable[[],bool]|None=None) -> WorkerResult` appended keyword-only optional settings.
- Optional overrides merge into copied child environment, never parent environment; `redaction_values` complements global `sanitize_text` before child output/persisted results. Legacy invocations unchanged.
- `sanitize_text(text,secrets=())` is appended compatibly in `netbox_sync.report`; explicit supplied secrets are applied at every worker-output boundary, including the RQ `job.log` callback and job failure exception before persistence. Never return a secret in `repr` of a probe result.
- `cancel` callback runs between heartbeat and lock renew; run-specific database check is supplied by plugin service, never by generic engine. The RQ worker parent polls the run flag while it owns the execution lock; the child does not need Django or a separate cancellation database connection. Test probe durations are capped below their RQ job timeout so the approved parent polling boundary is sufficient.

- [ ] **Step 1: Write `test_worker_redacts_secret_output_and_preserves_parent_environment` asserting all selected secret values disappear from logs/snapshot/errors; `test_worker_child_env_roundtrip` for all schema-only values; ensure no override values in `Popen` args.**
- [ ] **Step 2: Run `pytest tests/test_worker.py -q`; expected new-argument failure.**
- [ ] **Step 3: Implement recursive redaction with supplied values before any durable persistence, accepted timeout/output limits. On callback true, use existing owned process-group `_terminate`, read valid sanitized result if available and mark `cancelled`. If child already exited, process/success wins. Lock and tempfile cleanup remains `finally`.**
- [ ] **Step 4: Pass selected environment/redaction values only at plugin execution boundary and update integrations. No changes to `run_sync()` or reconciliation internals.**
- [ ] **Step 5: Run `pytest tests/test_worker.py tests/plugin/test_execution_integration.py tests/plugin/test_history.py -v`; expect all pass and legacy status unchanged.**
- [ ] **Step 6: Present commit for approval:** `feat: isolate and sanitize managed sync subprocesses`.

### Task 8: Worker connection validation checkpoints

**Files:**
- Create `netbox_sync_plugin/testing.py`
- Modify explicit session classes in `netbox_sync/collectors/{redfish,msa,hikvision,dahua,unv,unifi}.py`, API login classes `{cisco,fortigate,fortiweb,ruckus,ftd}.py`
- Create `tests/plugin/test_connection_testing.py`, `tests/test_connection_probes.py`

**Interfaces:**
- Existing session constructors accept selected `username`/`password` only through an optional `credentials:Tuple[str,str]|None=None`; default imports and collector methods unchanged.
- `ConnectionProbe` registry declares read-command/method registry keyed `netbox`, `assetexplorer`, `redfish`, `storage`, `san_switch`, `cisco`, `fortigate`, `ruckus`, `hikvision`, `dahua`, `unv`, `fortiweb`, `fmc`, `unifi`.
- `run_connection_check(target:str, addresses:Sequence[str], environ:Mapping[str,str], timeout:float=5)->TestOutcome`, exactly one operator-selected known endpoint from a configured CIDR/host and no automatic parallel or range-wide scan. `addresses` is a list of at most five validated candidate endpoints from saved ranges (normalized IPv4 hosts, excluding network/broadcast when present); the executor requires exactly one selected address. The test UI and the worker validate the same selected endpoint; tests never alter or promote an address to an enabled range.
- No direct internet protocol constant guessing; use current session login and existing read-only status command paths. Asset/session cleanup stays in `finally`. Authentication/login required by a vendor is distinct from mutating its configuration.

- [ ] **Step 1: Inventory and write parametrized existing-client probe tests before modifying constructors. Verify credentials timeout/address are correctly passed, no global config mutation, bounded methods and logout/disconnect. Methods: Redfish GET `/redfish/v1/` with cleanup; MSA login/system; Brocade `switchshow`; Cisco `show version`; FortiGate `/api/v2/monitor/system/status`; Ruckus `get version`/current supported read; Hikvision `/ISAPI/System/deviceInfo`; Dahua `/cgi-bin/magicBox.cgi?action=getSystemInfo`; UNV `/LAPI/V1.0/System/DeviceInfo`; FortiWeb `/api/v2.0/system/status`; FMC `/api/fmc_config/v1/domain/{uuid}/info/health`; UniFi `/api/self/sites`. Confirm exact selector implementations with actual existing client APIs during this task; never introduce a blanket `POST` probe to arbitrary paths.**
- [ ] **Step 2: Run `pytest tests/test_connection_probes.py tests/plugin/test_connection_testing.py -v`; expected missing-registry failures.**
- [ ] **Step 3: Implement credential/session parameters at the narrow existing auth boundary; legacy collector defaults unchanged. Use no raw endpoint response/body in outcome messages and fixed timeouts.**
- [ ] **Step 4: Implement NetBox `requests.get(NETBOX_URL.rstrip('/')+'/api/status/',Authorization token,timeout=(5,5))` and AE's existing client/status GET adapter. Registry rejects empty targets/ranges with `unsupported` and returns no TCP-only success claim.**
- [ ] **Step 5: Run new tests plus collector tests `pytest tests/plugin/test_connection_testing.py tests/test_connection_probes.py tests/test_pipeline.py -v`; expected pass.**
- [ ] **Step 6: Present commit for approval:** `feat: add supported worker connection checks`.

### Task 9: Native connection-test queue/history UI

**Files:**
- Create `netbox_sync_plugin/tests_views.py`
- Modify `netbox_sync_plugin/services.py`, `netbox_sync_plugin/jobs.py`, `netbox_sync_plugin/urls.py`, `netbox_sync_plugin/configuration_forms.py`; test target selection offers only candidates from saved ranges, not arbitrary free-form hosts
- Create `templates/.../connection_tests.html`
- Create `tests/plugin/test_connection_test_views.py`, `tests/plugin/test_connection_test_job.py`

**Interfaces:**
- `ConnectionTestService.enqueue(target,addresses,requester,confirm)->SyncConnectionTest`; `SyncTestJob` executes `run_connection_check(...)` with selected active/pinned environment from Task 6 under the same `RedisExecutionLock`.
- Result statuses `queued`, `running`, `succeeded`, `failed`, `unsupported`; separate job timeout default `60` seconds, client connect/read `5` seconds. Synchronized parent never exposes values in `job.args` or `SyncConnectionTest` record.
- `ConnectionTestView` superuser-only GET list/filter and POST with `confirm=yes`, selected public connection/target addresses validated by the form.

- [ ] **Step 1: Write `test_test_is_worker_only_bounded_and_sanitized`, mocking outgoing sessions and proving no direct `connect` in web. Write `test_queue_failure_and_active_run_rejection`, `test_duplicate_test_dedup`, `test_supported_targets_and_bad_input`; verify selected run settings/credential versions never move after enqueue.**
- [ ] **Step 2: Write view tests for anonymous/non-superuser denial, GET read only, CSRF and confirmation, no credential values/body/raw response in HTML; activity includes sanitized test events, not config revision changes.**
- [ ] **Step 3: Run `pytest tests/plugin/test_connection_test_views.py tests/plugin/test_connection_test_job.py -v`; expect missing job/view failures.**
- [ ] **Step 4: Implement queue transaction using existing enqueue-error pattern, immediate lock conflict with clear failure, constant/event error messages and shared same-queue job handling. No `GET` action triggers work.**
- [ ] **Step 5: Implement native page/results with safe status/pending/error/resubmission conditions and no browser auto-refresh requirement.**
- [ ] **Step 6: Run both modules, existing `test_services.py`, `test_views.py`; expect pass.**
- [ ] **Step 7: Present commit for approval:** `feat: manage worker connection tests from NetBox`.

### Task 10: Confirmed synchronization cancellation

**Files:**
- Create `netbox_sync_plugin/cancellation_views.py`
- Modify `netbox_sync_plugin/services.py`, `netbox_sync_plugin/jobs.py`, `netbox_sync_plugin/models.py` only if Task 2 requires migration correction, `configuration_models.py`, `urls.py`, `operations.html`
- Create `tests/plugin/test_cancellation.py`

**Interfaces:**
- `SyncService.cancel(run_id:int,requester,confirmed:bool)->SyncRun|None`: idempotent pending cancellation, explicit run audit permission; `cancel_requested_at`, `cancellation_requested_by`; no global worker stop.
- `SyncService.CancellationPredicate(run)` calls database `cancellation_requested_at` for selected run only. RQ queued job cancellation occurs when supported, otherwise worker observes predicate before subprocess.
- `cancel_syncrun` is a new permission. `SyncService.has_active_run` deliberately includes cancelled records still undergoing worker cleanup, so normal enqueue remains blocked. Only after that record reaches a terminal cancelled state can the ordinary Run action create a fresh run. `allow_cancelled` is a maintenance-only internal parameter with a separate opt-in test: the native form must not automatically bypass terminal/deduplication checks. UI explains inventory is not rolled back.

- [ ] **Step 1: Write `test_cancel_permission_and_confirmation`, direct GET/CSRF/invalid objects and independent view/run/cancel permissions. Also ensure a cancelled Run test status is visibly terminal, not queued.**
- [ ] **Step 2: Write `test_running_cancel_terminates_child_and_releases_lock`, `test_completed_success_not_cancelled`, `test_request_cancel_audit_and_idempotency`, `test_cancels_owned_run_not_another`; verify no rollback/delete/manual offline actions.**
- [ ] **Step 3: Run new tests; expect method missing.**
- [ ] **Step 4: Implement under transaction and existing locks: queue cancellation if present, then predicate at execute start and callbacks; persist run results/cancelled state without confusing timeout/ownership-loss. RQ worker exception mapping preserves correct NetBox job failure/cancellation outcome.**
- [ ] **Step 5: Add Operations banner/run-detail action with confirmed CSRF POST, cancellation requested/terminal messages and no action for historical/foreign/unpermitted runs.**
- [ ] **Step 6: Run `pytest tests/plugin/test_cancellation.py tests/plugin/test_execution_integration.py tests/plugin/test_views.py tests/test_worker.py -v`; expected pass.**
- [ ] **Step 7: Present commit for approval:** `feat: support graceful sync cancellation`.

### Task 11: Credential rotation operation, packaging and deployment docs

**Files:**
- Modify `netbox_sync_plugin/management/commands/netbox_sync.py`
- Modify `pyproject.toml`, `requirements.txt`, `docs/netbox-sync-plugin.md`
- Modify spec status to implementation acceptance only after actual acceptance results.
- Create `tests/plugin/test_credential_rotation.py`

**Interfaces:**
- Supported management subcommands are `rotate-credentials` calling `CredentialStore.rotate()`, alongside existing `run`, `schedule`, `cleanup`. Explicitly no UI plaintext export, no generic config import/export flags.
- Protected deployment configuration contains key map/active ID on both web/worker processes, not `.env` generated by plugin. Existing settings remain compatible until import/managed save.

- [ ] **Step 1: Write `test_rotation_reencrypts_all_versions_preserves_snapshots` with synthetic master-key map and externally supplied old/new keys. Test missing target/old key fail generically; backup documented; no console values emitted.**
- [ ] **Step 2: Run `pytest tests/plugin/test_credential_rotation.py -v`; expect rotation command failure.**
- [ ] **Step 3: Implement management command using established command tests/service injection; no `--key` command line. Rotation rewrites encrypted payloads/key ID only and is resilient to concurrent replacement using appropriate model locking.**
- [ ] **Step 4: Document migration/preparation, import activation/credential replacement, tests/cancellation, key backup/rotation/loss recovery, worker cutover and no production auto-deploy. Update legacy requirement that no credential DB storage exists.**
- [ ] **Step 5: Run `pytest tests/plugin/test_credential_rotation.py tests/plugin/test_management.py tests/test_packaging.py -v`; expected pass, required dependency declared once.**
- [ ] **Step 6: Present commit for approval:** `docs: document managed sync configuration and key rotation`.

### Task 12: Disposable NetBox 4.5.1 functional acceptance

**Files:**
- Create `acceptance/checks/control_center.py`, `acceptance/runtime/fixtures.py` only if generated synthetic fake endpoints are needed
- Modify `acceptance/configuration.py`, `acceptance/compose.yaml`, `acceptance/prepare.py`, `acceptance/Dockerfile` minimally for protected synthetic key injection and packaged assets
- Create `tests/plugin/test_control_center_acceptance.py`

**Interfaces:**
- Test commands consume accepted `NETBOX_SYNC_ACCEPTANCE_URL` and ignored generated synthetic credentials/key files, never global production `.env`.
- Only loopback fixtures with synthetic tokens in ignored runtime files. Acceptance assertions may assert fake expected tokens directly with injected runtime variable, but never log them.

- [ ] **Step 1: Write `test_control_center_acceptance_assets_exist` for test harness modules and no forbidden `HDD`, wipe, destructive UI action or standalone menu/shell shipping in production templates.**
- [ ] **Step 2: Run `pytest tests/plugin/test_control_center_acceptance.py -v`; fail missing acceptance file.**
- [ ] **Step 3: Build and install wheel into a fresh disposable NetBox 4.5.1 Compose stack using existing procedures. Do not reuse production network configuration; keep only 127.0.0.1 publishing. Start dedicated worker and synthetic local fixture listeners on loopback or isolated network.**
- [ ] **Step 4: Execute `manage.py migrate netbox_sync_plugin`, `check`, `makemigrations --check --dry-run`, and `collectstatic --no-input`; verify `base/layout.html` native response/nav, every direct URL anonymous/normal user refusal, CSRF and import preview/confirm behavior.**
- [ ] **Step 5: Run synthetic configuration import/edit/history/diff/blank-secret retention/encrypted-at-rest assertions, scheduled worker activation success/failure/retry. Prove manual + recurring job behavior and run-selected configuration snapshots with fresh child environment and unchanged parent environment.**
- [ ] **Step 6: Exercise supported NetBox and AE read-only probe using fake status endpoint, and mocked vendor protocol probe coverage; no real external device. Check bounded time, sanitized failure, own lock, no data writes. Exercise queued/running cancellation, key rotation/restart, missing-key sanitized behavior.**
- [ ] **Step 7: Run legacy CLI and read-only MCP transport acceptance; compare all 518+ existing tests and new tests, ensuring no migration/schema check errors or package omissions. Record exact results in ignored `acceptance/results/`, never claim unexecuted checks pass.**
- [ ] **Step 8: Run `pytest tests/plugin/test_control_center_acceptance.py -v` and acceptance assertions; expected all implemented steps observed with evidence.**
- [ ] **Step 9: Present commit for approval:** `test: accept native sync control center in disposable NetBox`.

### Task 13: Native desktop/mobile visual acceptance and full regression

**Files:**
- Create `acceptance/checks/control_center_visual.py`
- Create `acceptance/checks/control_center_responses.py` if secure synthetic test rendering is needed
- Modify documentation with exact local/CI results only after observed
- Confirm no `.superpowers/` content is tracked/staged. Close any leftover disposable brainstorming browser tab/server owned by this session; this is not part of the product or repository.

**Interfaces:**
- Use Playwright against actual authenticated disposable NetBox pages, assert `base/layout` NetBox header/native navigation, accessible forms/errors, no secret-like fixture values in DOM, no horizontal overflow, screenshots for every page in empty/pending/error/configured states at 1440 and 390 widths.

- [ ] **Step 1: Add failing test that required pages/scenarios/capture procedure is present and has no embed credential in HTML/requests/logs.**
- [ ] **Step 2: Run harness structure test; expected missing-visual-check failure.**
- [ ] **Step 3: Implement and run actual Playwright inspection; inspect every retained nonsecret screenshot, checking native NetBox shell rather than standalone product styling. Ensure public form error, connection test result, and cancelled run scenarios are captured.**
- [ ] **Step 4: Run full suite `pytest -q`, `python -m compileall -q netbox_sync netbox_sync_plugin netbox_sync_mcp`, `python -m build`, `makemigrations --check --dry-run`, `manage.py check`, and `git diff --check`; inspect wheel/sdist secret/migrations/template/static/dependency presence.**
- [ ] **Step 5: Capture results and update docs accurately without claiming production acceptance. Stop disposable mock-only services after inspection if explicitly allowed; existing acceptance containers not automatically destroyed.**
- [ ] **Step 6: Present final implementation/documentation commit for approval:** `test: verify native control center security and presentation`.

## Execution Notes

- Start with Task 1; Tasks 2→3→4→5→6→7→9→11 are primary dependency order. Task 8 may be developed in parallel after Task 1 using its isolated collector interface, but merged only with selected runtime inputs and web/job UI. Task 10 depends on Task 7. Tasks 12→13 run only after all committed implementation tasks land on the execution branch.
- At every task use `superpowers:test-driven-development`, create isolated worktree at execution if selected, run focused failures first and focused pass afterward. Full existing suite is mandatory at 6, 7, 9, 10 and final verification.
- Each commit block is a deliberate user checkpoint, not permission to commit/push automatically. No production deploy, real environment imports, or real secret testing.
