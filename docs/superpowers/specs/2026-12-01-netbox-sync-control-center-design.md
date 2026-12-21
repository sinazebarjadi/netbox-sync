# NetBox Sync native control center — design spec

**Date:** 2026-12-01  
**Status:** Design approved in conversation; awaiting written-spec review  
**Target NetBox:** Community 4.5.1  
**Distribution:** `netbox-sync-plugin`  
**Supersedes:** the configuration exclusion in section 2 of `2026-11-18-netbox-sync-plugin-design.md`

## 1. Purpose

Extend the **existing NetBox Sync plugin** into a NetBox-native configuration and operations control center. Administrators must be able to configure supported synchronization settings, replace credentials, test connectivity, schedule and control runs, and inspect redacted configuration history from NetBox rather than routinely editing `.env` or invoking CLI commands.

All functionality is implemented inside the existing `netbox_sync_plugin` Python package and installed through the existing distribution. It is not a separate web application, frontend application, authentication system, router, or web service. The standalone brainstorming mockup was disposable and is not product code or a design requirement.

The existing synchronization engine remains authoritative for discovery, reconciliation, identity, adoption, HA/stack behavior, offline handling, collision handling, cabling, hardware inventory, and AssetExplorer. Reconciliation continues through `pynetbox`; no Django ORM inventory writes or NetBox core modifications are introduced.

## 2. Scope and invariants

### Included

- Native NetBox pages for Operations, General settings, Collectors, Mappings, Credentials, Connection tests, and Configuration history.
- Versioned, validated, typed configuration for every existing runtime setting that the main pipeline consumes from `netbox_sync.config`.
- Structured controls for real collector semantics: ranges, ports, roles, HA mappings, power settings, scan concurrency, offline thresholds, and enablement.
- Write-only encrypted credential management and an explicit one-time import of an existing deployment's environment configuration.
- Versioned configuration revision history, redacted audit history, worker connection tests, and confirmed graceful cancellation.
- Existing manual/scheduled execution and CLI compatibility.

### Explicitly excluded

- A separate application, SPA, frontend framework, separate navigation shell, or additional control-center server.
- NetBox core edits, monkey patches, direct ORM reconciliation, or replacement of the existing API-based synchronization engine.
- Generated `.env` files or automatic rewriting of existing deployment configuration.
- UI inventory deletion, wiping, manual-offline actions, conflict repair, or automatic rollback.
- NVR HDD scanning or reinstating removed legacy behavior.
- MCP configuration through these pages, MCP writes, or sharing the synchronization credential with MCP.
- A new single-device UI.
- Production deployment, production connectivity, or production configuration changes during implementation or acceptance testing.

## 3. Native NetBox integration

### 3.1 Navigation and page layout

The plugin menu is grouped under **NetBox Sync**. Operations retains its current URL and permission. New links point to pages below `/plugins/netbox-sync/`:

| Page | Path suffix | Access |
| --- | --- | --- |
| Operations | `operations/` | `view_syncrun` |
| General settings | `settings/general/` | Superuser |
| Collectors | `settings/collectors/` | Superuser |
| Mappings | `settings/mappings/` | Superuser |
| Credentials | `settings/credentials/` | Superuser |
| Connection tests | `tests/` | Superuser |
| Configuration history | `settings/history/` | Superuser |

Every template extends NetBox's `base/layout.html`. NetBox supplies its header, native navigation, breadcrumbs, authentication, user controls, styling, and responsive layout. The plugin uses ordinary Django views/forms, CSRF-protected POST actions, NetBox messages, tables/cards where appropriate, and small plugin-owned static assets only for specialized presentation such as mapping rows and revision diffs.

There is no client-side application router. Each page has a canonical URL and works with normal browser navigation. Destructive/external actions require POST; GET requests never apply configuration, replace secrets, test a connection, schedule work, or cancel a run.

### 3.2 Page responsibilities

**Operations** keeps the existing selected-history/current-health separation and adds active configuration revision, scheduler state, and confirmed cancellation of plugin-managed active runs. Existing independent view/run permissions remain unchanged. View-only users see no configuration data or controls solely because they have Operations access.

**General settings** manages scheduling, interval, worker timeout, retention and history bounds, whether AssetExplorer follows successful main synchronization, and scanning/power/offline defaults. These settings are presented as typed fields with documented constraints. The **General settings** form must not contain unrelated collector or credential controls.

**Collectors** manages every main-pipeline family exposed by `netbox_sync.config`: Redfish/BMC, storage, SAN switch, Cisco, FortiGate, Ruckus, Hikvision, Dahua, Uniview, FortiWeb, FMC/FTD, and UniFi. Ranges are validated CIDR fields; the existing rule that unset ranges use defaults while an empty configured range disables a family must be represented explicitly by the form's enable/reset semantics. The page cannot invent generic Devices, VMs, Interfaces, Cabling, or IPAM switches that the engine does not support. Port bounds, timeout/concurrency limits, role names, and `RUCKUS_HA_MAP` are validated. NVR camera collection follows existing family behavior only; no HDD scanning option exists.

**Mappings** manages the existing `SITE_KEYWORD_MAP`, `SITE_IP_MAP`, `DEFAULT_SITE_NAME`, supported default role values, and existing power model-overrides. Add/edit/remove/reorder controls act on a validated server-side representation, not unchecked raw JSON or generic environment key/value fields. Site IP mappings preserve most-specific-first semantics; keyword mappings preserve order. Built-in hardware model dictionaries remain code-owned proven normalization rules and are not made editable in this change.

**Credentials** lists only existing logical variable names, types where applicable, configured timestamps, and revision status. It never lists actual usernames, tokens, passwords, or API keys. Values can initially be entered or replaced but cannot subsequently be read through the UI, object API, forms, revision payload, or audit data. This includes `NETBOX_TOKEN`, family usernames/passwords, and `AE_API_KEY`; endpoint variables such as `NETBOX_URL` and `AE_URL` may be shown only after the same endpoint validation/redaction policy applied to configuration is passed. FortiWeb fallback to FortiGate credentials must be explicit rather than producing a synthetic stored duplicate. MCP credentials are outside this page and remain separately server-managed.

**Connection tests** permits explicitly confirmed tests of supported connections, queued on the dedicated `netbox_sync_plugin.sync` worker. Daily synchronization already runs synchronously within its worker job; synchronous connection tests likewise execute within their own worker job boundary, never in the web process. Test environment values come only from a referenced saved revision. Tests retain sanitized status, actor, timestamp, worker, duration, timeout, and no raw response body. Each network client uses a strict bounded connect/read timeout, and the RQ test timeout is bounded independently of a potentially long synchronization timeout.

**Configuration history** shows immutable revisions, actor, import/manual source, timestamp, validation outcome, activation result, and redacted structured diffs. A revision snapshot never contains encrypted ciphertext or plaintext credential values. Credential entries are represented only by variable name plus configured/presence metadata required for validation. Revisions cannot be edited or deleted from this UI. Applying an older validated revision creates a new revision and audit record; it does not mutate history. Cancellation and tests have their own audit entries and appear alongside configuration events without claiming to be configuration revisions.

## 4. Configuration model and runtime boundary

### 4.1 Typed canonical schema

A versioned schema is shared by forms, validation, import/export, run snapshots, and tests. It must cover the existing `netbox_sync.config` public runtime settings, rather than only the examples shown in the mockup:

- NetBox and AssetExplorer endpoints/credentials.
- Every family username/password pair and family range, port, role, and optional FortiWeb credential override/fallback.
- `BMC_RANGES`, `STORAGE_RANGES`, `SAN_RANGES`, and all opt-in family ranges.
- `RUCKUS_HA_MAP`, `STORAGE_AUTH_HASH`, `SCAN_WORKERS`, role/default model settings, `OFFLINE_THRESHOLD`, and `LOG_LEVEL`.
- `POWER_SYNC_ENABLED`, `POWER_FEED_MAX_UTIL`, `POWER_DEFAULT_WATTS`, and `POWER_DEFAULT_WATTS_JSON`.
- `SITE_KEYWORD_MAP`, `SITE_IP_MAP`, and `DEFAULT_SITE_NAME`.
- Scheduling, worker timeout, retention, issue bounds, pipeline AssetExplorer selection, and the existing plugin-only operational settings.

Implement a small declarative registry for setting name, category, public/secret type, default, parser, validator, and form metadata. Do not use an unrestricted generic key/value store. Tables or structured JSON fields are valid storage representations, but the schema and validation remain typed. The actual field inventory must be reconciled against `netbox_sync/config.py` during implementation and verified by a completeness test.

Prefer storing the nonsecret canonical revision as structured JSON in plugin-owned models. Secret values are separate encrypted rows and never included in the nonsecret JSON. Do not turn the existing monolithic `netbox_sync/config.py` into an unrestricted Django-dependent module; worker compatibility and legacy imports remain intact.

### 4.2 Persistence and revision semantics

The following logical state is migration-backed. Final model naming belongs to the implementation plan, but the boundaries are mandatory:

- `SyncConfigurationRevision`: increasing revision, schema version, canonical redacted payload, actor/source/time, validation and activation status. It has a stable random public identifier; it is not a sequential primary key disclosed as a global audit sequence. Activation state is derived by relationship to the current revision rather than permitting many records to be independently marked active.
- `SyncCredential`: stable logical setting key, encrypted value, key identifier, created/replaced timestamps. It also has a stable random public identifier. A unique logical setting constraint prevents duplicate current logical credentials.
- `SyncCredential revision`: an immutable secret version belonging to a credential. Candidate configuration snapshots refer to version IDs and presence metadata, not usable secret material. Current credentials point to their current version; worker resolution reads the selected revision's referenced version IDs. Without this immutable per-version mapping, a run could not truthfully retain its original configuration snapshot after credential replacement.
- `SyncConfigurationEvent`: actor, event type, revision, sanitized summary, timestamps, and activation/scheduling error where appropriate. Events include configuration apply, explicit import, credential replacement, connection test, and cancellation. Persisted event names never embed secret values.
- `SyncRun.configuration_revision`: nullable for compatibility with pre-control-center runs. New worker runs receive the revision selected at enqueue time.
- `SyncConnectionTest`: a worker job reference, actor, selected revision, sanitized outcome, timing, and status. No response body or secret-bearing headers are stored.
- `SyncRun.cancellation_requested_at` (or equivalent explicit run field), requester, and terminal cancellation outcome.

Saving a valid configuration creates a new immutable revision only when the canonical nonsecret payload or credential presence/configuration actually changes. Credential replacement creates a new encrypted secret version and credential event but does not create a meaningless revision of otherwise unchanged settings. Future runs use the validated current credential version; first worker execution captures the chosen versions for a specific run so retry cannot silently use later replaced credentials. Actor references are nullable-on-delete so history does not disappear with a user account.

### 4.3 Fresh-process configuration delivery

The existing fresh-worker-subprocess boundary is preserved. A narrow runtime configuration adapter translates the validated canonical schema into the existing variable names and serialization forms understood by `netbox_sync.config`. The adapter must handle defaults, unset versus empty ranges, FortiWeb fallback, booleans, integer values, HA maps, site maps, and power overrides exactly as legacy environment configuration does.

Secrets are decrypted in the worker only immediately before constructing the child's environment. For a newly enqueued run/test, the worker resolves the named current credential versions referenced by its selected validated configuration. For an already queued/running job, retry must not silently resolve a later credential version: the worker captures its selected credential-version mapping on first execution, replacing any historical environment value only in the child environment. No browser needs to receive or retain secret values.

The parent merges a selected revision's settings into a child-only environment; it does not modify the long-lived RQ worker's `os.environ`. Secret values never appear in CLI arguments, job names or arguments, run metadata, result files, templates, log messages, HTTP responses, exception messages, audit records, packaging, or tests. Existing child stdout/error sanitization is expanded to redact all configured secret values, not just the original small token list.

Django state remains in the worker parent. The child is intentionally not required to import Django or read plugin models, preserving the current synchronization engine boundary and CLI portability. The normalized schema is translated to environment names in the worker parent so the existing collector and reconciliation code receives a compatible runtime configuration without altering its identity semantics.

A new run captures its configuration revision before queue insertion and uses that revision throughout the whole pipeline. Editing configuration never changes a queued/running snapshot. A recurring NetBox job uses the latest active revision when each run is enqueued rather than credential values stored in recurring-job arguments. Disabling AssetExplorer in configuration produces a skipped result; default configured AssetExplorer with a valid main-sync result proceeds in the existing `run_sync()` → `sync_assetexplorer()` order.

## 5. Encryption, access, and environment import

### 5.1 Key management

Credentials use authenticated symmetric encryption (Fernet/AES authenticated encryption or equivalent). An explicit `cryptography` runtime dependency is required if Fernet is selected. Keys are supplied by protected server deployment configuration/environment, not committed, not stored in plugin database tables, and not exposed in `PLUGINS_CONFIG` output or UI.

The key store supports a primary active key plus named previous keys for rotation. Each encrypted credential stores only the key identifier, IV/nonce/tag or Fernet token as appropriate, and replacement metadata. Key identifiers are nonsecret. Rotation is an explicit server-side management operation: it decrypts with the matching old key and re-encrypts with the new active key, never returns values to the browser, and preserves rollback-compatible backups until rotation is verified. Re-encryption must not lose immutable previous credential versions required by running job snapshots; migrations and cleanup are separately authenticated and audited.

Loss of all required keys prevents credential-dependent saves/tests/runs with a sanitized error; it never silently substitutes environment credentials. Recovery requires re-entering credentials. Deployment documentation must require key backup and explain the rotation command and rollback implications without showing a real key.

Only NetBox superusers may access configuration, credential, import, test, or configuration-history URLs. `user_passes_test`/equivalent authorization must be enforced in every view including POST endpoints and direct URLs. Existing Operations permissions remain independent: hiding menu items is not treated as permission enforcement. Run history is not returned from configuration APIs or pages by implication.

### 5.2 Explicit one-time environment import

Import is available only when no managed configuration revision exists. It requires superuser access, CSRF, and a confirmed POST. Its preview identifies variable names and configured/unconfigured status, never values. The actual import resolves the complete existing schema, validates it, and creates a revision/audit record. Secrets move directly from the process environment to encrypted storage in the server request transaction; they are never rendered in HTML or round-tripped through the browser.

Once any managed revision exists, the one-time import endpoint refuses the action. Plugin-managed runs never subsequently fall back to stale environment synchronization values. Legacy CLI commands retain explicit environment behavior without requiring a managed configuration and do not automatically import it. A fresh plugin installation must retain existing environment-based execution until an administrator deliberately imports or saves managed configuration; this prevents an empty database from breaking existing scheduling on upgrade.

The import path uses the same canonical schema and validation as native forms; it does not invent arbitrary variables or store unrelated process environment data. Importing no usable settings or finding invalid values produces clear validation feedback and no revision.

## 6. Execution, cancellation, and tests

### 6.1 Configuration application and scheduling

A superuser form POST validates the full candidate configuration, including references between enabled families and required credentials. A missing secret cannot be bypassed by leaving an input blank; blank input means retain the currently configured secret. For optional families, enablement determines which credentials are required.

The web request persists a fully validated candidate revision/audit event and the desired schedule settings; it does not reconcile a recurring queue inline. A durable scheduler request is committed in the same transaction. The next dedicated worker scheduling job acquires the existing advisory lock, activates the candidate only after successful reconciliation, and records the result. Recurring schedule reconciliation uses the same existing `SyncState`, recurring-job selection rules, and dedicated queue. It cannot delete or retry a pending/running manual job. The current active revision remains in effect while an activation is pending, so a failed worker/queue does not silently change execution behavior.

If worker-driven schedule reconciliation fails, the previous active revision remains current and the pending candidate receives a sanitized activation/scheduling error. Operations displays that activation requires attention; it does not assert a healthy schedule. An explicit superuser retry uses the same queued worker path. A transaction that fails before the revision/candidate commit creates no active partial revision. Queue insertion failure after commit records a durable failed pending activation rather than leaving it pending forever. Non-scheduling-only edits may activate immediately in the web transaction without an unnecessary worker activation, but the UI must clearly distinguish immediately applied configuration from worker-confirmed scheduler activation.

Scheduling is disabled by default for new installations. Worker timeout must exceed any relevant child timeout and is validated with accepted lower/upper bounds. Schedule interval, retention, issue limits, concurrency, and test timeouts are numeric bounded fields.

### 6.2 Cancellation

A dedicated confirmed POST endpoint (for example `runs/<id>/cancel/`) requires an explicit cancel permission, CSRF, and confirmation. It operates only on queued/running plugin pipeline runs and records the requester and time. It never deletes inventory or reverses completed reconciliation changes. The confirmation explicitly explains this behavior.

For queued work, cancellation attempts native job cancellation when possible and resolves the run as cancelled without executing. For a running child, the worker parent checks cancellation while renewing its lock/heartbeat and stops its owned process group using the existing terminate-wait-kill cleanup. A cancellation request is run-specific, not a global worker interruption. Cancellation persists any valid available sanitized result, marks the run cancelled where cancellation is confirmed, and releases the owned lock. Timeout and ownership-loss outcomes remain distinguishable from user cancellation. If a process finishes successfully before cancellation is observed, its success remains truthful rather than being retroactively relabelled.

### 6.3 Connection-test behavior

Tests use exact existing supported clients/protocols, not a new discovery collector. At minimum, NetBox API, AssetExplorer, and the credential-bearing family types represented on the credentials page must have an explicit supported read-only check or a clearly marked unsupported state; generic TCP success may not be presented as authentication success.

Each test runs against the selected saved configuration, with strict socket/client timeouts and a separately bounded worker timeout. A test logs in or performs a minimal read-only request where the existing client supports it. No test reconciles inventory, changes NetBox objects, creates assets, starts discovery, scans ranges, or invokes NVR HDD behavior. Only one connection test is queued/executed per existing shared execution lock at a time; submission while synchronization is active fails with a clear message rather than blocking the web request. A duplicate queued test is not silently launched.

Results are sanitized using every secret in the selected snapshot. Stored errors use bounded text and contain no authorization headers, credentials, query tokens, raw HTTP bodies, or secret-bearing URLs. Missing encryption keys and unavailable queue/worker/Redis are explicit sanitized failures.

## 7. Error handling and observability

- Forms return field-specific, actionable validation errors and preserve nonsecret entered values; secret inputs always return blank.
- No validation, scheduling, read-only connectivity test, worker status, or cancellation error claims success after failure.
- Redacted history distinguishes revision validation, activation, scheduler reconciliation, runtime failure, user cancellation, and test outcomes.
- Operations distinguishes no history, queue not started, queued, running, stale heartbeat, failed, cancelled, and successful states as in the existing plugin.
- Database access and unavailable optional data do not turn into zero healthy devices or false successful configuration results.
- The web process performs no discovery or network connection tests. Browser refresh/closing does not cancel or apply anything.
- Test and cancellation actions require confirmation and are independently audited. No secret is redacted only in presentation: it is never included in the revision/environment payload used for persistence or returned to a client.
- Operational logs and exception summaries use a bounded redaction helper that knows the full secret-value set. Sanitization is applied before persistence rather than relying only on UI escaping.

## 8. Compatibility and security verification

The existing `pynetbox` inventory boundary, identity/adoption/HA/offline/collision behavior, main-sync-before-AssetExplorer invariant, RQ locking, history, CLI, and MCP transport behavior must remain intact. MCP remains GET-only with a separate read-only credential; the control center never manages, copies, or exposes the MCP token.

Every form and view requires server-side authorization, CSRF where state changes, appropriate HTTP methods, and bounded input testing. Configuration is not exposed through an automatically generated NetBox REST API. No secrets, encryption keys, real endpoint credentials, or local credential files are committed or included in build artifacts.

The legacy environment CLI is not made implicitly dependent on NetBox database configuration, and direct legacy import behavior is retained. Explicit managed-run configuration translation is regression-tested against the legacy environment values for every supported runtime field, including empty ranges and FortiWeb fallback. Upgrade/migration must not overwrite existing `SyncState`, scheduling state, run history, or nonsecret deployment defaults automatically.

## 9. Acceptance plan

### Automated

1. Typed-schema completeness and canonical validation tests for every supported config setting and all invalid boundaries.
2. Encryption round trips, key identifiers, rotation, missing-key behavior, write-only forms, and strict whole-secret redaction tests.
3. Direct anonymous/authenticated non-superuser denial for every configuration/history/test/import/cancel URL; CSRF and confirmation tests; Operations view/run/cancel permission independence.
4. Revision immutability, deterministic diffs, actor/audit metadata, unchanged-value save handling, and legacy-run nullable compatibility.
5. Explicit one-time environment import and refusal after managed configuration exists; no secret leakage in preview/revisions.
6. Exact configuration-to-child-environment translation and worker-process isolation; legacy CLI behavior unchanged.
7. Queue and scheduler failures, persisted snapshots, schedule reconciliation, run versus later edit behavior, and ordering of AssetExplorer.
8. Queued/running graceful cancellation, interruption/timeout/lock-loss cleanup, and audit records.
9. Worker-only bounded read-only tests, shared execution lock, sanitized results, queue errors, and no inventory writes.
10. Existing full regression suite, migration checks, wheel/sdist content, dependencies, and build artifact secret scans.

### Disposable NetBox 4.5.1 acceptance

Using synthetic endpoints and fixtures only, with no production connectivity:

1. Install the built distribution into a fresh NetBox environment with protected synthetic key material and perform a deliberate environment import.
2. Validate authenticated native navigation, direct URL restrictions, full form edit/apply/history workflow, and blank-secret retention for all supported field groups.
3. Prove real worker child configuration matches the selected saved revision, changes after queueing do not alter it, and environment variables do not influence managed runs.
4. Verify actual scheduling behavior and no manual-job regression; complete and partial pipelines preserve main sync → AssetExplorer ordering.
5. Exercise a supported read-only test and a failing test with sanitized results on the worker, and prove connection tests cannot run during active synchronization.
6. Cancel a queued run and a running synthetic child, verify cleanup/history/audit, and prove no rollback is promised.
7. Rotate a key with the documented management operation; verify existing credentials remain usable and old-key failure is sanitized.
8. Render every page within real NetBox at desktop and narrow widths, including empty, invalid, error, queued, and credential-configured states. Inspect retained nonsecret screenshots for NetBox native shell integration and horizontal overflow.
9. Verify existing CLI and read-only MCP acceptance again; run the full test suite and inspect packaged files.
10. Record exact test results rather than marking unexecuted acceptance steps as passed.

## 10. Delivery boundaries

Implementation follows a reviewed written implementation plan and tests-first workflow. Any production installation remains separately gated on approval, a NetBox database backup, an encryption-key backup, supported worker/queue validation, an environment-to-managed configuration cutover plan, and a rollback plan. The existing CLI remains available for recovery.

No new service will be deployed as a UI. The complete result is the existing plugin plus its migrations, native views/templates/forms/static assets, worker configuration adapter, and protected operational documentation.
