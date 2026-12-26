# NetBox sync plugin deployment

The `netbox-sync-plugin` distribution contains the synchronization engine, the NetBox 4.5.1 plugin, and the read-only MCP service. Installation and scheduling do not change device inventory. Reconciliation continues to use `pynetbox`; the plugin stores private operational history and public configuration, and encrypts managed synchronization credentials in immutable database versions. Credential values are write-only in NetBox.

## Install on a disposable NetBox 4.5.1 instance

Use a new NetBox database and Redis namespace, test devices only, and a project-local build of the distribution. Install the wheel into the same Python environment as NetBox; do not add NetBox itself as a package dependency.

```bash
python -m build
python -m pip install dist/netbox_sync_plugin-1.0.0-py3-none-any.whl
```

Add the plugin to NetBox's `configuration.py`:

```python
PLUGINS = ["netbox_sync_plugin"]
PLUGINS_CONFIG = {
    "netbox_sync_plugin": {
        "schedule_enabled": False,
        "interval_minutes": 1440,
        "retention_runs": 90,
        "max_issues_per_run": 500,
        "issue_message_max_length": 500,
        "worker_timeout": 86400,
    },
}
```

These are nonsecret operational defaults. Apply only plugin-owned migrations and run NetBox's checks:

```bash
python manage.py migrate netbox_sync_plugin
python manage.py collectstatic --no-input
python manage.py check
python manage.py makemigrations netbox_sync_plugin --check --dry-run
```

Set `schedule_enabled` to `True` only when a native recurring job is desired. Its interval is expressed in minutes. These configured values initialize the `SyncState` singleton when it is first created; later database state is retained rather than overwritten on startup. The `SyncState` singleton anchors the recurring NetBox job; scheduling is disabled by default. Confirmed manual runs always use an immediate job, separate from recurrence; schedule reconciliation selects only recurring jobs and cannot cancel a pending or running manual job. Immediate enqueue and recurrence reconciliation share NetBox's scheduling advisory lock. If NetBox's post-commit RQ insertion fails, the durable run is marked failed and the UI reports a queue error. Recurring jobs retain the dedicated queue, configured timeout, and pipeline options. Disabling scheduling and running `python manage.py netbox_sync schedule` removes anchored future jobs without deleting active execution history.

Legacy environment execution remains available until a superuser explicitly imports or saves managed configuration. Supply existing settings through protected worker/command service configuration, not `PLUGINS_CONFIG`, command-line arguments, templates, or logs. Once managed configuration is active, the selected revision and its pinned credential versions replace only synchronization variables in each fresh child environment; the parent and unrelated deployment variables remain unchanged.

Before using managed configuration, generate independent Fernet key material with the project's secret-generation procedure and store it in a protected secret manager. Configure both web and worker processes with the same `NETBOX_SYNC_ENCRYPTION_KEYS` JSON object and `NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY` key identifier. Use a restricted secret store or environment-file mechanism supported by the deployment; never place the key map in `PLUGINS_CONFIG`, source control, CLI arguments, templates, logs, or a plugin-generated `.env`. Back up the key map and its identifiers securely, separately from the database. Losing every key used by stored versions makes managed credential saves, tests, and runs fail with a sanitized error; restore the exact backed-up keys or deliberately re-enter every required credential. The plugin cannot recover plaintext from an unavailable key.

Example shape only—generate real values out of band and do not copy these placeholders into a working secret store:

```text
NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY=primary
NETBOX_SYNC_ENCRYPTION_KEYS={"primary":"<independently-generated-fernet-key>"}
```

The distribution declares `cryptography>=42`; installation must include it in both web and worker environments. Start the dedicated worker and manage jobs through NetBox:

```bash
python manage.py rqworker netbox_sync_plugin.sync
python manage.py netbox_sync schedule
python manage.py netbox_sync run
python manage.py netbox_sync run --skip-assetexplorer
python manage.py netbox_sync run --lock-timeout 0  # fail immediately on conflict; positive values wait up to N seconds
python manage.py netbox_sync cleanup
python manage.py netbox_sync rotate-credentials
```

`rotate-credentials` accepts no key, plaintext, import, or export option. Its output contains only a completion/failure message and the number of re-encrypted versions. Rotation runs in one database transaction, locks credential history, updates only encryption envelopes and key identifiers, and preserves every logical credential/version ID and run/connection-test snapshot mapping. Keep the previous key in the protected key map throughout rotation and verification. A missing or invalid key fails generically without a partial rotation.

The RQ worker timeout and plugin `worker_timeout` must accommodate a complete discovery-plus-AssetExplorer run. A shorter RQ timeout can interrupt graceful cleanup. The default shared lock TTL is 24 hours, with owner-checked heartbeat renewal and release. While a run is active, the plugin parent also persists `SyncState.last_heartbeat`; the dashboard uses that timestamp as worker-health evidence, not as proof that a selected historical run succeeded. Crash recovery relies on TTL expiry; a stale lock is never simply deleted. Timeout or ownership loss signals the fresh subprocess's dedicated process group, waits briefly, and then kills it if necessary.

Scheduled, confirmed-manual, and management-command runs use the same NetBox Redis connection, execution lock, and run history. A lock conflict fails closed without starting a subprocess. Main synchronization must succeed before AssetExplorer starts. Each fresh subprocess receives inherited server-side environment and a nonsecret run identifier; result files are owner-restricted, sanitized, temporary, and removed in `finally`. A valid result file is persisted even when the subprocess exits nonzero, so partial discovery/AssetExplorer history is not discarded.

After result and issue persistence, the configured `retention_runs` cap is applied to completed runs only. Active runs are never removed by automatic retention. Each history row records plugin version `1.0.0` and, when explicitly supplied by the deployment, the nonsecret source revision in `NETBOX_SYNC_SOURCE_REVISION`. If that variable is absent, the revision remains blank; runtime code does not inspect the source checkout or Git repository.

## Operations permissions and health

Open **Netbox-sync Operations** under the plugin navigation. The URLs are:

- `/plugins/netbox-sync/operations/`
- `/plugins/netbox-sync/run/` (POST only)

Grant permissions independently:

- `netbox_sync_plugin.view_syncrun`: view Operations and private run history.
- `netbox_sync_plugin.run_syncrun`: enqueue a confirmed synchronization.
- `netbox_sync_plugin.cancel_syncrun`: request confirmed cancellation of a queued or running synchronization.

Starting a run requires CSRF validation. GET requests never enqueue work. A queued or running pipeline prevents duplicate enqueueing. Device health is additionally restricted by normal `dcim.view_device` permission and `Device.objects.restrict(user, "view")`; users without it receive no health details.

The dashboard deliberately separates the selected completed run from current NetBox inventory health. A selected run supplies counters, family results, issues, duration, and AssetExplorer status. Current health evaluates managed devices at page-render time and is independent of that history.

A device is managed when any existing `custom_field_data` flag is true: `redfish_enabled`, `storage_enabled`, `san_switch_enabled`, `cisco_enabled`, `fortigate_enabled`, `fortiweb_enabled`, `ftd_enabled`, `wlc_enabled`, `unifi_enabled`, `nvr_enabled`, `wap_enabled`, or `cam_enabled`.

Health checks cover:

- **Offline:** NetBox device status is `offline`.
- **Missing management IP:** no primary IPv4 and no nonblank applicable management field. Management fields are `bmc_ip`, `storage_ip`, `san_switch_ip`, `cisco_ip`, `fortigate_ip`, `fortiweb_ip`, `ftd_ip`, `wlc_ip`, `unifi_ip`, `nvr_ip`, and `cam_ip`. `wap_enabled` uses primary IPv4 only.
- **Missing or invalid serial:** the synchronization engine's normal placeholder/blank serial rules apply.
- **Duplicate valid serial:** valid serials are compared within managed inventory.
- **Duplicate nonblank asset tag:** legacy duplicate data is reported even though normal NetBox validation prevents new duplicates.

Chart precedence is **offline → attention → healthy**. Detailed checks may overlap, but each device appears in exactly one chart category. Detail links contain device IDs only, never serials or asset tags, and are capped at 100 IDs. Empty inventory, unavailable health, unavailable worker heartbeat, and absent run history are distinct states; a health query failure is not displayed as zero healthy devices. The schedule panel shows the next anchored run when available. Queued work is not described as an active worker, and heartbeats older than ten minutes are explicitly marked stale.

The page uses local CSS and JavaScript and an accessible SVG chart. It performs no discovery, MCP query, automatic refresh, or background network request in the web process.

## Managed configuration, tests, and cancellation

All configuration, import, credential, connection-test, and configuration-history pages are superuser-only. They live below `/plugins/netbox-sync/` and use the native NetBox layout; Operations retains its separate object permissions. Use **Credentials**, **Collectors**, **Mappings**, and **General settings** to manage independent configuration objects. Credentials support username/password, API-token, and API-key types. Collector profiles select a compatible reusable credential and contain their own enabled state, IPv4 addresses/ranges, primary port, and supported secondary ports. Typed mapping lists cover site keywords, site networks, HA groups, default roles, and power-model overrides. General settings are grouped into Connections, Execution, Scheduling and history, Inventory and power, and Vulnerability check proxy (`/plugins/netbox-sync/settings/vulnerability-proxy/`). Basic edits and address-row additions work without JavaScript.

Catalog changes compile into the existing validated, immutable configuration revision service; they do not introduce another runtime configuration engine. Legacy form endpoints remain available, and environment import is still available only while no configuration revision exists. Import GET is a side-effect-free preview; only a CSRF-protected POST performs the one-time import. Existing environment-based execution is unchanged until that explicit action. The `0003` migration backfills catalogs from the newest legacy revision using new structured encrypted versions, without changing legacy credential ciphertext or version UUIDs.

Configuration history exposes redacted diffs and activation status, never credential values or usernames. Credentials can only be entered or rotated: blank fields on an ordinary edit retain the existing version, and rotation creates a new immutable version without displaying the old or new value. Legacy logical credential names remain reserved for their dedicated legacy controls; reusable names must be unique. Multiple enabled profiles of one collector type may contain non-overlapping addresses, but must share one credential and port configuration because the canonical runtime combines them into one collector. Disabling or deleting a default-role mapping restores the schema default. Clearing the optional AssetExplorer API credential also clears its paired URL so no stale key remains active. Referenced or versioned credentials are retained for configuration integrity and history. Each run, clone, and activation retry retains the exact structured or legacy credential versions selected by its revision, even after later credential rotation. Scheduling changes activate only after the worker successfully reconciles the recurring job; failed activation preserves the previous operational state and can be retried from history. All writes require CSRF-protected POST requests and never probe devices or modify inventory in the web process.

**Connection tests** are read-only worker jobs. They accept only configured API targets and addresses within saved ranges, use bounded client/job timeouts, and return fixed sanitized outcomes. The web process never probes devices or performs range scans or promotion. Successful, failed, and unsupported tests remain in the private test history.

Grant `netbox_sync_plugin.cancel_syncrun` independently to allow CSRF-protected cancellation from Operations. Cancellation stops only the selected queued or worker-owned run; it never stops global workers, deletes inventory, or rolls back reconciliation already completed. Already-successful results remain successful, and a cancelled run is labelled accordingly rather than as a success.

## Credential-key rotation and recovery

1. Verify the protected database and encryption-key backups, and pause credential replacement while rotating.
2. Generate a new independent Fernet key outside the plugin. Add it to the key map under a new identifier while retaining every old identifier still referenced by stored versions. Set the new identifier as active in both web and worker protected configuration.
3. Restart or reload the web and worker processes so both load exactly the same map and active identifier. Never remove an old key before its versions have been re-encrypted and verified.
4. Run `python manage.py netbox_sync rotate-credentials` in the NetBox environment. Do not pass secrets on the command line. Check its fixed completion result and then run a disposable managed connection test and synchronization before continuing.
5. Restart/reload again only if required by the deployment's secret-injection mechanism. After all stored versions and rollback requirements have been verified, remove retired key material through the secret manager as a separate operator-controlled action. Preserve rollback-compatible backups as required by the deployment policy.

If rotation fails, keep the full old-plus-new map and active configuration stable, verify the secret store, and retry after correcting deployment configuration. If a required old key has been lost, restoring its exact backup is the only way to retain existing values; otherwise explicitly replace all required credentials through the superuser credential form. Do not fall back silently to environment credentials.

## Retired standalone CLI and NetBox execution modes

The standalone CLI wrappers (`sync_all_to_netbox.py`, `sync_assetexplorer.py`, `sync_daily_redis.py`, `sync_single_device.py`, `run_daily_sync.sh`, `wipe_all_devices.py`, `netbox_sync/main.py`, and the `netbox-sync` console script) have been retired. All synchronization capabilities live inside `netbox_sync_plugin` and execute in isolated worker subprocesses under the shared Redis execution lock:

- **Operations UI (`/plugins/netbox-sync/operations/`)**:
  - Run **Full pipeline** (Discovery + AssetExplorer), **Discovery only**, or **AssetExplorer only**.
  - Run **Single-device synchronization** for a targeted IPv4 address (auto-detect or explicit family, including `fortiweb` and `ftd` via FMC).
  - Cancel queued or running jobs gracefully without rolling back already-reconciled inventory.
- **Control Center (`/plugins/netbox-sync/settings/...` and `/plugins/netbox-sync/tests/`)**:
  - Object-based catalogs for reusable credentials (including vCenter and vulnerability proxy), collector profiles (including MikroTik and multi-vCenter), typed mappings (site keywords, site networks, Ruckus HA groups, default roles, power overrides), and General Settings (including Vulnerability Check Proxy, `VCENTERS`, `VCENTER_SYNC_ENABLED`, `HOST_CABLING_ENABLED`, `HOST_ETHERNET_ENABLED`, and `HOST_ILO_ENABLED`).
  - Read-only worker connection tests for NetBox, AssetExplorer, vCenter, and all collector families.
- **Vulnerabilities (`/plugins/netbox-sync/vulnerabilities/` and `/api/plugins/netbox-sync/vulnerabilities/`)**:
  - Passive CVE correlation (`SyncVulnerabilityJob` and `SyncVulnerabilityProbeJob` on `netbox_sync_plugin.sync`, lock `netbox-sync:vuln-scan`) matching synced custom fields (`cisco_firmware`, `mikrotik_firmware`, `fortigate_firmware`, `fortiweb_firmware`, `ftd_firmware`, `redfish_bios_version`, `storage_firmware`, `san_switch_firmware`, `wlc_firmware`, `unifi_version`, `wap_firmware`, `nvr_firmware`, `cam_firmware`, `platform`, `vc_guest_os`) against external passive advisory feeds.
  - Supports an optional global authenticated HTTP/HTTPS/SOCKS5 proxy (`Settings → Vulnerability Check Proxy`, storing credentials as `VULN_PROXY_AUTH`) decrypted solely inside worker memory.
  - Permissions: `netbox_sync_plugin.view_devicevulnerability` (view UI, Device/VM panels, and read-only REST API), `netbox_sync_plugin.triage_devicevulnerability` (record triage status/notes), `netbox_sync_plugin.run_vulnerabilityscan` (trigger or cancel scans), and `Superuser` (schedule, feed management, and proxy configuration).
  - Run-history access alone does not grant vulnerability access. Grant the vulnerability view permission and the appropriate NetBox device and VM view permissions to operators and MCP service accounts. Findings, counts, detail panels and triage follow those inventory restrictions. Global scan history is available to superusers.
  - Read-only MCP tools `netbox_device_vulnerabilities` and `netbox_vulnerability_summary` expose correlated findings over HTTP GET only.
- **NetBox management command**:
  - `python manage.py netbox_sync run [--skip-assetexplorer | --assetexplorer-only | --device-ip <ip> --device-type <family>]`
  - `python manage.py netbox_sync schedule | cleanup | rotate-credentials`

Production cutover requires separate approval, a backup, and a rollback plan. No production deployment is implied by installing or testing this distribution.

## Read-only MCP service

MCP uses `NETBOX_URL` plus a **separate** `MCP_NETBOX_TOKEN`. It never inherits the synchronization `NETBOX_TOKEN`. Create the MCP token with NetBox `write_enabled=False` and least-privilege object read permissions. `NETBOX_VERIFY_TLS` controls TLS verification and should remain enabled with a trusted certificate in production.

Run one transport:

```bash
netbox-sync-mcp                 # STDIO
netbox-sync-mcp --sse           # SSE
netbox-sync-mcp --http          # Streamable HTTP
```

Backend defaults are `MCP_HOST=127.0.0.1`, `MCP_PORT=8901`, and `MCP_MOUNT_PATH=/mcp`. Preserve the existing reverse proxy so SSE is publicly registered at `/mcp/sse`; do not expose the loopback backend directly. NanoCortex registration remains a remote MCP named `netbox` pointing to the existing TLS endpoint `/mcp/sse`.

MCP tools issue HTTP GET only. They cannot enqueue jobs, run discovery, modify inventory, or access plugin execution services. Keep request errors and credentials server-side; do not expose token values in service command lines, proxy logs, documentation, or NanoCortex configuration.

The legacy launcher remains available as `python netbox-mcp/server.py` and uses the same packaged implementation and `MCP_NETBOX_TOKEN` boundary.

## Disposable acceptance checklist

Before considering production cutover, complete all of the following against NetBox 4.5.1 with test collectors/fixtures only:

1. Install the wheel outside the source checkout; check imports, entry points, static files, templates, and deterministic plugin migration.
2. Start the dedicated worker; enable and schedule a run; confirm exactly one recurring job and no backlog when disabled. Repeat reconciliation while immediate manual jobs are pending and running; prove both survive. Run concurrent manual enqueue/schedule operations and verify PostgreSQL advisory-lock serialization and one active run.
3. Queue a confirmed manual run, reject a duplicate, and verify actual fresh-process discovery followed by AssetExplorer only after main success. Inject an RQ enqueue failure after commit; verify the real `core.Job`/`SyncRun` terminal state, sanitized error feedback, and no queue execution.
4. Verify run/family/issue history, sanitized errors, retention, lock ownership loss, interruption cleanup, and job links.
5. While the worker owns the lock, run `manage.py netbox_sync run` and the explicitly Redis-enabled legacy path; prove neither executes discovery.
6. Verify view-only/run permissions, device-restricted health filters and links, CSRF/confirmation rejection, and a GET-only MCP query.
7. Render Operations at desktop and narrow widths; compare against the approved sage-gray direction and check real/empty/error states. Preserve nonsecret screenshots only as local test artifacts unless separate approval is given.

Record the actual acceptance results. Do not mark the implementation fully accepted or deploy to production while any item remains unverified.

### Recorded result — 2026-11-24

All seven checks above passed against the disposable NetBox 4.5.1 stack with synthetic fixtures. This includes real RQ scheduling/execution and failure paths, PostgreSQL enqueue/reconciliation serialization, Redis ownership and interruption behavior, live permissions, and all three MCP transports. STDIO, SSE `/mcp/sse`, and Streamable HTTP `/mcp/` returned the synthetic inventory through three observed outbound GET requests; the separate database token had `write_enabled=False`, non-GET methods were refused, and the token was not returned.

Seven Operations scenarios passed at 1440 px and 390 px: populated, failed, empty/error, unavailable health, queued, running, and stale heartbeat. All 14 captures had no horizontal overflow or browser errors, used the local sage-gray stylesheet, and matched their state-specific banners and chart assertions. The 14 screenshots were visually inspected; transient response JSON was removed after capture. Generated credentials were absent from retained text artifacts and the built wheel/sdist.

The full suite passed with **516 tests passed, 1 skipped**. `compileall`, wheel/sdist construction, required package-data checks, and `git diff --check` passed. Sanitized local evidence is under Git-ignored `acceptance/results/`; its PowerShell UTF-16 `visual.json` log and build logs are not machine-readable acceptance summaries. Production deployment remains blocked pending separate approval, a backup, and a rollback plan.


## Startup safety and redaction

Standalone `.env` runs fail fast at startup when no scan range is set, when a
range is not a valid CIDR, or when a ranged family lacks its credentials. A
disabled family needs no credentials. Redaction covers every non-placeholder
secret value found in the process environment (names ending `_PASS`,
`_PASSWORD`, `_TOKEN`, `_API_KEY`, `_SECRET` or `_KEY`), plus explicit managed
secrets passed by the worker. Standalone ranges default to empty: a missing
range never falls back to documentation addresses.
