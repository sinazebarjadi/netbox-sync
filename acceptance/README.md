# Disposable NetBox 4.5.1 acceptance

This Compose project is exclusively for synthetic local acceptance. It publishes NetBox only on `127.0.0.1:18080` by default; PostgreSQL and Redis are not published. Set `NETBOX_SYNC_ACCEPTANCE_HTTP_PORT` to select another loopback port and `NETBOX_SYNC_ACCEPTANCE_PROJECT` to select an isolated project for a fresh run. Do not add production endpoints or credentials.

From the repository root, after building the wheel:

```powershell
python acceptance\prepare.py
docker compose -f acceptance/compose.yaml up -d --wait
docker compose -f acceptance/compose.yaml exec -T netbox /opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py migrate
docker compose -f acceptance/compose.yaml exec -T --user root netbox /opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py collectstatic --no-input
docker compose -f acceptance/compose.yaml exec -T netbox /opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py check
```

Run the native control-center functional checks after the stack is healthy:

```powershell
python acceptance/checks/control_center_runner.py
```

This executes plugin migrations, migration-drift and configuration checks, static collection, synthetic bootstrap, the managed control-center workflow, scheduling and legacy CLI locking, key rotation/missing-key checks, and read-only MCP transports. The control-center workflow covers native permissions/CSRF, confirmed import, worker activation failure/retry, encrypted write-only credentials, redacted history, NetBox/AssetExplorer read-only probes, managed run snapshots, and queued/running cancellation. It writes only local ignored evidence; generated secrets are never printed by the runner. Existing permission and failure harnesses remain available as separate checks. No step marks an unexecuted check as passed.

## Browser matrix

Use a configured project and a separately initialized project with no configuration revisions. Do not reuse a project for a fresh functional gate. With the repository root, `acceptance/checks`, and `acceptance/runtime/playwright` on `PYTHONPATH`, and `PLAYWRIGHT_BROWSERS_PATH` set to `acceptance/runtime/browsers`, run:

```powershell
$env:NETBOX_SYNC_ACCEPTANCE_URL = 'http://127.0.0.1:18095'
$env:NETBOX_SYNC_ACCEPTANCE_PROJECT = 'netbox-sync-cc-9e92f2-verification-gate'
$env:COMPOSE_PROJECT_NAME = $env:NETBOX_SYNC_ACCEPTANCE_PROJECT
$env:NETBOX_SYNC_ACCEPTANCE_HTTP_PORT = '18095'
$env:NETBOX_SYNC_VISUAL_EMPTY_URL = 'http://127.0.0.1:18097'
$env:NETBOX_SYNC_VISUAL_EMPTY_PROJECT = 'netbox-sync-cc-9e92f2-visual-final-empty'
docker compose --project-name $env:NETBOX_SYNC_ACCEPTANCE_PROJECT -f acceptance/compose.yaml exec -T netbox /opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py collectstatic --no-input
docker compose --project-name $env:NETBOX_SYNC_VISUAL_EMPTY_PROJECT -f acceptance/compose.yaml exec -T netbox /opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py collectstatic --no-input
python acceptance/checks/control_center_visual.py
```

The real Playwright session covers empty, pending, validation-error, connection-error, configured, and cancelled states at 1440 and 390 pixels. It asserts native shell markup, nonempty loaded plugin stylesheets, accessible form controls and errors, HTTP results, no page JavaScript errors, no horizontal overflow, and no generated secret values in the DOM. It also retains 68 full-page screenshots in the ignored results directory. Run `collectstatic` after recreating either container because NetBox's static directory is container-local. Automated browser assertions are not a substitute for aesthetic image review.

## Observed local results

- Fresh project `netbox-sync-cc-9e92f2-verification-gate` on loopback port 18095 completed all 12 serialized functional phases: migrations, system check, migration drift, static collection, bootstrap, control-center checks, scheduling, legacy CLI locking, rotated fresh worker, missing-key handling, post-rotation bootstrap, and GET-only MCP over stdio and streamable HTTP.
- The control-center checks observed confirmed import, activation failure/retry, blank-secret retention with encryption and redacted diffs, synthetic read-only probes, run credential snapshots, terminal queued/running cancellation without rollback, and credential rotation preserving eight version values and snapshots.
- The real-browser matrix passed all 68 automated text, DOM, accessibility, and layout checks across empty, pending, validation-error, connection-error, configured, and cancelled states at 1440 and 390 pixels. All 68 expected nonempty screenshot files were retained. The images were not opened or inspected, so no aesthetic visual review or production acceptance is claimed.
- Full host regression: 729 passed, 1 skipped (opt-in live MCP E2E). Python compilation, wheel/sdist build, package asset/dependency checks, migration drift, NetBox system checks, and `git diff --check` passed.
- Retained evidence and rebuilt wheel/sdist scans found no generated secret values. Evidence is under ignored `acceptance/results/`; it is not staged or committed.

Runtime environment, generated synthetic administrator credentials, and results are Git-ignored. To completely dispose of this project's containers and volumes:

```powershell
docker compose -f acceptance/compose.yaml down -v --remove-orphans
```
