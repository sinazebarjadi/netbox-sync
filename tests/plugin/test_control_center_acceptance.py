"""Disposable control-center acceptance uses generated, ignored secrets only."""
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def test_control_center_acceptance_assets_exist():
    check = ROOT / "acceptance" / "checks" / "control_center.py"
    assert check.is_file()
    content = check.read_text(encoding="utf-8")
    assert "NETBOX_SYNC_ACCEPTANCE_URL" in content
    assert "manage.py" not in content  # container orchestration owns management commands
    assert "def main(" in content
    assert '"/plugins/netbox-sync/tests/"' in content
    assert '"/plugins/netbox-sync/settings/tests/"' not in content
    assert 'route.endswith("/import/") and SyncConfigurationRevision.objects.exists()' in content
    assert 'assert denied.status_code == 404' in content
    assert 'assert normal.get(route).status_code == 404' in content
    assert 'for name in revision.credential_names' in content
    assert 'name.endswith(("TOKEN", "PASS", "KEY"))' not in content
    assert 'install_activation_fixture()' not in content
    fixture = (ROOT / "acceptance" / "checks" / "sitecustomize.py").read_text(encoding="utf-8")
    assert 'from django.db.backends.signals import connection_created' not in fixture
    assert 'from rq.worker import Worker' in fixture
    assert 'original_perform_job = Worker.perform_job' in fixture
    assert 'install_activation_fixture()' in fixture
    assert 'return original_perform_job(self, job, queue)' in fixture
    assert 'Worker.perform_job = perform_job_with_fixtures' in fixture


def test_control_center_acceptance_loads_secrets_from_ignored_runtime():
    prepare = (ROOT / "acceptance" / "prepare.py").read_text(encoding="utf-8")
    check = (ROOT / "acceptance" / "checks" / "control_center.py").read_text(encoding="utf-8")
    compose = (ROOT / "acceptance" / "compose.yaml").read_text(encoding="utf-8")
    assert "NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY" in prepare
    assert "NETBOX_SYNC_ENCRYPTION_KEYS" in prepare
    assert "Fernet.generate_key" in prepare
    assert "credentials.json" in check
    assert "dotenv" not in check
    assert "runtime/netbox.env" in compose
    ignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
    assert "acceptance/runtime/" in ignore and "acceptance/results/" in ignore


def test_acceptance_netbox_user_can_collect_plugin_static_assets():
    dockerfile = (ROOT / "acceptance" / "Dockerfile").read_text(encoding="utf-8")
    assert "chown netbox:root /opt/netbox/netbox/static" in dockerfile
    assert dockerfile.rstrip().endswith("USER netbox:root")


def test_control_center_runner_applies_rotation_and_checks_missing_key_in_one_off_worker():
    runner = (ROOT / "acceptance" / "checks" / "control_center_runner.py").read_text(encoding="utf-8")
    assert '"--project-name"' in runner
    assert 'def apply_rotation(' in runner
    assert '"up", "-d", "--wait", "netbox", "worker"' in runner
    assert 'NETBOX_SYNC_ENCRYPTION_KEYS=' in runner
    assert 'NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY=' in runner
    assert '"rotation.json"' in runner
    assert '"run", "--rm", "--no-deps", "worker"' in runner
    assert 'env_file=ROTATED_ENV' in runner
    assert 'env_file=MISSING_ENV' in runner
    assert 'environment["NETBOX_SYNC_CONTROL_CENTER_PHASE"] = "rotated"' in runner
    assert 'environment["NETBOX_SYNC_CONTROL_CENTER_PHASE"] = "missing"' in runner
    compose = (ROOT / "acceptance" / "compose.yaml").read_text(encoding="utf-8")
    assert "${NETBOX_SYNC_ACCEPTANCE_ENV_FILE:-runtime/netbox.env}" in compose
    assert "127.0.0.1:${NETBOX_SYNC_ACCEPTANCE_HTTP_PORT:-18080}:8080" in compose
    assert "./runtime/control/${COMPOSE_PROJECT_NAME:-netbox-sync-acceptance}:/opt/netbox-sync-control" in compose
    assert "COMPOSE_PROJECT_NAME: ${COMPOSE_PROJECT_NAME:-netbox-sync-acceptance}" in compose
    assert 'environment["NETBOX_SYNC_ACCEPTANCE_ENV_FILE"] = str(ROTATED_ENV)' in runner
    assert "'__name__': 'netbox_sync_control_center'" in runner
    assert "namespace['main']()" in runner
    assert 'CONTROL = RUNTIME / "control" / PROJECT' in runner
    assert 'PROJECT = os.environ.get("COMPOSE_PROJECT_NAME"' in runner
    assert runner.index("apply_rotation(") < runner.index('env_file=ROTATED_ENV')
    assert 'shell("scheduling.py", "scheduling")' in runner
    assert 'shell("locking.py", "legacy-cli-locking")' in runner
    assert 'def wait_for_initialized_database(' in runner
    assert '"showmigrations", "--plan"' in runner
    assert 'not any(\n                line.startswith("[ ]")' in runner
    assert 'wait_for_initialized_database()' in runner


def test_disposable_bootstrap_uses_netbox_45_token_storage():
    bootstrap = (ROOT / "acceptance" / "checks" / "bootstrap.py").read_text(encoding="utf-8")
    assert bootstrap.count("token=os.environ") == 2
    assert "plaintext=os.environ" not in bootstrap
    assert "Token.objects.filter(user=admin, version=1).delete()" in bootstrap


def test_visual_scenarios_create_real_validation_and_credential_lock_errors():
    scenarios = (ROOT / "acceptance" / "checks" / "control_center_scenarios.py").read_text(encoding="utf-8")
    assert 'revision.status = "active"' not in scenarios
    assert 'credential_names=["not-a-credential-name"]' in scenarios
    assert 'ConnectionTestService().execute(check)' in scenarios
    assert "invalid-revisions.json" in scenarios
    visual = (ROOT / "acceptance" / "checks" / "control_center_visual.py").read_text(encoding="utf-8")
    assert 'invalid_versions = json.loads(' in visual
    assert 'scenario_base + route + "?revision=" + invalid_versions[label]' in visual
    assert 'assert response.status == 200' in visual
    assert "prepare_credential_failure(actor)" in scenarios
    assert 'for scenario in ("empty", "pending", "error", "connection-error", "configured", "cancelled"):' in visual


def test_cancelled_visual_selects_and_asserts_the_actual_cancelled_run():
    scenarios = (ROOT / "acceptance" / "checks" / "control_center_scenarios.py").read_text(encoding="utf-8")
    visual = (ROOT / "acceptance" / "checks" / "control_center_visual.py").read_text(encoding="utf-8")
    assert 'cancelled-run.json' in scenarios
    assert 'route += "?run=" + cancelled_run_id' in visual
    assert 'page.locator(\'section[aria-label="Synchronization status"]\').inner_text().lower()' in visual
    assert 'assert selected_run.status == "cancelled"' in scenarios


def test_control_center_visual_covers_native_pages_states_and_viewports():
    visual = (ROOT / "acceptance" / "checks" / "control_center_visual.py").read_text(encoding="utf-8")
    for route in ("settings/general", "settings/collectors", "settings/mappings",
                  "settings/credentials", "settings/import", "settings/history",
                  "netbox-sync/tests", "operations"):
        assert route in visual
    for scenario in ("empty", "pending", "error", "configured", "cancelled"):
        assert f'"{scenario}"' in visual
    assert "(1440, 390)" in visual
    assert 'invalid_field = {' not in visual
    assert 'not-a-valid-value' not in visual
    assert 'invalid_versions = {' not in visual or 'invalid_versions = {}' in visual
    assert 'invalid_versions[label]' in visual
    assert 'assert response.status == 200' in visual
    for assertion in ("scrollWidth", "base/layout", "get_by_label", "assert_nonsecret",
                      "full_page=True", "pageerror"):
        assert assertion in visual
    assert "page.route(" not in visual
    assert "route.fulfill(" not in visual
    assert 'page.get_by_label("Password").fill(CREDENTIALS["password"])' in visual
    assert 'if scenario == "error":\n                        page = context.new_page()' in visual
    assert 'else:\n                        page.close()\n                        context.close()' not in visual
    assert 'labels = tuple(ROUTES) if scenario == "empty" else tuple(ROUTES)' in visual
    assert 'def assert_accessible_fields(' in visual
    assert 'page.get_by_role("combobox", name=label_text).and_(' in visual
    assert 'page.locator(f"#{field_id}-ts-control"))' in visual
    assert 'def wait_for_native_enhancements(' in visual
    assert 'wait_for_native_enhancements(page)' in visual
    assert 'page.locator(f\'label[for="{field_id}"]\').count() >= 1, field_id' not in visual
    assert 'def assert_plugin_stylesheet_loaded(page):' in visual
    assert 'link[href*="/static/netbox_sync_plugin/"]' in visual
    assert 'links.every(link => link.sheet && link.sheet.cssRules.length > 0)' in visual
    assert 'assert_plugin_stylesheet_loaded(page)' in visual
    assert 'page.locator("#id_confirm").check()' in visual


def test_control_center_acceptance_has_no_destructive_or_production_actions():
    harness = "\n".join(path.read_text(encoding="utf-8").lower()
                        for path in (ROOT / "acceptance").rglob("*.py")
                        if "runtime" not in path.parts)
    for forbidden in ("drop database", "delete all", "wipe", "hdd", "production.netbox"):
        assert forbidden not in harness
    for template in (ROOT / "netbox_sync_plugin" / "templates").rglob("*.html"):
        content = template.read_text(encoding="utf-8").lower()
        assert "delete all" not in content and "wipe" not in content
        assert "manual-offline" not in content and "hdd" not in content
