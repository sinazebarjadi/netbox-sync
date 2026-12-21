"""Real authenticated NetBox 4.5.1 control-center visual inspection.

Run from the host with ignored Playwright/runtime paths configured. Scenario
state is created by control_center_scenarios.py in the disposable container;
this script never intercepts, replaces, or embeds application HTML.
"""
import json
import os
from pathlib import Path
import subprocess

from playwright.sync_api import sync_playwright


ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results" / "control-center-visual"
RESULTS.mkdir(parents=True, exist_ok=True)
BASE = os.environ.get("NETBOX_SYNC_ACCEPTANCE_URL", "http://127.0.0.1:18081").rstrip("/")
PROJECT = os.environ.get("NETBOX_SYNC_ACCEPTANCE_PROJECT", "netbox-sync-cc-9e92f2-final")
CREDENTIALS = json.loads((ROOT / "runtime" / "credentials.json").read_text(encoding="utf-8"))
SECRET_VALUES = [CREDENTIALS["password"], "fixture-user"]
for line in (ROOT / "runtime" / "netbox.env").read_text(encoding="utf-8").splitlines():
    if "=" not in line:
        continue
    from netbox_sync_plugin.config_schema import SECRET_SPECS
    name, value = line.split("=", 1)
    if name in SECRET_SPECS or name in (
            "MCP_NETBOX_TOKEN", "SECRET_KEY", "API_TOKEN_PEPPER_1", "DB_PASSWORD",
            "NETBOX_SYNC_ENCRYPTION_KEYS", "NETBOX_SYNC_ORIGINAL_ENCRYPTION_KEYS"):
        SECRET_VALUES.append(value)
for runtime_file in (ROOT / "runtime").glob("*.env"):
    for line in runtime_file.read_text(encoding="utf-8").splitlines():
        if line.startswith(("NETBOX_SYNC_ENCRYPTION_KEYS=", "NETBOX_SYNC_ORIGINAL_ENCRYPTION_KEYS=")):
            SECRET_VALUES.extend(json.loads(line.split("=", 1)[1]).values())
# base/layout is the native shell extended by every page, not a standalone UI.
NATIVE_TEMPLATE = "base/layout.html"
ROUTES = {
    "general": "/plugins/netbox-sync/settings/general/",
    "collectors": "/plugins/netbox-sync/settings/collectors/",
    "mappings": "/plugins/netbox-sync/settings/mappings/",
    "credentials": "/plugins/netbox-sync/settings/credentials/",
    "history": "/plugins/netbox-sync/settings/history/",
    "import": "/plugins/netbox-sync/settings/import/",
    "tests": "/plugins/netbox-sync/tests/",
    "operations": "/plugins/netbox-sync/operations/",
}


def assert_nonsecret(content):
    assert all(value not in content for value in SECRET_VALUES if value)


def prepare(scenario):
    project = os.environ["NETBOX_SYNC_VISUAL_EMPTY_PROJECT"] if scenario == "empty" else PROJECT
    base = os.environ["NETBOX_SYNC_VISUAL_EMPTY_URL"] if scenario == "empty" else BASE
    completed = subprocess.run([
        "docker", "compose", "--project-name", project, "-f", str(ROOT / "compose.yaml"),
        "exec", "-T", "-e", f"NETBOX_SYNC_VISUAL_SCENARIO={scenario}", "netbox",
        "/opt/netbox/venv/bin/python", "/opt/netbox/netbox/manage.py", "shell", "-c",
        "namespace = {'__name__': 'netbox_sync_visual_scenarios'}; "
        "exec(open('/opt/netbox-sync-acceptance/control_center_scenarios.py').read(), namespace); "
        "namespace['main']()"], cwd=ROOT.parent, capture_output=True, text=True,
        encoding="utf-8", errors="replace")
    (RESULTS / f"prepare-{scenario}.log").write_text(
        completed.stdout + completed.stderr, encoding="utf-8")
    if completed.returncode:
        raise AssertionError(f"Disposable visual scenario preparation failed: {scenario}")
    return base


def assert_accessible_fields(page):
    fields = page.locator(
        "input:not([type=hidden]):not([type=checkbox]):not([type=radio]):not([type=submit]), "
        "select, textarea").all()
    for field in fields:
        field_id = field.get_attribute("id")
        if not field_id:
            continue
        if field.evaluate("node => node.labels && node.labels.length"):
            continue
        # NetBox enhances selects with TomSelect: it hides the original select,
        # moves the label to a visible combobox and connects aria-labelledby.
        label = page.locator(f"#{field_id}-ts-label")
        assert label.count() == 1, field_id
        label_text = label.inner_text().strip()
        # Other filters can share this label. Intersect by this field's
        # generated control ID so the assertion addresses only its own widget.
        comboboxes = page.get_by_role("combobox", name=label_text).and_(
            page.locator(f"#{field_id}-ts-control"))
        assert comboboxes.count() == 1, field_id


def wait_for_native_enhancements(page):
    # NetBox inserts TomSelect controls asynchronously after DOM initialization.
    page.wait_for_function(
        "Array.from(document.querySelectorAll('select.tomselected'))"
        ".every(select => select.parentElement.querySelector('.ts-control'))")


def assert_plugin_stylesheet_loaded(page):
    # A missing static asset otherwise degrades silently to unstyled NetBox
    # markup and must not be misreported as a product layout failure.
    loaded = page.evaluate("""() => {
        const links = Array.from(document.querySelectorAll('link[href*="/static/netbox_sync_plugin/"]'));
        return links.length > 0 && links.every(link => link.sheet && link.sheet.cssRules.length > 0);
    }""")
    assert loaded, f"Plugin stylesheet missing, inaccessible, or empty: {page.url}"


def capture(context, base, route, scenario, label, width, *, expected_status=200,
            cancelled_run_id=None):
    page = context.new_page()
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    response = page.goto(base + route, wait_until="networkidle")
    assert response.status == expected_status, (route, response.status)
    wait_for_native_enhancements(page)
    assert_plugin_stylesheet_loaded(page)
    content = page.content()
    assert_nonsecret(content)
    assert page.locator("main.control-center, main.sync-operations").count() == 1
    assert page.locator("header, nav").count() >= 1
    assert page.locator("h1").first.inner_text().strip()
    assert_accessible_fields(page)
    if not page.evaluate("document.documentElement.scrollWidth <= innerWidth"):
        raise AssertionError({
            "route": route, "width": width,
            "dimensions": page.evaluate(
                "({viewport: innerWidth, document: document.documentElement.scrollWidth})"),
            "elements": page.evaluate(
                "Array.from(document.querySelectorAll('body *'))"
                ".filter(node => node.getBoundingClientRect().right > innerWidth + 1)"
                ".slice(0, 12).map(node => ({tag: node.tagName, id: node.id, "
                "classes: typeof node.className === 'string' ? node.className : '', "
                "right: Math.round(node.getBoundingClientRect().right), "
                "width: Math.round(node.getBoundingClientRect().width)}))"),
        })
    assert not errors, errors
    if scenario == "error" and label == "general":
        assert page.locator(".errorlist").count() >= 1
    if label == "tests" and scenario == "configured":
        assert "Connection check succeeded." in page.locator("main").inner_text()
    if label == "operations" and scenario == "cancelled":
        selected_run = page.locator("#sync-run-select")
        assert selected_run.input_value() == route.split("?run=", 1)[1]
        selected_details = page.locator('section[aria-label="Synchronization status"]').inner_text().lower()
        assert "cancelled" in selected_details, selected_details
        assert f"selected run cancelled" in selected_details
        assert f"run #{cancelled_run_id}" in selected_details
    if scenario == "connection-error":
        assert "Connection check could not be completed." in page.locator("main").inner_text()
    if scenario == "error":
        assert page.locator(".errorlist").count() >= 1
    name = f"{scenario}-{label}-{width}.png"
    page.screenshot(path=RESULTS / name, full_page=True)
    page.close()
    return {"scenario": scenario, "page": label, "width": width,
            "screenshot": name, "overflow": False, "native_shell": True}


def main():
    evidence = []
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        page = browser.new_page()
        page.goto(BASE + "/login/", wait_until="networkidle")
        page.get_by_label("Username").fill(CREDENTIALS["username"])
        page.get_by_label("Password").fill(CREDENTIALS["password"])
        page.get_by_role("button", name="Sign In").click()
        page.wait_for_url(BASE + "/")
        authentication = page.context.storage_state()
        page.close()
        empty_authentication = None
        if os.environ.get("NETBOX_SYNC_VISUAL_EMPTY_URL"):
            empty_base = os.environ["NETBOX_SYNC_VISUAL_EMPTY_URL"].rstrip("/")
            page = browser.new_page()
            page.goto(empty_base + "/login/", wait_until="networkidle")
            page.get_by_label("Username").fill(CREDENTIALS["username"])
            page.get_by_label("Password").fill(CREDENTIALS["password"])
            page.get_by_role("button", name="Sign In").click()
            page.wait_for_url(empty_base + "/")
            empty_authentication = page.context.storage_state()
            page.close()
        for scenario in ("empty", "pending", "error", "connection-error", "configured", "cancelled"):
            scenario_base = prepare("error" if scenario == "connection-error" else scenario)
            scenario_authentication = empty_authentication if scenario == "empty" else authentication
            invalid_versions = {}
            if scenario == "error":
                output = subprocess.check_output([
                    "docker", "compose", "--project-name", PROJECT, "-f", str(ROOT / "compose.yaml"),
                    "exec", "-T", "netbox", "cat",
                    "/opt/netbox-sync-control/invalid-revisions.json"], cwd=ROOT.parent,
                    text=True, encoding="utf-8", errors="replace")
                invalid_versions = json.loads(output)
            labels = tuple(ROUTES) if scenario == "empty" else tuple(ROUTES)
            if scenario != "empty":
                labels = tuple(label for label in labels if label != "import")
            if scenario == "error":
                labels = ("general", "collectors", "mappings", "credentials")
            elif scenario == "connection-error":
                labels = ("tests",)
            cancelled_run_id = None
            if scenario == "cancelled":
                output = subprocess.check_output([
                    "docker", "compose", "--project-name", PROJECT, "-f", str(ROOT / "compose.yaml"),
                    "exec", "-T", "netbox", "cat",
                    "/opt/netbox-sync-control/cancelled-run.json"], cwd=ROOT.parent,
                    text=True, encoding="utf-8", errors="replace")
                cancelled_run_id = str(json.loads(output)["id"])
            for label in labels:
                route = ROUTES[label]
                if label == "operations" and scenario == "cancelled":
                    route += "?run=" + cancelled_run_id
                for width in (1440, 390):
                    context = browser.new_context(storage_state=scenario_authentication,
                                                  viewport={"width": width, "height": 1000})
                    page = None
                    if scenario == "error":
                        page = context.new_page()
                        response = page.goto(
                            scenario_base + route + "?revision=" + invalid_versions[label],
                            wait_until="networkidle")
                        # Invalid saved snapshots never bypass configuration
                        # authorization; the normal POST rejects them with
                        # bounded public errors and persists no new revision.
                        assert response.status == 200, (label, response.status, response.text[:500])
                        page.locator('input[name="base_revision_id"]').evaluate(
                            "(node, value) => node.value = value", invalid_versions[label])
                        if label == "mappings":
                            keyword = page.locator("#id_SITE_KEYWORD_MAP")
                            keyword.fill(keyword.input_value() + ",keyword:Site, B")
                        button = "Replace entered credentials" if label == "credentials" else "Save"
                        if label == "credentials":
                            page.locator("#id_confirm").check()
                        with page.expect_navigation(wait_until="networkidle") as submission:
                            page.get_by_role("button", name=button).click()
                        submitted_response = submission.value
                        wait_for_native_enhancements(page)
                        assert_plugin_stylesheet_loaded(page)
                        if page.locator(".errorlist").count() == 0:
                            raise AssertionError({
                                "page": label, "width": width,
                                "initial_status": response.status,
                                "submitted_status": submitted_response.status if submitted_response else None,
                                "url": page.url,
                                "main_text": page.locator("main").inner_text()[:3000]})
                        if label == "credentials":
                            assert "Configuration changed since it was opened." in page.locator("main").inner_text()
                        content = page.content()
                        assert_nonsecret(content)
                        assert page.locator(".errorlist").count() >= 1
                        assert page.locator("main.control-center").count() == 1
                        assert_accessible_fields(page)
                        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), (label, width)
                        name = f"{scenario}-{label}-{width}.png"
                        page.screenshot(path=RESULTS / name, full_page=True)
                        evidence.append({"scenario": scenario, "page": label, "width": width,
                                         "screenshot": name, "overflow": False, "native_shell": True})
                    else:
                        evidence.append(capture(
                            context, scenario_base, route, scenario, label, width,
                            cancelled_run_id=cancelled_run_id))
                        context.close()
                        continue
                    page.close()
                    context.close()
        browser.close()
    expected = {
        f"{scenario}-{label}-{width}.png"
        for scenario, labels in (
            ("empty", tuple(ROUTES)),
            ("pending", tuple(label for label in ROUTES if label != "import")),
            ("error", ("general", "collectors", "mappings", "credentials")),
            ("connection-error", ("tests",)),
            ("configured", tuple(label for label in ROUTES if label != "import")),
            ("cancelled", tuple(label for label in ROUTES if label != "import")),
        )
        for label in labels for width in (1440, 390)
    }
    actual = {item["screenshot"] for item in evidence}
    assert actual == expected, {"missing": sorted(expected - actual), "unexpected": sorted(actual - expected)}
    for item in evidence:
        assert (RESULTS / item["screenshot"]).stat().st_size > 0
    (RESULTS / "evidence.json").write_text(json.dumps(evidence, indent=2), encoding="utf-8")
    print(json.dumps({"screenshots": len(evidence), "text_checks_passed": len(evidence),
                      "visual_image_review": "not performed",
                      "results": str(RESULTS)}))


if __name__ == "__main__":
    main()
