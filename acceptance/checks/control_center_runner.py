"""Host-side disposable acceptance orchestration; never reads production env."""
import json
import os
from pathlib import Path
import subprocess
import time


ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"
RUNTIME = ROOT / "runtime"
PROJECT = os.environ.get("COMPOSE_PROJECT_NAME") or os.environ.get(
    "NETBOX_SYNC_ACCEPTANCE_PROJECT", "netbox-sync-cc-9e92f2")
CONTROL = RUNTIME / "control" / PROJECT
COMPOSE = ["docker", "compose", "--project-name", PROJECT, "-f", str(ROOT / "compose.yaml")]
MANAGE = "/opt/netbox/netbox/manage.py"
PYTHON = "/opt/netbox/venv/bin/python"
ORIGINAL_ENV = RUNTIME / "netbox.env"
ROTATED_ENV = RUNTIME / "rotated.env"
MISSING_ENV = RUNTIME / "missing-key.env"


def compose(arguments, *, capture=True, environment=None, env_file=None):
    command = list(COMPOSE)
    if env_file is not None:
        command.extend(["--env-file", str(env_file)])
    return subprocess.run(
        [*command, *arguments], cwd=ROOT.parent, env=environment,
        text=True, encoding="utf-8", errors="replace", capture_output=capture)


def execute(arguments, name, *, service="netbox", capture=True):
    completed = compose(["exec", "-T", service, *arguments], capture=capture)
    if capture:
        # Retained locally for diagnosis; secret inspection is a separate gate.
        (RESULTS / f"{name}.log").write_text(
            completed.stdout + completed.stderr, encoding="utf-8")
    if completed.returncode:
        raise RuntimeError(f"Disposable acceptance step failed: {name}")
    return completed


def harness_invocation(script, *, entry_point=False):
    path = f"/opt/netbox-sync-acceptance/{script}"
    if not entry_point:
        return f"exec(open('{path}').read())"
    return (f"namespace = {{'__name__': 'netbox_sync_control_center'}}; "
            f"exec(open('{path}').read(), namespace); namespace['main']()")


def shell(script, name, *, service="netbox", entry_point=False):
    return execute(
        [PYTHON, MANAGE, "shell", "-c", harness_invocation(script, entry_point=entry_point)],
        name, service=service)


def wait_for_initialized_database(timeout=300):
    """NetBox's login healthcheck can pass before its first migrations finish."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        completed = compose([
            "exec", "-T", "netbox", PYTHON, MANAGE, "showmigrations", "--plan"])
        if completed.returncode == 0 and not any(
                line.startswith("[ ]") for line in completed.stdout.splitlines()):
            (RESULTS / "database-ready.log").write_text(
                completed.stdout + completed.stderr, encoding="utf-8")
            return
        time.sleep(2)
    raise RuntimeError("Disposable NetBox database initialization did not finish")


def environment_with_keys(key_map, active):
    lines = []
    for line in ORIGINAL_ENV.read_text(encoding="utf-8").splitlines():
        if not line.startswith(("NETBOX_SYNC_ENCRYPTION_KEYS=", "NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY=")):
            lines.append(line)
    lines.extend([
        "NETBOX_SYNC_ENCRYPTION_KEYS=" + json.dumps(key_map, separators=(",", ":")),
        f"NETBOX_SYNC_ACTIVE_ENCRYPTION_KEY={active}",
    ])
    return "\n".join(lines) + "\n"


def apply_rotation():
    rotation = json.loads((CONTROL / "rotation.json").read_text(encoding="utf-8"))
    ROTATED_ENV.write_text(environment_with_keys(rotation["keys"], rotation["active"]), encoding="utf-8")
    environment = dict(os.environ)
    environment["NETBOX_SYNC_ACCEPTANCE_ENV_FILE"] = str(ROTATED_ENV)
    completed = compose([
        "up", "-d", "--wait", "netbox", "worker"], capture=True, environment=environment)
    (RESULTS / "rotation-restart.log").write_text(
        completed.stdout + completed.stderr, encoding="utf-8")
    if completed.returncode:
        raise RuntimeError("Disposable rotated web/worker restart failed")
    environment["NETBOX_SYNC_CONTROL_CENTER_PHASE"] = "rotated"
    completed = compose([
        "run", "--rm", "--no-deps", "worker",
        PYTHON, MANAGE, "shell", "-c",
        harness_invocation("control_center.py", entry_point=True)],
        capture=True, environment=environment, env_file=ROTATED_ENV)
    (RESULTS / "rotated-fresh-worker.log").write_text(
        completed.stdout + completed.stderr, encoding="utf-8")
    if completed.returncode:
        raise RuntimeError("Disposable fresh-process rotated-key check failed")
    environment["NETBOX_SYNC_CONTROL_CENTER_PHASE"] = "missing"
    # Simulate a lost encryption key: the active key (acceptance-primary) is
    # absent from the key map, so CredentialStore.__init__ raises
    # ImproperlyConfigured and the command returns a generic failure.
    rotated_keys = json.loads(ROTATED_ENV.read_text(encoding="utf-8").split(
        "NETBOX_SYNC_ENCRYPTION_KEYS=", 1)[1].splitlines()[0])
    missing_keys = {k: v for k, v in rotated_keys.items() if k != "acceptance-primary"}
    MISSING_ENV.write_text(environment_with_keys(missing_keys, "acceptance-primary"), encoding="utf-8")
    environment["NETBOX_SYNC_ACCEPTANCE_ENV_FILE"] = str(MISSING_ENV)
    completed = compose([
        "run", "--rm", "--no-deps", "worker",
        PYTHON, MANAGE, "shell", "-c",
        harness_invocation("control_center.py", entry_point=True)],
        capture=True, environment=environment, env_file=MISSING_ENV)
    (RESULTS / "missing-key.log").write_text(
        completed.stdout + completed.stderr, encoding="utf-8")
    if completed.returncode:
        raise RuntimeError("Disposable fresh-process missing-key check failed")


def main():
    RESULTS.mkdir(exist_ok=True)
    CONTROL.mkdir(parents=True, exist_ok=True)
    wait_for_initialized_database()
    executed = []
    for action, name in (
        (["migrate", "netbox_sync_plugin"], "migrate"),
        (["check"], "check"),
        (["makemigrations", "netbox_sync_plugin", "--check", "--dry-run"], "migration-drift"),
        (["collectstatic", "--no-input"], "collectstatic"),
    ):
        execute([PYTHON, MANAGE, *action], name)
        executed.append(name)
    shell("bootstrap.py", "bootstrap")
    executed.append("bootstrap")
    shell("control_center.py", "control-center", entry_point=True)
    executed.append("control-center")
    shell("scheduling.py", "scheduling")
    executed.append("scheduling")
    shell("locking.py", "legacy-cli-locking")
    executed.append("legacy-cli-locking")
    apply_rotation()
    executed.extend(("rotated-fresh-worker", "missing-key"))
    # Rotation restarts services with a regenerated env; re-bootstrap tokens
    # so the MCP plaintext lookup matches the current container environment.
    shell("bootstrap.py", "bootstrap-post-rotation")
    executed.append("bootstrap-post-rotation")
    shell("mcp_transports.py", "mcp")
    executed.append("mcp")
    print(json.dumps({"executed": executed, "results_directory": "acceptance/results/"}))


if __name__ == "__main__":
    main()
