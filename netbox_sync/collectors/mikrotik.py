"""MikroTik RouterOS collector: SSH identity, RouterBOARD serial/model, and version collection."""
import re
import time

import paramiko

from netbox_sync.config import (
    MIKROTIK_PASS, MIKROTIK_PORT, MIKROTIK_USER, log, resolve_collector_profile,
)
from netbox_sync.report import classify_error, record_probe_failure
from netbox_sync.utils import is_port_open


def _parse_kv_output(text):
    out = {}
    for line in (text or "").splitlines():
        if ":" not in line:
            continue
        k, _, v = line.partition(":")
        key = k.strip().lower()
        val = v.strip()
        if key and val:
            out[key] = val
    return out


class MikroTikSession:
    """SSH client for MikroTik RouterOS CLI."""

    def __init__(self, ip, timeout=20, credentials=None, *, port=None):
        self.ip = ip
        creds, resolved_port, _, _ = resolve_collector_profile(
            "mikrotik", ip, (MIKROTIK_USER, MIKROTIK_PASS), MIKROTIK_PORT
        )
        self.port = port or resolved_port
        self.timeout = timeout
        self.username, self.password = credentials or creds
        self.client = paramiko.SSHClient()
        self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        self.client.connect(
            hostname=self.ip,
            port=self.port,
            username=self.username,
            password=self.password,
            timeout=self.timeout,
            allow_agent=False,
            look_for_keys=False,
        )

    def run(self, command):
        _, stdout, stderr = self.client.exec_command(command, timeout=self.timeout)
        out = stdout.read().decode("utf-8", errors="ignore")
        if not out:
            out = stderr.read().decode("utf-8", errors="ignore")
        return out

    def close(self):
        try:
            self.client.close()
        except Exception:
            pass


def probe_mikrotik(ip, retries=2, retry_delay=2):
    """Probe a single IP for MikroTik RouterOS via SSH."""
    _, port, _, _ = resolve_collector_profile(
        "mikrotik", ip, (MIKROTIK_USER, MIKROTIK_PASS), MIKROTIK_PORT
    )
    for attempt in range(1, retries + 1):
        if not is_port_open(ip, port, timeout=3, retries=1):
            if attempt < retries:
                time.sleep(retry_delay)
                continue
            record_probe_failure("MikroTik", ip, "unreachable", f"port {port} closed or timed out")
            return None
        sess = None
        try:
            sess = MikroTikSession(ip, port=port)
            res = _parse_kv_output(sess.run("/system/resource/print"))
            rb = _parse_kv_output(sess.run("/system/routerboard/print"))
            ident = _parse_kv_output(sess.run("/system/identity/print"))
            version_raw = res.get("version") or ""
            version = version_raw.split(" ", 1)[0].strip() if version_raw else None
            model = rb.get("model") or res.get("board-name") or "MikroTik RouterOS"
            serial = rb.get("serial-number") or ""
            hostname = ident.get("name") or f"mikrotik-{ip.replace('.', '-')}"
            if not (version or model or serial):
                raise RuntimeError("RouterOS resource/routerboard returned no identity")
            return {
                "ip": ip,
                "host": f"{ip}:{port}",
                "hostname": hostname,
                "model": model,
                "serial": serial,
                "manufacturer": "MikroTik",
                "firmware": version,
            }
        except Exception as exc:
            if attempt < retries:
                time.sleep(retry_delay)
                continue
            record_probe_failure("MikroTik", ip, classify_error(exc), str(exc))
            return None
        finally:
            if sess is not None:
                sess.close()
    return None


def mikrotik_collect(ip):
    """Collect RouterOS summary details for NetBox sync."""
    probe = probe_mikrotik(ip, retries=1)
    if not probe:
        raise RuntimeError(f"MikroTik probe failed for {ip}")
    return {"summary": probe}
