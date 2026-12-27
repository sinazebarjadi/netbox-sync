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


def _parse_ros_detail_blocks(text):
    """Parse RouterOS `print detail without-paging` output into a list of dicts."""
    blocks = []
    cur = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("Flags:"):
            continue
        if re.match(r"^\d+\s+", line):
            if cur:
                blocks.append(" ".join(cur))
            cur = [line]
        else:
            if cur:
                cur.append(line)
            else:
                cur = [line]
    if cur:
        blocks.append(" ".join(cur))

    items = []
    kv_re = re.compile(r'([A-Za-z0-9_.-]+)=("(?:[^"\\]|\\.)*"|\S+)')
    for blk in blocks:
        d = {}
        flag_m = re.match(r"^\d+\s+([RXDA*]*)\s+", blk)
        if flag_m and flag_m.group(1):
            d["_flags"] = flag_m.group(1)
        for m in kv_re.finditer(blk):
            val = m.group(2)
            if val.startswith('"') and val.endswith('"'):
                val = val[1:-1]
            d[m.group(1).lower()] = val
        if d:
            items.append(d)
    return items


def _parse_mikrotik_tunnels(peers_txt, profiles_txt, proposals_txt, active_txt, gre_txt=""):
    """Normalize RouterOS IPsec peer + GRE tunnel definitions into vpn_sync dicts."""
    from netbox_sync.vpn_sync import norm_auth, norm_dh, norm_enc

    profiles = {p.get("name"): p for p in _parse_ros_detail_blocks(profiles_txt) if p.get("name")}
    proposals = [p for p in _parse_ros_detail_blocks(proposals_txt) if "X" not in p.get("_flags", "")]
    active_remotes = {
        str(a.get("remote-address") or a.get("peer-address") or "").split("/", 1)[0].strip()
        for a in _parse_ros_detail_blocks(active_txt)
    }

    ipsec_prop = None
    if proposals:
        pr = proposals[0]
        enc = None
        for tok in str(pr.get("enc-algorithms") or "").split(","):
            enc = norm_enc(tok)
            if enc:
                break
        auth = None
        for tok in str(pr.get("auth-algorithms") or "").split(","):
            auth = norm_auth(tok)
            if auth:
                break
        if enc:
            ipsec_prop = {
                "mode": "esp",
                "encryption": enc,
                "authentication": auth,
                "pfs_group": norm_dh(pr.get("pfs-group")),
                "lifetime_seconds": pr.get("lifetime"),
            }

    tunnels = []
    for peer in _parse_ros_detail_blocks(peers_txt):
        addr_raw = str(peer.get("address") or "").strip()
        remote_ip = addr_raw.split("/", 1)[0].strip()
        if not remote_ip or remote_ip in ("0.0.0.0", "::"):
            continue
        if peer.get("passive") == "yes" and addr_raw.endswith("/0"):
            continue
        name = (peer.get("name") or f"ipsec-{remote_ip}").strip()
        disabled = ("X" in peer.get("_flags", "")) or (peer.get("disabled") == "yes")
        prof = profiles.get(peer.get("profile") or "default") or {}
        ike_enc = None
        for tok in str(prof.get("enc-algorithm") or "").split(","):
            ike_enc = norm_enc(tok)
            if ike_enc:
                break
        ike_auth = norm_auth(prof.get("hash-algorithm"))
        ike_dh = norm_dh(prof.get("dh-group"))
        exch = str(peer.get("exchange-mode") or "ike2").strip().lower()
        ike_ver = 2 if exch == "ike2" else 1
        ike = None
        if ike_enc and ike_dh:
            ike = {
                "version": ike_ver,
                "mode": "aggressive" if "aggr" in exch else "main",
                "auth_method": "preshared-keys",
                "encryption": ike_enc,
                "authentication": ike_auth,
                "dh_group": ike_dh,
                "lifetime": prof.get("lifetime"),
            }
        local_ip = str(peer.get("local-address") or "").split("/", 1)[0].strip()
        sa_up = remote_ip in active_remotes
        tunnels.append({
            "name": name,
            "group": "MikroTik VPN",
            "encapsulation": "ipsec-tunnel",
            "status": "disabled" if disabled else "active",
            "description": f"peer={remote_ip} sa={'up' if sa_up else 'down'}",
            "comments": f"RouterOS IPsec peer {name} (exchange={exch})",
            "ike": ike,
            "ipsec": ipsec_prop,
            "terminations": [
                {"is_local": True, "outside_ip": local_ip, "role": "peer"},
                {"outside_ip": remote_ip, "role": "peer"},
            ],
        })

    for gre in _parse_ros_detail_blocks(gre_txt):
        remote_ip = str(gre.get("remote-address") or "").split("/", 1)[0].strip()
        if not remote_ip:
            continue
        local_ip = str(gre.get("local-address") or "").split("/", 1)[0].strip()
        name = (gre.get("name") or f"gre-{remote_ip}").strip()
        disabled = ("X" in gre.get("_flags", "")) or (gre.get("disabled") == "yes")
        tunnels.append({
            "name": name,
            "group": "MikroTik VPN",
            "encapsulation": "gre",
            "status": "disabled" if disabled else "active",
            "description": f"GRE peer={remote_ip}",
            "comments": f"RouterOS GRE interface {name}",
            "terminations": [
                {"is_local": True, "outside_ip": local_ip, "role": "peer"},
                {"outside_ip": remote_ip, "role": "peer"},
            ],
        })
    return tunnels


def mikrotik_collect(ip):
    """Collect RouterOS summary details and VPN tunnels for NetBox sync."""
    probe = probe_mikrotik(ip, retries=1)
    if not probe:
        raise RuntimeError(f"MikroTik probe failed for {ip}")
    tunnels = []
    config_text = None
    sess = None
    try:
        _, port, _, _ = resolve_collector_profile(
            "mikrotik", ip, (MIKROTIK_USER, MIKROTIK_PASS), MIKROTIK_PORT
        )
        sess = MikroTikSession(ip, port=port)
        tunnels = _parse_mikrotik_tunnels(
            sess.run("/ip/ipsec/peer/print detail without-paging"),
            sess.run("/ip/ipsec/profile/print detail without-paging"),
            sess.run("/ip/ipsec/proposal/print detail without-paging"),
            sess.run("/ip/ipsec/active-peers/print without-paging"),
            sess.run("/interface/gre/print detail without-paging"),
        )
        exp = sess.run("/export terse")
        if exp and ("/interface" in exp or "/ip" in exp):
            config_text = exp
    except Exception as exc:
        log("DEBUG", f"  MikroTik {ip} VPN/config collection skipped: {exc}")
    finally:
        if sess is not None:
            sess.close()
    return {"summary": probe, "tunnels": tunnels, "config_payload": config_text}
