"""Hikvision NVRs: ISAPI-over-HTTP digest session, identity/channel/status
parsers, probe and collection. Cameras attached to an NVR are returned as a
list of dicts; the NVR itself is the only device this family models."""
import re
import time
from xml.etree import ElementTree as ET

import requests
from requests.auth import HTTPDigestAuth

from netbox_sync.config import (HIKVISION_USER, HIKVISION_PASS, HIKVISION_PORT,
                                resolve_collector_profile, log)
from netbox_sync.utils import is_port_open, mount_mss_adapter
from netbox_sync.report import classify_error, record_probe_failure

_ISAPI_NS = "http://www.isapi.org/ver20/XMLSchema"


class HikvisionSession:
    """Minimal ISAPI client: HTTP digest auth against a plain-HTTP NVR."""

    def __init__(self, ip, port=None, timeout=15, credentials=None):
        self.ip = ip
        creds, resolved_port, _, _ = resolve_collector_profile(
            "hikvision", ip, (HIKVISION_USER, HIKVISION_PASS), HIKVISION_PORT)
        self.port = port or resolved_port
        self.base = f"http://{ip}:{self.port}"
        self.timeout = timeout
        self.session = requests.Session()
        self.session.auth = HTTPDigestAuth(*(credentials or creds))
        self.session.verify = False
        mount_mss_adapter(self.session)

    def get(self, path):
        url = f"{self.base}{path if path.startswith('/') else '/' + path}"
        r = self.session.get(url, timeout=self.timeout)
        r.raise_for_status()
        return r.text

    def logout(self):
        try:
            self.session.close()
        except Exception:
            pass


# ── parsers ──────────────────────────────────────────────────────────────────

def _root(xml_text):
    """Parse ISAPI XML, tolerating the default namespace by matching on local
    names (we strip the nsmap via wildcard lookups)."""
    return ET.fromstring(xml_text)


def _findall_local(root, tag):
    """Find all descendants with a given local name, ignoring namespace."""
    return root.findall(f".//{{{_ISAPI_NS}}}{tag}") or root.findall(f".//{tag}")


def _child_text(elem, tag):
    """Text of the first child with a given local name (namespace-agnostic)."""
    for child in elem:
        if child.tag.split("}")[-1] == tag:
            return (child.text or "").strip()
    return None


def _parse_device_info(xml_text):
    """`GET /ISAPI/System/deviceInfo` -> NVR identity dict. Also used for the
    per-channel proxied camera deviceInfo (which carries the camera MAC)."""
    root = _root(xml_text)
    return {
        "name":        _child_text(root, "deviceName"),
        "model":       _child_text(root, "model"),
        "serial":      _child_text(root, "serialNumber"),
        "mac":         _child_text(root, "macAddress"),
        "firmware":    _child_text(root, "firmwareVersion"),
        "device_type": _child_text(root, "deviceType"),
        "channel":     _child_text(root, "channelID"),
    }


def _parse_channels(xml_text):
    """`GET /ISAPI/ContentMgmt/InputProxy/channels` -> per-camera dicts."""
    root = _root(xml_text)
    cameras = []
    for chan in _findall_local(root, "InputProxyChannel"):
        src = None
        for child in chan:
            if child.tag.split("}")[-1] == "sourceInputPortDescriptor":
                src = child
                break
        cameras.append({
            "channel":  _child_text(chan, "id"),
            "name":     _child_text(chan, "name"),
            "ip":       _child_text(src, "ipAddress") if src is not None else None,
            "model":    _child_text(src, "model") if src is not None else None,
            "serial":   _child_text(src, "serialNumber") if src is not None else None,
            "firmware": _child_text(src, "firmwareVersion") if src is not None else None,
        })
    return cameras


def _parse_channel_status(xml_text):
    """`GET .../channels/status` -> {channel_id: online_bool}."""
    root = _root(xml_text)
    status = {}
    for entry in _findall_local(root, "InputProxyChannelStatus"):
        cid = _child_text(entry, "id")
        online = (_child_text(entry, "online") or "").lower() == "true"
        if cid is not None:
            status[cid] = online
    return status


def _unique_hostname(name, ip):
    """An unconfigured Hikvision deviceName reads 'Network Video Recorder' —
    identical across NVRs, which collapses same-site NVRs into one NetBox
    device (name adoption) and breaks cam_nvr linkage. Qualify generic names
    with the IP."""
    n = (name or "").strip()
    if n.lower() in ("", "nvr", "network video recorder"):
        return f"hikvision-{ip.replace('.', '-')}"
    return n


# ── probe / collect ──────────────────────────────────────────────────────────

def probe_hikvision(ip, retries=2, retry_delay=3):
    _, port, _, _ = resolve_collector_profile(
        "hikvision", ip, (HIKVISION_USER, HIKVISION_PASS), HIKVISION_PORT)
    for attempt in range(1, retries + 1):
        if not is_port_open(ip, port, timeout=3, retries=1):
            if attempt < retries: time.sleep(retry_delay); continue
            record_probe_failure("Hikvision NVR", ip, "unreachable",
                                 f"port {port} closed or timed out")
            return None
        sess = HikvisionSession(ip, port=port)
        try:
            info = _parse_device_info(sess.get("/ISAPI/System/deviceInfo"))
            if not (info.get("serial") or info.get("model")):
                raise RuntimeError("deviceInfo yielded no serial/model")
            return {
                "ip":           ip,
                "host":         f"{ip}:{HIKVISION_PORT}",
                "serial":       _extract_nvr_serial(info.get("serial")),
                "model":        info.get("model"),
                "hostname":     _unique_hostname(info.get("name"), ip),
                "reported_ip":  ip,
                "mac":          info.get("mac"),
                "manufacturer": "Hikvision",
                "firmware":     info.get("firmware"),
            }
        except Exception as exc:
            if attempt < retries: time.sleep(retry_delay); continue
            record_probe_failure("Hikvision NVR", ip, "no data", classify_error(exc))
            return None
        finally:
            try: sess.logout()
            except Exception: pass
    return None


def _extract_camera_serial(raw_serial):
    """Extract the actual hardware serial from a Hikvision combined string.

    Handles both AWR and BWR markers:
      AWR: DS-2CD1143G0-I20240823AAWRFM4429236 -> FM4429236
      BWR: DS-2CD1131-I20171110BBWR127086641 -> 127086641

    The actual physical serial (printed on the camera, matching ManageEngine)
    is everything after the last AWR or BWR marker. Some NVRs truncate the
    serial (e.g. AAWRL5029 -> L5029 instead of L50293444) — we take what the
    NVR gives us; a truncated serial is still better than the full combined
    string for matching."""
    if not raw_serial:
        return raw_serial
    s = str(raw_serial).strip().strip('"')
    # Find the LAST occurrence of AWR or BWR and take everything after it
    for marker in ("AWR", "BWR"):
        idx = s.rfind(marker)
        if idx >= 0 and idx + len(marker) < len(s):
            candidate = s[idx + len(marker):]
            # Accept any non-empty candidate after the marker — even short ones
            # (truncated by the NVR). Reject only obviously invalid values.
            if candidate and len(candidate) >= 2 and not candidate.startswith("-"):
                return candidate
    return s


def _extract_nvr_serial(raw_serial):
    """Extract the actual NVR serial from the combined Hikvision string.

    NVRs return a combined string like:
      DS-96128NI-H24R3220240730CCRRFK2666191WCVLU  (43 chars) -> FK2666191
      DS-7616NI-E2/8P1620170811AARR814462512WCVU   (41 chars) -> 814462512

    The actual serial (printed on the unit, matching ManageEngine) is between
    the CCRR/AARR marker and the final WCVU/WCVLU suffix.
    """
    if not raw_serial:
        return raw_serial
    s = str(raw_serial).strip()
    # Find CCRR or AARR marker, then WCVU or WCVLU at the end
    m = re.search(r'(?:CCRR|AARR)(.+?)(?:WCVU|WCVLU)$', s)
    if m:
        return m.group(1)
    # Fallback: no markers found — return as-is
    return s


def _is_placeholder_camera(cam):
    """Detect empty/unconfigured NVR channels that should NOT become devices.

    An empty slot has no identifying data at all: no IP, no serial, no model
    and no MAC. If a channel carries ANY of those it is a real, attached
    camera (Hikvision keeps a configured channel's IP even when the camera is
    merely offline, so a truly empty slot is genuinely blank). A bare label —
    "IPCamera 17", "Camera 01", "Channel15" — is never evidence on its own.
    """
    serial = (cam.get("serial") or "").strip()
    ip = (cam.get("ip") or "").strip()
    model = (cam.get("model") or "").strip()
    mac = (cam.get("mac") or "").strip()
    # Any real identifier -> a real camera.
    if serial or ip or model or mac:
        return False
    # Nothing at all: this is an empty channel slot.
    return True


def hikvision_collect(ip):
    """Full collection: NVR identity + camera list with online status and MAC.
    Camera MACs are not in the channel list — each camera's MAC is fetched from
    the NVR-proxied `/ISAPI/ContentMgmt/InputProxy/channels/<id>/deviceInfo`."""
    sess = HikvisionSession(ip)
    try:
        info = _parse_device_info(sess.get("/ISAPI/System/deviceInfo"))
        cameras = _parse_channels(
            sess.get("/ISAPI/ContentMgmt/InputProxy/channels"))
        
        # Physical disks are synchronized exclusively from ManageEngine
        # AssetExplorer. The NVR ISAPI is not queried for storage.
        try:
            status = _parse_channel_status(
                sess.get("/ISAPI/ContentMgmt/InputProxy/channels/status"))
        except Exception as exc:
            log("WARN", f"  hikvision channel status failed for {ip}: {exc}")
            status = {}
        # Enrich every channel first (status + per-channel deviceInfo). The
        # emptiness test runs AFTER this because some NVRs only expose the
        # camera IP through the channel list while others expose it only via
        # the proxied deviceInfo — so we must enrich before deciding.
        for cam in cameras:
            cam["online"] = status.get(cam["channel"], False)
            cam["mac"] = None
            if cam.get("channel"):
                # Big NVRs rate-limit the proxied per-channel calls with
                # 503s — retry with backoff before giving up (a missing
                # serial/MAC here used to cause false offline markings).
                ci = None
                for attempt in (0, 2, 5):
                    if attempt:
                        time.sleep(attempt)
                    try:
                        ci = _parse_device_info(sess.get(
                            f"/ISAPI/ContentMgmt/InputProxy/channels/"
                            f"{cam['channel']}/deviceInfo"))
                        break
                    except Exception as exc:
                        last_exc = exc
                if ci is None and cam.get("ip"):
                    try:
                        direct = HikvisionSession(cam["ip"], port=80, timeout=4, credentials=sess.session.auth and (sess.session.auth.username, sess.session.auth.password))
                        try:
                            ci = _parse_device_info(direct.get("/ISAPI/System/deviceInfo"))
                        finally:
                            direct.logout()
                    except Exception:
                        ci = None
                elif ci is not None and not ci.get("firmware") and cam.get("ip"):
                    try:
                        direct = HikvisionSession(cam["ip"], port=80, timeout=4, credentials=sess.session.auth and (sess.session.auth.username, sess.session.auth.password))
                        try:
                            dci = _parse_device_info(direct.get("/ISAPI/System/deviceInfo"))
                            ci["firmware"] = dci.get("firmware") or ci.get("firmware")
                        finally:
                            direct.logout()
                    except Exception:
                        pass
                if ci is None:
                    log("WARN", f"  camera ch{cam['channel']} deviceInfo "
                                f"failed after retries: {last_exc}")
                    continue
                cam["mac"] = ci.get("mac")
                # the proxied deviceInfo is authoritative for model/serial/fw
                cam["model"] = ci.get("model") or cam.get("model")
                # Normalize: extract the actual hardware serial from the
                # combined NVR string (e.g. DS-2CD...AAWRL50293421 -> L50293421)
                raw_serial = ci.get("serial") or cam.get("serial")
                cam["serial"] = _extract_camera_serial(raw_serial)
                cam["firmware"] = ci.get("firmware") or cam.get("firmware")
        # Drop empty/unconfigured slots: no IP, no serial, no model and no MAC.
        # These are unpopulated NVR channels ("IPCamera 17", "Channel15") that
        # must never become NetBox devices.
        kept = []
        for cam in cameras:
            if _is_placeholder_camera(cam):
                log("DEBUG", f"  hikvision: skipping empty channel "
                             f"{cam.get('channel')}: {cam.get('name')!r}")
                continue
            kept.append(cam)
        cameras = kept
        log("INFO", f"  hikvision: {len(cameras)} cameras "
                    f"({sum(1 for c in cameras if c['online'])} online, "
                    f"{sum(1 for c in cameras if c.get('mac'))} with MAC)")
        return {
            "summary": {
                "name": info.get("name"), "model": info.get("model"),
                "serial": _extract_nvr_serial(info.get("serial")),
                "mac": info.get("mac"),
                "firmware": info.get("firmware"),
            },
            "cameras": cameras,
        }
    finally:
        sess.logout()
