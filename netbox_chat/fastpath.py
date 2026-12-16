"""Fast-path helpers: recognize identifier-only questions and format answers
without a round-trip to the LLM. Pure functions (unit-testable)."""
import re

_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/\-]{2,63}$")

_STEM_LABELS = {
    "dcim.device": "دستگاه",
    "dcim.interface": "اینترفیس",
    "dcim.rack": "رک",
    "dcim.site": "سایت",
    "dcim.cable": "کابل",
    "dcim.inventoryitem": "قطعات موجودی",
    "dcim.module": "ماژول",
    "dcim.powerport": "اطلاعات برق",
    "ipam.ipaddress": "IP",
    "ipam.prefix": "پیشوند",
    "ipam.vlan": "VLAN",
    "ipam.vrf": "VRF",
    "virtualization.virtualmachine": "ماشین مجازی",
    "virtualization.cluster": "کلاستر",
    "tenancy.tenant": "مستأجر",
    "dcim.devicetype": "مدل دستگاه",
    "dcim.manufacturer": "سازنده",
}


def is_lookup_token(text):
    """True when the whole message is one identifier (serial/asset/IP/name/MAC)."""
    s = (text or "").strip()
    return bool(s) and bool(_TOKEN_RE.match(s))


def permission_message(stems):
    """User-facing line naming the sections the user may not view."""
    labels = []
    for stem in stems or []:
        label = _STEM_LABELS.get(str(stem), str(stem))
        if label not in labels:
            labels.append(label)
    if not labels:
        return ""
    return "🔒 مجوز دیدن این بخش را ندارید: " + "، ".join(labels)


def _line(label, value):
    if value is None or value == "":
        return None
    return f"**{label}:** {value}"


def format_device_card(data):
    """Deterministic Markdown card for a bare-identifier lookup result."""
    if not isinstance(data, dict):
        return str(data)
    if data.get("error"):
        msg = f"❌ {data['error']}"
        denied = data.get("permission_denied") or []
        if denied:
            msg += "\n\n" + permission_message(denied)
        return msg

    lines = []
    if data.get("name"):
        lines.append(f"**دستگاه:** {data['name']}")
    for label, key in (("نقش", "role"), ("سایت", "site"),
                       ("مدل", "device_type"), ("سازنده", "manufacturer"),
                       ("سریال", "serial"), ("تگ دارایی", "asset_tag"),
                       ("وضعیت", "status"), ("رک", "rack")):
        value = data.get(key)
        line = _line(label, value)
        if line:
            lines.append(line)
    if data.get("position") is not None and data.get("rack"):
        lines.append(f"**موقعیت:** U{data['position']}")
    if data.get("primary_ip4"):
        lines.append(f"**IP مدیریتی:** {data['primary_ip4']}")

    matches = data.get("component_matches") or []
    if matches:
        lines.append("**قطعهٔ یافت‌شده:**")
        for m in matches[:5]:
            name = m.get("component") or "?"
            serial = m.get("serial") or ""
            dev = m.get("device") or data.get("name") or ""
            lines.append(f"- {name} (سریال {serial}) روی {dev}")

    denied = data.get("permission_denied") or []
    if denied:
        lines.append("")
        lines.append(permission_message(denied))
    return "\n".join(lines) if lines else "ℹ️ اطلاعاتی برای نمایش پیدا نشد."
