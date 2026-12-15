"""Pure helpers for the NetBox chat plugin.

No Django / NetBox imports here so the logic can be unit-tested in isolation.
"""
import json


def repair_mojibake(text):
    """Best-effort repair of UTF-8 text that was decoded as Latin-1/CP1252.

    Many DB rows written before the streaming charset fix contain Persian text
    as 'Ø³Ø§ÛØª' style mojibake. Only returns a repaired string when it is
    valid UTF-8 and actually introduces Persian/Arabic characters; everything
    else is left untouched.
    """
    import re
    if not text:
        return text
    try:
        raw = str(text).encode("latin-1")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return text
    try:
        fixed = raw.decode("utf-8")
    except UnicodeDecodeError:
        return text
    if fixed == text:
        return text
    arabic = re.compile(r"[\u0600-\u06ff]")
    if arabic.search(fixed) and not arabic.search(str(text)):
        return fixed
    return text


def _declared_charset(content_type):
    """Charset from a Content-Type header, or None."""
    if not content_type:
        return None
    for part in str(content_type).split(";"):
        part = part.strip()
        if part.lower().startswith("charset="):
            return part.split("=", 1)[1].strip().strip('"').strip("'") or None
    return None


def decode_stream_line(raw, encoding=None):
    """Decode a raw response line without ever guessing a wrong codec.

    SSE/JSON payloads are UTF-8. When the HTTP client has no charset in the
    Content-Type it may fall back to ISO-8859-1/CP1252; decoding with that turns
    Persian/Arabic text and emoji into mojibake. An explicit Content-Type
    charset is honoured, but the result is only accepted if it round-trips,
    otherwise UTF-8 is used with replacement.
    """
    if raw is None:
        return None
    if isinstance(raw, str):
        return raw
    enc = (encoding or "").strip().lower()
    if enc in ("", "iso-8859-1", "latin-1", "latin1", "cp1252", "windows-1252",
               "ascii"):
        enc = None     # HTTP default guesses are not a real claim about the body
    if enc:
        try:
            return bytes(raw).decode(enc)
        except Exception:
            pass
    return bytes(raw).decode("utf-8", errors="replace")


def parse_sse_line(line):
    """Decode one OpenAI-compatible SSE line into a dict, or None to ignore it."""
    if not line:
        return None
    line = line.strip()
    if not line.startswith("data:"):
        return None
    raw = line[5:].strip()
    if not raw or raw == "[DONE]":
        return None
    try:
        obj = json.loads(raw)
    except Exception:
        return None
    return obj if isinstance(obj, dict) else None


def parse_tool_arguments(raw):
    """Parse tool-call arguments (JSON string or dict) into a dict, never raising."""
    if isinstance(raw, dict):
        return raw
    if raw is None:
        return {}
    text = str(raw).strip()
    if not text:
        return {}
    try:
        val = json.loads(text)
    except Exception:
        return {}
    return val if isinstance(val, dict) else {}


class StreamAccumulator:
    """Accumulate streamed chat-completion deltas.

    Handles plain text deltas, reasoning deltas (recorded separately, never
    shown as the answer), and tool-call deltas whose name/arguments arrive in
    fragments and must be merged by their ``index``.
    """

    def __init__(self):
        self.content_parts = []
        self.reasoning_parts = []
        self.finish_reason = None
        self._tools = {}

    def feed(self, chunk):
        """Feed one decoded SSE chunk. Returns the text content delta (or '')."""
        if not isinstance(chunk, dict):
            return ""
        choices = chunk.get("choices") or []
        if not choices:
            return ""
        choice = choices[0] or {}
        if choice.get("finish_reason"):
            self.finish_reason = choice["finish_reason"]
        delta = choice.get("delta") or choice.get("message") or {}
        if not isinstance(delta, dict):
            return ""
        text = delta.get("content") or ""
        if text:
            self.content_parts.append(text)
        reasoning = delta.get("reasoning_content") or delta.get("reasoning") or ""
        if reasoning:
            self.reasoning_parts.append(reasoning)
        for tc in delta.get("tool_calls") or []:
            if not isinstance(tc, dict):
                continue
            idx = tc.get("index", 0)
            slot = self._tools.setdefault(
                idx,
                {"id": "", "type": "function",
                 "function": {"name": "", "arguments": ""}},
            )
            if tc.get("id"):
                slot["id"] = tc["id"]
            fn = tc.get("function") or {}
            name = fn.get("name")
            if name:
                if not slot["function"]["name"]:
                    slot["function"]["name"] = name
                elif slot["function"]["name"] != name:
                    slot["function"]["name"] += name
            args = fn.get("arguments")
            if args:
                slot["function"]["arguments"] += args
        return text

    @property
    def content(self):
        return "".join(self.content_parts)

    @property
    def has_reasoning(self):
        return bool(self.reasoning_parts)

    def tool_calls(self):
        """Finalized OpenAI-style tool_calls list, ordered by stream index."""
        out = []
        for idx in sorted(self._tools, key=lambda k: (isinstance(k, str), k)):
            slot = self._tools[idx]
            name = slot["function"]["name"]
            if not name:
                continue
            if not slot["id"]:
                slot["id"] = f"call_{idx}"
            args = slot["function"]["arguments"] or "{}"
            out.append({
                "id": slot["id"],
                "type": "function",
                "function": {"name": name, "arguments": args},
            })
        return out


# Requested interface-name prefixes and the abbreviations used in NetBox/prod.
_IFACE_ABBREV = [
    ("TwentyFiveGigE", "Twe"),
    ("TenGigabitEthernet", "Te"),
    ("GigabitEthernet", "Gi"),
    ("HundredGigE", "Hu"),
    ("FortyGigE", "Fo"),
    ("FastEthernet", "Fa"),
    ("Port-channel", "Po"),
    ("Ethernet", "Et"),
]


def interface_name_variants(name):
    """Return lookup variants for an interface name (long <-> short forms).

    ``Gi1/0/1`` -> ``GigabitEthernet1/0/1`` and vice versa; the original string
    (and its lowercase form) is always included first.
    """
    s = (name or "").strip()
    out = []

    def add(x):
        x = (x or "").strip()
        if x and x not in out:
            out.append(x)

    if not s:
        return out
    add(s)
    for full, short in _IFACE_ABBREV:
        if s.lower().startswith(full.lower()):
            add(short + s[len(full):])
        if s.lower().startswith(short.lower()):
            add(full + s[len(short):])
    for x in list(out):
        add(x.lower())
    return out
