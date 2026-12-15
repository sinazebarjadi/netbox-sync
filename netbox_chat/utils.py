"""Pure helpers for the NetBox chat plugin.

No Django / NetBox imports here so the logic can be unit-tested in isolation.
"""
import json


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
