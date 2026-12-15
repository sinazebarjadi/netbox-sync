"""Tests for pure helpers in netbox_chat/utils.py (no Django/NetBox needed)."""
import importlib.util
from pathlib import Path


def _load_utils():
    path = Path(__file__).resolve().parents[1] / "netbox_chat" / "utils.py"
    spec = importlib.util.spec_from_file_location("netbox_chat_utils_test", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_parse_sse_line_handles_data_and_done():
    u = _load_utils()
    assert u.parse_sse_line('data: {"choices": [{"delta": {"content": "hi"}}]}') == {
        "choices": [{"delta": {"content": "hi"}}]
    }
    assert u.parse_sse_line("data: [DONE]") is None
    assert u.parse_sse_line("") is None
    assert u.parse_sse_line(": keepalive") is None
    assert u.parse_sse_line("data: not-json") is None


def test_stream_accumulator_collects_text():
    u = _load_utils()
    acc = u.StreamAccumulator()
    assert acc.feed({"choices": [{"delta": {"content": "سلام "}}]}) == "سلام "
    assert acc.feed({"choices": [{"delta": {"content": "دنیا"}}]}) == "دنیا"
    assert acc.content == "سلام دنیا"
    assert acc.tool_calls() == []


def test_stream_accumulator_merges_tool_call_fragments():
    u = _load_utils()
    acc = u.StreamAccumulator()
    acc.feed({"choices": [{"delta": {"tool_calls": [
        {"index": 0, "id": "call_1", "type": "function",
         "function": {"name": "netbox_get_device", "arguments": "{\"ident"}}]}}]})
    acc.feed({"choices": [{"delta": {"tool_calls": [
        {"index": 0, "function": {"arguments": "ifier\": \"node-01\"}"}}]}}]})
    acc.feed({"choices": [{"finish_reason": "tool_calls", "delta": {}}]})
    calls = acc.tool_calls()
    assert len(calls) == 1
    assert calls[0]["id"] == "call_1"
    assert calls[0]["function"]["name"] == "netbox_get_device"
    assert u.parse_tool_arguments(calls[0]["function"]["arguments"]) == {
        "identifier": "node-01"
    }


def test_stream_accumulator_keeps_multiple_tool_calls_sorted():
    u = _load_utils()
    acc = u.StreamAccumulator()
    acc.feed({"choices": [{"delta": {"tool_calls": [
        {"index": 1, "id": "b", "function": {"name": "netbox_list_sites", "arguments": "{}"}},
        {"index": 0, "id": "a", "function": {"name": "netbox_get_device", "arguments": "{\"identifier\":\"x\"}"}},
    ]}}]})
    calls = acc.tool_calls()
    assert [c["id"] for c in calls] == ["a", "b"]
    assert [c["function"]["name"] for c in calls] == ["netbox_get_device", "netbox_list_sites"]


def test_stream_accumulator_ignores_reasoning_only_chunks():
    u = _load_utils()
    acc = u.StreamAccumulator()
    assert acc.feed({"choices": [{"delta": {"content": "", "reasoning": "thinking"}}]}) == ""
    assert acc.content == ""
    assert acc.has_reasoning is True


def test_parse_tool_arguments_tolerates_bad_json():
    u = _load_utils()
    assert u.parse_tool_arguments("") == {}
    assert u.parse_tool_arguments("not json") == {}
    assert u.parse_tool_arguments("[1, 2]") == {}
    assert u.parse_tool_arguments({"a": 1}) == {"a": 1}
    assert u.parse_tool_arguments('{"rack": "R16"}') == {"rack": "R16"}


def test_interface_name_variants_cover_long_and_short_forms():
    u = _load_utils()
    v = [x.lower() for x in u.interface_name_variants("Gi1/0/1")]
    assert "gigabitethernet1/0/1" in v and "gi1/0/1" in v
    v = [x.lower() for x in u.interface_name_variants("TenGigabitEthernet1/0/2")]
    assert "te1/0/2" in v
    v = [x.lower() for x in u.interface_name_variants("Po1")]
    assert "port-channel1" in v and "po1" in v
    v = [x.lower() for x in u.interface_name_variants("Ethernet1/1")]
    assert "et1/1" in v


# ── charset handling (Persian mojibake) ──────────────────────────────────────

def test_decode_stream_line_prefers_utf8_over_http_default():
    """No charset in Content-Type -> requests claims ISO-8859-1. Decoding raw
    bytes as latin-1 turns Persian into 'Ø³Ø§ÛØª' mojibake; we must use UTF-8."""
    u = _load_utils()
    raw = 'data: {"text": "سایت Afranet — ۶۵"}'.encode("utf-8")
    for enc in (None, "ISO-8859-1", "cp1252"):
        out = u.decode_stream_line(raw, enc)
        assert "سایت" in out and "—" in out, (enc, out)


def test_decode_stream_line_honours_declared_utf8_and_plain_str():
    u = _load_utils()
    raw = 'data: {"text": "سلام"}'.encode("utf-8")
    assert "سلام" in u.decode_stream_line(raw, "utf-8")
    assert u.decode_stream_line("data: already decoded", "utf-8") == "data: already decoded"
    assert u.decode_stream_line(b"", None) == ""


def test_declared_charset_parsing():
    u = _load_utils()
    assert u._declared_charset("text/event-stream; charset=utf-8") == "utf-8"
    assert u._declared_charset('application/json; charset="UTF-8"') == "UTF-8"
    assert u._declared_charset("text/event-stream") is None
    assert u._declared_charset(None) is None


def test_repair_mojibake_restores_persian_history():
    u = _load_utils()
    fixed = "**سایت: Afranet** — وضعیت: Active"
    broken = fixed.encode("utf-8").decode("latin-1")
    assert u.repair_mojibake(broken) == fixed
    # plain ASCII / already-correct text is left untouched
    assert u.repair_mojibake("R16 / R17 inventory") == "R16 / R17 inventory"
    assert u.repair_mojibake(fixed) == fixed
    assert u.repair_mojibake("") == ""


def test_repair_mojibake_never_mangles_latin_text():
    u = _load_utils()
    for text in ("Shipping — 3 items", "Ø test", "résumé", "…"):
        assert u.repair_mojibake(text) == text
