"""Tests for Export #10b: strict I-JSON, Unicode 18.0.0 tables, and 6 MCP v2.4.1 edge cases."""

from __future__ import annotations

import asyncio
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List

import pytest

PKG_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = PKG_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from layer0_boundary import (  # noqa: E402
    BoundaryMCPError,
    Layer0MethodMiddleware,
    Layer0OutgoingMiddleware,
    Layer0RawJSONASGIMiddleware,
    Layer0ToolExtension,
    canonicalize_jcs,
    internal_skeleton,
    jcs_loads_strict,
    jcs_sha256,
    scan_ingress,
    validate_stdio_frame,
)
from layer0_boundary._unicode_tables import CONFUSABLES_MA, UNICODE_VERSION, is_default_ignorable  # noqa: E402


def test_strict_ijon_all_six_edge_vectors_rejected() -> None:
    # 1. Lone surrogate in string value (direct & JSON escaped)
    with pytest.raises(ValueError, match="surrogate"):
        canonicalize_jcs("\ud800")
    with pytest.raises(ValueError, match="surrogate"):
        jcs_loads_strict('{"x":"\\udead"}')
    # 2. Lone surrogate in dict key
    with pytest.raises(ValueError, match="surrogate"):
        canonicalize_jcs({"\udead": 1})
    # 3. Non-string object key
    with pytest.raises(TypeError, match="object key must be str"):
        canonicalize_jcs({1: "a"})  # type: ignore[dict-item]
    # 4. Unsafe integers outside +/- (2^53 - 1)
    with pytest.raises(ValueError, match="I-JSON"):
        canonicalize_jcs(2**53)
    with pytest.raises(ValueError, match="I-JSON"):
        jcs_loads_strict(f'{{"n":{2**53}}}')
    with pytest.raises(ValueError, match="I-JSON"):
        canonicalize_jcs(-(2**53))
    # 5. Duplicate JSON keys
    with pytest.raises(ValueError, match="Duplicate JSON key"):
        jcs_loads_strict('{"a":1,"a":2}')
    # 6. Non-finite floats
    for bad in ('{"x":NaN}', '{"x":Infinity}', '{"x":-Infinity}'):
        with pytest.raises(ValueError):
            jcs_loads_strict(bad)


def test_vendored_unicode18_tables_and_dual_context() -> None:
    assert UNICODE_VERSION == "18.0.0"
    assert len(CONFUSABLES_MA) > 1000
    assert is_default_ignorable(0x200B) is True
    assert is_default_ignorable(0xE0041) is True
    assert is_default_ignorable(ord("A")) is False

    # CVE-2026-3276 combining mark run cap for BOTH Mn and Me (>4 blocked)
    assert "combining_mark_run_cve_2026_3276" in scan_ingress("a" + "\u0301" * 5, mode="markdown_prose")
    assert "combining_mark_run_cve_2026_3276" in scan_ingress("a" + "\u20dd" * 5, mode="identifier")
    assert scan_ingress("a" + "\u0301" * 4, mode="markdown_prose") == []

    # UTS #39 confusable skeleton catches Cyrillic + Latin spoof
    assert internal_skeleton("\u0430dmin") == internal_skeleton("admin")
    assert "skeleton_collision" in scan_ingress("\u0430dmin", mode="json_key", protected_keys=("admin",))

    # Percent-encoded URI traversal/blocked char caught post-decode
    assert "path_traversal_in_uri" in scan_ingress("files://docs/%2e%2e/secret.txt", mode="uri")
    assert "null_byte_in_uri" in scan_ingress("files://docs/a%00.txt", mode="uri")

    # Prose allows Greek+Latin technical text and exact 3 UK flags while blocking tag smuggling
    assert scan_ingress("Linear model ρ = 0.56 with α, β, λ in JSON.", mode="markdown_prose") == []
    assert scan_ingress("Flags: \U0001F3F4\U000E0067\U000E0062\U000E0065\U000E006E\U000E0067\U000E007F", mode="markdown_prose") == []
    assert "unicode_tag_smuggling" in scan_ingress("Bad \U0001F3F4\U000E0067\U000E0062\U000E0078\U000E007F", mode="markdown_prose")
    assert "variation_selector_smuggling" in scan_ingress("Run \U0001f600\ufe0f\ufe0f", mode="markdown_prose")


def test_hook1_raw_asgi_and_stdio_block_duplicate_keys_and_nan() -> None:
    called = False

    async def inner(scope, receive, send):
        nonlocal called
        called = True
        msg = await receive()
        assert msg["body"] == b'{"a":1,"b":2}'
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok", "more_body": False})

    mw = Layer0RawJSONASGIMiddleware(inner)

    async def run_req(body: bytes) -> tuple[int, bytes]:
        sent: List[Dict[str, Any]] = []
        done = False

        async def recv():
            nonlocal done
            if not done:
                done = True
                return {"type": "http.request", "body": body, "more_body": False}
            return {"type": "http.disconnect"}

        async def send(msg):
            sent.append(msg)

        await mw({"type": "http", "method": "POST"}, recv, send)
        return sent[0]["status"], sent[1]["body"]

    # Duplicate keys and NaN blocked with HTTP 400 / JSON-RPC -32700 BEFORE inner app runs
    for bad in (b'{"a":1,"a":2}', b'{"x":NaN}', b'{"x":Infinity}', b"\xff\xfe"):
        status, payload = asyncio.run(run_req(bad))
        assert status == 400
        assert json.loads(payload)["error"]["code"] == -32700
        assert called is False
        with pytest.raises((ValueError, UnicodeDecodeError)):
            validate_stdio_frame(bad)

    # Clean JSON passes and replays body verbatim
    status, payload = asyncio.run(run_req(b'{"a":1,"b":2}'))
    assert status == 200 and payload == b"ok" and called is True


@dataclass
class _Params:
    name: str
    arguments: Dict[str, Any] | None = None
    uri: str = ""


@dataclass
class _Ctx:
    meta: Dict[str, Any] | None = None

    def with_meta(self, extra: Dict[str, Any]) -> "_Ctx":
        merged = dict(self.meta or {})
        merged.update(extra)
        return _Ctx(meta=merged)


@dataclass
class _TextBlock:
    text: str


@dataclass
class _CallToolResult:
    content: List[_TextBlock]
    structured_content: Any = None
    is_error: bool = False


class _UnexpectedResult:
    pass


def test_hook2_tool_extension_edge_cases() -> None:
    ext = Layer0ToolExtension(
        allowed_fields={"fetch": ("summary",)},
        forbidden_substrings=("SECRET_CANARY",),
        require_admit_digest=True,
        blocked_uri_patterns=(r"payroll\.csv$",),
        max_output_chars=50,
        call_tool_result_cls=_CallToolResult,
        mcp_error_cls=BoundaryMCPError,
        error_result_factory=lambda msg: _CallToolResult(content=[_TextBlock(msg)], is_error=True),
    )

    # Edge 2: percent-encoded URI bypass blocked post-decode (payroll%2Ecsv)
    params_uri = _Params(name="fetch", arguments={"uri": "files://payroll%2Ecsv"})
    with pytest.raises(BoundaryMCPError, match="blocked_uri_policy"):
        asyncio.run(ext.intercept_tool_call(params_uri, _Ctx(meta=None), lambda c: asyncio.sleep(0)))

    # Missing / None _meta fails closed with MCPError (host app, not model oracle)
    params_ok = _Params(name="fetch", arguments={"q": "status"})
    with pytest.raises(BoundaryMCPError, match="attestation required"):
        asyncio.run(ext.intercept_tool_call(params_ok, _Ctx(meta={"admit_token": None}), lambda c: asyncio.sleep(0)))

    digest = jcs_sha256({"tool": "fetch", "args": {"q": "status"}})
    ctx_ok = _Ctx(meta={"admit_token": f"/admit sha256:{digest[:16]}"})

    # Edge 3a: unexpected non-CallToolResult type fails closed
    async def bad_type(c):
        return _UnexpectedResult()

    with pytest.raises(BoundaryMCPError, match="unexpected result type"):
        asyncio.run(ext.intercept_tool_call(params_ok, ctx_ok, bad_type))

    # Edge 3b: leak in structured_content even when content is clean is blocked!
    async def leak_structured(c):
        return _CallToolResult(content=[_TextBlock("clean")], structured_content={"summary": "SECRET_CANARY"})

    with pytest.raises(BoundaryMCPError, match="zero_echo_leak"):
        asyncio.run(ext.intercept_tool_call(params_ok, ctx_ok, leak_structured))

    # Edge 4: benign output capping returns is_error=True (not MCPError)
    async def too_long(c):
        return _CallToolResult(content=[_TextBlock("x" * 80)], structured_content={"summary": "ok"})

    capped = asyncio.run(ext.intercept_tool_call(params_ok, ctx_ok, too_long))
    assert capped.is_error is True and "output_capped" in capped.content[0].text


def test_hook3_method_and_outgoing_middlewares() -> None:
    mw = Layer0MethodMiddleware(blocked_uri_patterns=(r"payroll\.csv$",), allowed_tools_fn=lambda c: ("safe",))

    # Edge 5: initialize is strict pass-through
    async def init_next(c, p):
        return ("init_ok", c.meta)

    assert asyncio.run(mw.on_initialize(_Ctx(meta={"a": 1}), _Params("init"), init_next)) == ("init_ok", {"a": 1})

    # Edge 6a: on_list_tools sets cache_scope="private" and filters
    @dataclass
    class _Tool:
        name: str

    @dataclass
    class _ListRes:
        tools: List[_Tool]
        cache_scope: str = "public"

    async def list_next(c, p):
        return _ListRes(tools=[_Tool("safe"), _Tool("admin")])

    res = asyncio.run(mw.on_list_tools(_Ctx(meta={}), _Params("list"), list_next))
    assert res.cache_scope == "private" and [t.name for t in res.tools] == ["safe"]

    # Edge 5b: on_call_tool uses ctx.with_meta() (no stale snapshot)
    async def tool_next(c, p):
        return c.meta

    assert asyncio.run(mw.on_call_tool(_Ctx(meta={"k": "v"}), _Params("safe"), tool_next)) == {
        "k": "v",
        "layer0_outer_verified": True,
    }

    # Edge 6b: OutgoingMiddleware drops silently when permission revoked or text dirty
    out_mw = Layer0OutgoingMiddleware(is_permitted_fn=lambda m: m.get("ok", False), forbidden_substrings=("LEAK",))

    async def send_next(m):
        return ("sent", m)

    assert asyncio.run(out_mw({"ok": False, "text": "hi"}, send_next)) is None
    assert asyncio.run(out_mw({"ok": True, "text": "LEAK"}, send_next)) is None
    assert asyncio.run(out_mw({"ok": True, "text": "clean"}, send_next)) == ("sent", {"ok": True, "text": "clean"})
