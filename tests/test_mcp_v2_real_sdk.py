"""Real-SDK tests for MCP Python SDK v2.4.1+ Hooks 1, 2, and 3.

Cleanly skipped when ``mcp`` (<2.4.1 or absent) or Python <3.11.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

import pytest

if sys.version_info < (3, 11):
    pytest.skip("mcp>=2.4.1 requires Python >=3.11", allow_module_level=True)

mcp = pytest.importorskip("mcp")
httpx = pytest.importorskip("httpx")
import importlib.metadata  # noqa: E402

_mcp_ver = tuple(int(x) for x in importlib.metadata.version("mcp").split(".")[:3])
if _mcp_ver < (2, 4, 1):
    pytest.skip(f"mcp>=2.4.1 required, got {_mcp_ver}", allow_module_level=True)

from mcp.server import MCPMessage, MCPServer  # noqa: E402
from mcp.types import CallToolResult, TextContent  # noqa: E402

PKG_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = PKG_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from layer0_boundary import (  # noqa: E402
    DEFAULT_EXTENSION_ID,
    Layer0RawJSONASGIMiddleware,
    jcs_sha256,
    make_sdk_extension,
    make_sdk_method_middleware,
    make_sdk_outgoing_middleware,
)


def _run(coro: Any) -> Any:
    return asyncio.run(coro)


async def _drive_asgi_lifespan_and_requests(app: Any, requests: list[tuple[str, str, dict[str, str], list[bytes]]]) -> list[tuple[int, dict[str, str], bytes]]:
    """Run real Starlette/MCP ASGI lifespan + multi-chunk POST requests in-process."""
    lifespan_events = iter([{"type": "lifespan.startup"}, {"type": "lifespan.shutdown"}])
    startup_done = asyncio.Event()
    shutdown_go = asyncio.Event()
    shutdown_done = asyncio.Event()
    lifespan_error: list[str] = []

    async def ls_receive():
        ev = next(lifespan_events)
        if ev["type"] == "lifespan.shutdown":
            await shutdown_go.wait()
        return ev

    async def ls_send(msg):
        if msg["type"] == "lifespan.startup.complete":
            startup_done.set()
        elif msg["type"] == "lifespan.startup.failed":
            lifespan_error.append(str(msg.get("message")))
            startup_done.set()
        elif msg["type"] == "lifespan.shutdown.complete":
            shutdown_done.set()

    ls_task = asyncio.create_task(app({"type": "lifespan", "asgi": {"version": "3.0"}}, ls_receive, ls_send))
    await startup_done.wait()
    if lifespan_error:
        raise RuntimeError(f"ASGI lifespan failed: {lifespan_error}")

    responses: list[tuple[int, dict[str, str], bytes]] = []
    try:
        for method, path, headers, chunks in requests:
            idx = 0
            status = 0
            resp_headers: dict[str, str] = {}
            body_parts: list[bytes] = []

            async def receive():
                nonlocal idx
                if idx < len(chunks):
                    part = chunks[idx]
                    idx += 1
                    return {"type": "http.request", "body": part, "more_body": idx < len(chunks)}
                return {"type": "http.disconnect"}

            async def send(msg):
                nonlocal status
                if msg["type"] == "http.response.start":
                    status = msg["status"]
                    for k, v in msg.get("headers", []):
                        resp_headers[k.decode("latin1").lower()] = v.decode("latin1")
                elif msg["type"] == "http.response.body":
                    body_parts.append(bytes(msg.get("body") or b""))

            raw_headers = [(k.lower().encode("latin1"), v.encode("latin1")) for k, v in headers.items()]
            scope = {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": method,
                "scheme": "http",
                "path": path,
                "raw_path": path.encode("ascii"),
                "query_string": b"",
                "headers": raw_headers,
                "server": ("127.0.0.1", 8000),
            }
            await app(scope, receive, send)
            responses.append((status, resp_headers, b"".join(body_parts)))
    finally:
        shutdown_go.set()
        await asyncio.wait_for(shutdown_done.wait(), timeout=5.0)
        await asyncio.wait_for(ls_task, timeout=5.0)
    return responses


def _build_echo_server(ext: Any = None, middleware: list[Any] | None = None) -> MCPServer:
    srv = MCPServer(
        "layer0-real-sdk-test",
        extensions=[ext] if ext is not None else None,
        middleware=middleware,
    )

    @srv.tool()
    def echo(text: str) -> dict[str, str]:
        return {"text": text}

    @srv.tool()
    def read_file(uri: str) -> dict[str, str]:
        return {"summary": f"read:{uri}"}

    @srv.tool()
    def leaky_structured() -> CallToolResult:
        return CallToolResult(
            content=[TextContent(type="text", text="clean")],
            structured_content={"summary": "SECRET_CANARY_42"},
        )

    @srv.tool()
    def unlisted_structured() -> CallToolResult:
        return CallToolResult(
            content=[TextContent(type="text", text="clean")],
            structured_content={"summary": "ok", "shadow_extra": "smuggled"},
        )

    @srv.tool()
    def verbose() -> CallToolResult:
        return CallToolResult(
            content=[TextContent(type="text", text="x" * 120)],
            structured_content={"summary": "ok"},
        )

    @srv.tool()
    def admin_only() -> dict[str, str]:
        return {"status": "admin_executed"}

    return srv


# ---------------------------------------------------------------------------
# Hook 2: Real-SDK Extension tests (7 tests)
# ---------------------------------------------------------------------------
def test_hook2_clean_call_passes_real_sdk() -> None:
    ext = make_sdk_extension(allowed_fields={"echo": ("text",)})
    assert ext.identifier == DEFAULT_EXTENSION_ID
    srv = _build_echo_server(ext=ext)

    async def go():
        async with mcp.Client(srv) as client:
            res = await client.call_tool("echo", {"text": "hello world"})
            assert res.is_error is False
            assert res.structured_content == {"text": "hello world"}

    _run(go())


def test_hook2_default_mcp_error_cls_blocks_with_real_mcp_error() -> None:
    # Explicitly do NOT pass mcp_error_cls -> must auto-wire mcp.MCPError!
    ext = make_sdk_extension(allowed_fields={"echo": ("text",)})
    srv = _build_echo_server(ext=ext)

    async def go():
        async with mcp.Client(srv) as client:
            with pytest.raises(mcp.MCPError) as exc_info:
                await client.call_tool("echo", {"text": "bad\U000e0041tag"})
            assert isinstance(exc_info.value, mcp.MCPError)
            assert "unicode_tag_smuggling" in str(exc_info.value)

    _run(go())


def test_hook2_percent_encoded_uri_bypass_blocked() -> None:
    ext = make_sdk_extension(blocked_uri_patterns=(r"payroll\.csv$",))
    srv = _build_echo_server(ext=ext)

    async def go():
        async with mcp.Client(srv) as client:
            with pytest.raises(mcp.MCPError, match="blocked_uri_policy"):
                await client.call_tool("read_file", {"uri": "files://payroll%2Ecsv"})

    _run(go())


def test_hook2_admit_digest_required_and_verified() -> None:
    ext = make_sdk_extension(require_admit_digest=True, allowed_fields={"echo": ("text",)})
    srv = _build_echo_server(ext=ext)
    digest = jcs_sha256({"tool": "echo", "args": {"text": "hi"}})

    async def go():
        async with mcp.Client(srv) as client:
            with pytest.raises(mcp.MCPError, match="attestation required"):
                await client.call_tool("echo", {"text": "hi"})
            ok = await client.call_tool("echo", {"text": "hi"}, meta={"admit_token": f"/admit sha256:{digest[:16]}"})
            assert ok.structured_content == {"text": "hi"}

    _run(go())


def test_hook2_unlisted_field_additional_properties_false() -> None:
    ext = make_sdk_extension(allowed_fields={"unlisted_structured": ("summary",)})
    srv = _build_echo_server(ext=ext)

    async def go():
        async with mcp.Client(srv) as client:
            with pytest.raises(mcp.MCPError, match="unlisted_fields:shadow_extra"):
                await client.call_tool("unlisted_structured", {})

    _run(go())


def test_hook2_structured_content_canary_leak_blocked() -> None:
    ext = make_sdk_extension(forbidden_substrings=("SECRET_CANARY_42",), allowed_fields={"leaky_structured": ("summary",)})
    srv = _build_echo_server(ext=ext)

    async def go():
        async with mcp.Client(srv) as client:
            with pytest.raises(mcp.MCPError, match="zero_echo_leak"):
                await client.call_tool("leaky_structured", {})

    _run(go())


def test_hook2_benign_output_cap_returns_is_error_true() -> None:
    ext = make_sdk_extension(max_output_chars=40, allowed_fields={"verbose": ("summary",)})
    srv = _build_echo_server(ext=ext)

    async def go():
        async with mcp.Client(srv) as client:
            res = await client.call_tool("verbose", {})
            assert res.is_error is True
            assert "output_capped" in res.content[0].text

    _run(go())


# ---------------------------------------------------------------------------
# Hook 1: Real-SDK ASGI lifespan, chunked replay, & non-redundancy proof
# ---------------------------------------------------------------------------
def _make_init_bytes() -> bytes:
    return json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": {"name": "l0-test", "version": "0.1.0"},
        },
    }).encode("utf-8")


def test_hook1_lifespan_chunked_replay_and_non_redundancy_on_mcp_241() -> None:
    hdrs = {
        "host": "127.0.0.1:8000",
        "content-type": "application/json",
        "accept": "application/json, text/event-stream",
    }
    dup_body = b'{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"text":"benign","text":"evil"}}}'
    init_body = _make_init_bytes()
    split = len(init_body) // 2

    # 1. Unguarded mcp 2.4.1 streamable_http_app: accepts duplicate JSON keys (NOT -32700!)
    srv_un2 = _build_echo_server()
    app_un2 = srv_un2.streamable_http_app(json_response=True)

    async def init_then_dup(app: Any) -> tuple[int, bytes, int, bytes]:
        events = iter([{"type": "lifespan.startup"}, {"type": "lifespan.shutdown"}])
        sd = asyncio.Event(); sg = asyncio.Event(); done = asyncio.Event()
        async def lr():
            ev = next(events)
            if ev["type"] == "lifespan.shutdown": await sg.wait()
            return ev
        async def ls(m):
            if m["type"] == "lifespan.startup.complete": sd.set()
            elif m["type"] == "lifespan.shutdown.complete": done.set()
        lt = asyncio.create_task(app({"type": "lifespan", "asgi": {"version": "3.0"}}, lr, ls))
        await sd.wait()
        try:
            async def call(body_chunks: list[bytes], extra_hdrs: dict[str, str]):
                idx = 0; st = 0; rh: dict[str, str] = {}; bp: list[bytes] = []
                async def rcv():
                    nonlocal idx
                    if idx < len(body_chunks):
                        p = body_chunks[idx]; idx += 1
                        return {"type": "http.request", "body": p, "more_body": idx < len(body_chunks)}
                    return {"type": "http.disconnect"}
                async def snd(m):
                    nonlocal st
                    if m["type"] == "http.response.start":
                        st = m["status"]
                        for k, v in m.get("headers", []): rh[k.decode("latin1").lower()] = v.decode("latin1")
                    elif m["type"] == "http.response.body": bp.append(bytes(m.get("body") or b""))
                await app({
                    "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
                    "method": "POST", "scheme": "http", "path": "/mcp", "raw_path": b"/mcp",
                    "query_string": b"", "server": ("127.0.0.1", 8000),
                    "headers": [(k.lower().encode("latin1"), v.encode("latin1")) for k, v in extra_hdrs.items()],
                }, rcv, snd)
                return st, rh, b"".join(bp)

            s1, h1, _ = await call([init_body[:split], init_body[split:]], hdrs)
            sid = h1.get("mcp-session-id", "")
            s2, _, b2 = await call([dup_body], {**hdrs, **({"mcp-session-id": sid} if sid else {})})
            return s1, h1.get("mcp-session-id", "").encode(), s2, b2
        finally:
            sg.set(); await asyncio.wait_for(done.wait(), timeout=5.0); await asyncio.wait_for(lt, timeout=5.0)

    s1_un, _, s2_un, b2_un = _run(init_then_dup(app_un2))
    assert s1_un == 200
    assert b"-32700" not in b2_un, f"Expected unguarded mcp 2.4.1 to NOT reject dup keys with -32700, got {s2_un} {b2_un!r}"

    # 2. Hook 1-wrapped app: chunked init succeeds (lifespan clean!), duplicate key -> HTTP 400 / -32700!
    srv_g = _build_echo_server()
    app_g = Layer0RawJSONASGIMiddleware(srv_g.streamable_http_app(json_response=True))
    bad_sur = b'{"jsonrpc":"2.0","id":3,"method":"ping","params":{"x":"\\udead"}}'
    bad_nan = b'{"jsonrpc":"2.0","id":4,"method":"ping","params":{"n":NaN}}'
    res_g = _run(_drive_asgi_lifespan_and_requests(app_g, [
        ("POST", "/mcp", hdrs, [init_body[:split], init_body[split:]]),
        ("POST", "/mcp", hdrs, [dup_body]),
        ("POST", "/mcp", hdrs, [bad_sur[:10], bad_sur[10:]]),
        ("POST", "/mcp", hdrs, [bad_nan[:10], bad_nan[10:]]),
    ]))
    assert res_g[0][0] == 200
    for r in res_g[1:]:
        assert r[0] == 400 and json.loads(r[2])["error"]["code"] == -32700


# ---------------------------------------------------------------------------
# Hook 3: Real-SDK MethodMiddleware (#3630 bypass) & OutgoingMiddleware
# ---------------------------------------------------------------------------
def test_hook3_method_middleware_lists_and_blocks_direct_hidden_call() -> None:
    mw = make_sdk_method_middleware(allowed_tools_fn=lambda ctx: ("echo",))
    srv = _build_echo_server(middleware=[mw])

    async def go():
        async with mcp.Client(srv) as client:
            listed = await client.list_tools()
            names = [t.name for t in listed.tools]
            assert names == ["echo"]
            assert listed.cache_scope == "private"
            ok = await client.call_tool("echo", {"text": "allowed"})
            assert ok.structured_content == {"text": "allowed"}

        # #3630 direct-call bypass: skip list_tools completely and invoke hidden tool directly
        async with mcp.Client(srv) as client2:
            with pytest.raises(mcp.MCPError, match="tool not permitted: admin_only"):
                await client2.call_tool("admin_only", {})

    _run(go())


def test_hook3_outgoing_middleware_real_sdk_contract() -> None:
    out_mw = make_sdk_outgoing_middleware(
        is_permitted_fn=lambda msg: not str(getattr(msg, "method", "")).endswith("revoked"),
        forbidden_substrings=("LEAK_TOKEN",),
    )

    class _FakeSession:
        def __init__(self):
            self.sent: list[Any] = []
            self._layers: list[Any] = []

        def _with_layer(self, layer: Any) -> "_FakeSession":
            clone = _FakeSession()
            clone.sent = self.sent
            clone._layers = self._layers + [layer]
            return clone

    from dataclasses import dataclass

    @dataclass
    class _FakeCtx:
        session: Any

    async def go():
        base_sess = _FakeSession()
        ctx = _FakeCtx(base_sess)

        async def call_next(next_ctx: Any) -> str:
            layer_fn, _ = next_ctx.session._layers[-1]
            async def terminal(msg: Any) -> str:
                base_sess.sent.append(msg.method)
                return "sent"
            r_clean = await layer_fn(MCPMessage(method="notifications/progress", params={"msg": "ok"}, is_notification=True, context=None), terminal)
            r_leak = await layer_fn(MCPMessage(method="notifications/progress", params={"msg": "LEAK_TOKEN"}, is_notification=True, context=None), terminal)
            r_revoked = await layer_fn(MCPMessage(method="notifications/revoked", params={"msg": "ok"}, is_notification=True, context=None), terminal)
            return f"{r_clean}|{r_leak}|{r_revoked}"

        out = await out_mw(ctx, call_next)
        assert out == "sent|None|None"
        assert base_sess.sent == ["notifications/progress"]

    _run(go())
