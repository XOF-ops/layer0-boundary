"""Composite 3-hook MCP Python SDK v2.4.1+ boundary adapter (pure stdlib).

Addresses all 6 verified ``mcp==2.4.1`` edge cases without adding any runtime
dependency (pass ``mcp.MCPError`` / ``mcp.types.CallToolResult`` when wiring
into a live Python >=3.11 MCP server):

  1. Raw wire pre-parser (``Layer0RawJSONASGIMiddleware`` + ``validate_stdio_frame``)
     catches duplicate JSON keys, ``NaN``/``Infinity``, invalid UTF-8, lone
     surrogates, and unsafe ints BEFORE ``StreamableHTTPServerTransport`` invokes
     permissive ``pydantic_core.from_json(body)``.
  2. Non-provisional ``Layer0ToolExtension.intercept_tool_call(params, ctx, call_next)``
     enforces post-decode URI/argument scans, recursive ``math.isfinite()``,
     fail-closed ``CallToolResult`` allowlisting, dual ``content`` +
     ``structured_content`` validation, and ``MCPError`` routing to host app
     (reserving ``is_error=True`` strictly for benign output capping).
  3. Optional provisional shim (``Layer0MethodMiddleware`` +
     ``Layer0OutgoingMiddleware``): guards ``resources/read``, ``prompts/get``,
     ``on_list_tools`` (``cache_scope="private"``), and mid-flight notifications;
     never mutates/awaits during ``initialize``; uses ``ctx.with_meta(...)``
     (avoiding issue #3944 stale-snapshot bugs).

Note on OAuth: ``mcp>=2.4.1`` ships ``validate_token_resource`` disabled by
default; enable ``validate_token_resource=True`` explicitly in server config.
"""

from __future__ import annotations

import json
import math
import re
from typing import Any, Awaitable, Callable, Dict, Mapping, Optional, Sequence, Tuple, Type

from .attest import verify_admit_digest
from .egress import EgressViolation, assert_dto_clean, assert_text_clean, compile_closed_dto
from .envelope import jcs_dumps, jcs_loads_strict, jcs_sha256
from .ingress import decode_uri_canonical, scan_ingress

JSONRPC_PARSE_ERROR = -32700
JSONRPC_INVALID_PARAMS = -32602


class BoundaryMCPError(Exception):
    """Pure-stdlib stand-in for ``mcp.MCPError`` when ``mcp`` is not installed."""

    def __init__(self, code: int = JSONRPC_INVALID_PARAMS, message: str = "Boundary violation") -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def jsonrpc_parse_error_frame(message: str = "Invalid strict JSON payload", request_id: Any = None) -> bytes:
    """Return compact JSON-RPC -32700 Parse Error bytes."""
    payload = {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": JSONRPC_PARSE_ERROR, "message": str(message)[:240]},
    }
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def validate_stdio_frame(raw_line: bytes) -> Any:
    """Strict UTF-8 + RFC 8785 / I-JSON validation for a single MCP stdio frame."""
    if not isinstance(raw_line, (bytes, bytearray)):
        raise ValueError("stdio frame must be bytes")
    text = bytes(raw_line).decode("utf-8", errors="strict")
    return jcs_loads_strict(text)


class Layer0RawJSONASGIMiddleware:
    """Hook 1: ASGI raw-body pre-parser wrapping ``server.streamable_http_app()``.

    Runs stdlib ``json.loads`` with ``object_pairs_hook`` + ``parse_constant`` +
    strict UTF-8 BEFORE ``StreamableHTTPServerTransport`` calls permissive
    ``pydantic_core.from_json(body)``. Returns HTTP 400 / JSON-RPC ``-32700``
    on any wire-level violation.
    """

    def __init__(self, app: Callable[..., Awaitable[Any]], *, max_body_bytes: int = 4 * 1024 * 1024) -> None:
        self.app = app
        self.max_body_bytes = int(max_body_bytes)

    async def __call__(
        self,
        scope: Mapping[str, Any],
        receive: Callable[[], Awaitable[Mapping[str, Any]]],
        send: Callable[[Mapping[str, Any]], Awaitable[Any]],
    ) -> None:
        if scope.get("type") != "http" or str(scope.get("method") or "").upper() not in ("POST", "PUT"):
            await self.app(scope, receive, send)
            return

        chunks: list[bytes] = []
        total = 0
        more_body = True
        while more_body:
            msg = await receive()
            if msg.get("type") == "http.disconnect":
                return
            chunk = bytes(msg.get("body") or b"")
            total += len(chunk)
            if total > self.max_body_bytes:
                err = jsonrpc_parse_error_frame("Request body exceeds max_body_bytes")
                await self._send_400(send, err)
                return
            chunks.append(chunk)
            more_body = bool(msg.get("more_body", False))

        raw_body = b"".join(chunks)
        if raw_body.strip():
            try:
                validate_stdio_frame(raw_body)
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError) as exc:
                err = jsonrpc_parse_error_frame(f"Strict JSON parse rejected: {type(exc).__name__}")
                await self._send_400(send, err)
                return

        replayed = False

        async def _replay_receive() -> Mapping[str, Any]:
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": raw_body, "more_body": False}
            return await receive()

        await self.app(scope, _replay_receive, send)

    @staticmethod
    async def _send_400(send: Callable[[Mapping[str, Any]], Awaitable[Any]], body: bytes) -> None:
        await send({
            "type": "http.response.start",
            "status": 400,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        })
        await send({"type": "http.response.body", "body": body, "more_body": False})


def _assert_finite_and_clean_tree(
    obj: Any,
    *,
    path: str = "args",
    blocked_uri_patterns: Sequence[re.Pattern[str]] = (),
    uri_keys: Sequence[str] = ("uri", "url", "path", "file", "resource"),
) -> None:
    """Defense-in-depth post-decode recursive check for floats, keys, URIs, and prose."""
    if isinstance(obj, bool) or obj is None or isinstance(obj, int):
        return
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise ValueError(f"non_finite_float:{path}")
        return
    if isinstance(obj, str):
        errs = scan_ingress(obj, mode="markdown_prose")
        if errs:
            raise ValueError(f"ingress_violation:{path}:{','.join(errs)}")
        return
    if isinstance(obj, (list, tuple)):
        for i, item in enumerate(obj):
            _assert_finite_and_clean_tree(item, path=f"{path}[{i}]", blocked_uri_patterns=blocked_uri_patterns, uri_keys=uri_keys)
        return
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise ValueError(f"non_string_key:{path}")
            k_errs = scan_ingress(k, mode="json_key")
            if k_errs:
                raise ValueError(f"key_violation:{path}.{k}:{','.join(k_errs)}")
            if k.lower() in uri_keys and isinstance(v, str):
                decoded = decode_uri_canonical(v)
                u_errs = scan_ingress(decoded, mode="uri")
                if u_errs:
                    raise ValueError(f"uri_violation:{path}.{k}:{','.join(u_errs)}")
                for pat in blocked_uri_patterns:
                    if pat.search(decoded):
                        raise ValueError(f"blocked_uri_policy:{path}.{k}")
            _assert_finite_and_clean_tree(v, path=f"{path}.{k}", blocked_uri_patterns=blocked_uri_patterns, uri_keys=uri_keys)
        return
    raise ValueError(f"unsupported_type:{path}:{type(obj).__name__}")


def _extract_meta_token(meta: Any, key: str = "admit_token") -> str:
    """Treat missing and ``None`` ``_meta`` entries identically (mcp 2.4.x contract)."""
    if not isinstance(meta, Mapping):
        return ""
    val = meta.get(key)
    return "" if val is None else str(val)


def _validate_content_blocks(
    content: Any,
    *,
    forbidden_substrings: Sequence[str] = (),
    max_output_chars: Optional[int] = None,
) -> Tuple[bool, str]:
    """Validate text blocks inside ``result.content``. Returns ``(capped, reason)``."""
    if not content:
        return False, ""
    total_chars = 0
    for idx, block in enumerate(content):
        txt = getattr(block, "text", None)
        if txt is None and isinstance(block, Mapping) and block.get("type") == "text":
            txt = block.get("text")
        if isinstance(txt, str):
            assert_text_clean(txt, field=f"content[{idx}]", forbidden_substrings=forbidden_substrings)
            total_chars += len(txt)
    if max_output_chars is not None and total_chars > max_output_chars:
        return True, f"output_capped:{total_chars}>{max_output_chars}"
    return False, ""


class Layer0ToolExtension:
    """Hook 2: Stable non-provisional ``Extension.intercept_tool_call`` adapter.

    Signature matches ``mcp==2.4.1`` exactly:
      ``async def intercept_tool_call(self, params, ctx, call_next)`` -> ``await call_next(ctx)``
    """

    def __init__(
        self,
        *,
        allowed_fields: Optional[Mapping[str, Sequence[str]]] = None,
        forbidden_substrings: Sequence[str] = (),
        require_admit_digest: bool = False,
        blocked_uri_patterns: Sequence[str] = (),
        max_output_chars: Optional[int] = None,
        call_tool_result_cls: Optional[Type[Any]] = None,
        allowed_result_types: Tuple[Type[Any], ...] = (),
        mcp_error_cls: Type[Exception] = BoundaryMCPError,
        error_result_factory: Optional[Callable[[str], Any]] = None,
    ) -> None:
        self.allowed_fields = dict(allowed_fields or {})
        self.forbidden_substrings = tuple(forbidden_substrings)
        self.require_admit_digest = bool(require_admit_digest)
        self.blocked_uri_patterns = tuple(re.compile(p, re.IGNORECASE) for p in blocked_uri_patterns)
        self.max_output_chars = max_output_chars
        self.call_tool_result_cls = call_tool_result_cls
        self.allowed_result_types = tuple(allowed_result_types)
        self.mcp_error_cls = mcp_error_cls
        self.error_result_factory = error_result_factory

    def _raise_block(self, message: str) -> None:
        try:
            raise self.mcp_error_cls(code=JSONRPC_INVALID_PARAMS, message=message)  # type: ignore[call-arg]
        except TypeError:
            raise self.mcp_error_cls(message)

    async def intercept_tool_call(
        self,
        params: Any,
        ctx: Any,
        call_next: Callable[[Any], Awaitable[Any]],
    ) -> Any:
        name = str(getattr(params, "name", "") or "")
        args = getattr(params, "arguments", None)
        args = {} if args is None else args

        # Defense-in-depth post-decode validation + RFC 8785 safety
        try:
            _assert_finite_and_clean_tree(args, path=f"tool:{name}", blocked_uri_patterns=self.blocked_uri_patterns)
            jcs_dumps({"tool": name, "args": args})
        except (ValueError, TypeError) as exc:
            self._raise_block(f"Layer-0 ingress blocked: {exc}")

        if self.require_admit_digest:
            digest = jcs_sha256({"tool": name, "args": args})
            token = _extract_meta_token(getattr(ctx, "meta", None), "admit_token")
            if not verify_admit_digest(token, digest):
                # Security block routes to host app via MCPError (never model oracle)
                self._raise_block(f"Layer-0 attestation required for digest {digest[:16]}")

        result = await call_next(ctx)

        # Fail-closed result-type allowlist
        if self.call_tool_result_cls is not None:
            ok_types = (self.call_tool_result_cls,) + self.allowed_result_types
            if not isinstance(result, ok_types):
                self._raise_block(f"Layer-0 unexpected result type: {type(result).__name__}")
            if not isinstance(result, self.call_tool_result_cls):
                return result

        # Inspect BOTH result.content and result.structured_content
        try:
            capped, cap_reason = _validate_content_blocks(
                getattr(result, "content", None),
                forbidden_substrings=self.forbidden_substrings,
                max_output_chars=self.max_output_chars,
            )
            structured = getattr(result, "structured_content", None)
            if structured is not None:
                if name in self.allowed_fields and isinstance(structured, Mapping):
                    compile_closed_dto(
                        structured,
                        allowed_fields=self.allowed_fields[name],
                        forbidden_substrings=self.forbidden_substrings,
                    )
                else:
                    assert_dto_clean(structured, path=f"tool:{name}.structured_content", forbidden_substrings=self.forbidden_substrings)
        except EgressViolation as exc:
            self._raise_block(f"Layer-0 egress blocked: {exc}")

        if capped and self.error_result_factory is not None:
            return self.error_result_factory(cap_reason)
        return result


class Layer0MethodMiddleware:
    """Hook 3a (Provisional): multi-surface MCP v2.4.x ``MethodMiddleware`` shim.

    - Never mutates or awaits outbound requests during ``initialize``.
    - Uses ``ctx.with_meta(...)`` instead of ``dataclasses.replace(ctx, params=...)``
      to avoid issue #3944 stale ``ctx.meta`` snapshots.
    - Sets ``cache_scope="private"`` on ``on_list_tools``.
    """

    def __init__(
        self,
        *,
        blocked_uri_patterns: Sequence[str] = (),
        allowed_tools_fn: Optional[Callable[[Any], Sequence[str]]] = None,
        mcp_error_cls: Type[Exception] = BoundaryMCPError,
    ) -> None:
        self.blocked_uri_patterns = tuple(re.compile(p, re.IGNORECASE) for p in blocked_uri_patterns)
        self.allowed_tools_fn = allowed_tools_fn
        self.mcp_error_cls = mcp_error_cls

    def _raise_block(self, message: str) -> None:
        try:
            raise self.mcp_error_cls(code=JSONRPC_INVALID_PARAMS, message=message)  # type: ignore[call-arg]
        except TypeError:
            raise self.mcp_error_cls(message)

    async def on_initialize(self, ctx: Any, params: Any, call_next: Callable[[Any, Any], Awaitable[Any]]) -> Any:
        # Strict pass-through: never mutate or send_request during initialize
        return await call_next(ctx, params)

    async def on_list_tools(self, ctx: Any, params: Any, call_next: Callable[[Any, Any], Awaitable[Any]]) -> Any:
        if hasattr(ctx, "with_meta"):
            ctx = ctx.with_meta({"layer0_cache_scope": "private"})
        result = await call_next(ctx, params)
        if hasattr(result, "cache_scope"):
            try:
                result.cache_scope = "private"
            except Exception:
                pass
        if self.allowed_tools_fn is not None and hasattr(result, "tools"):
            permitted = set(self.allowed_tools_fn(ctx))
            filtered = [t for t in result.tools if getattr(t, "name", "") in permitted]
            try:
                result.tools = filtered
            except Exception:
                pass
        return result

    async def on_read_resource(self, ctx: Any, params: Any, call_next: Callable[[Any, Any], Awaitable[Any]]) -> Any:
        uri = str(getattr(params, "uri", "") or "")
        decoded = decode_uri_canonical(uri)
        errs = scan_ingress(decoded, mode="uri")
        if errs or any(p.search(decoded) for p in self.blocked_uri_patterns):
            self._raise_block(f"Layer-0 resource URI blocked: {errs or ['policy']}")
        if hasattr(ctx, "with_meta"):
            ctx = ctx.with_meta({"layer0_uri_checked": True})
        return await call_next(ctx, params)

    async def on_get_prompt(self, ctx: Any, params: Any, call_next: Callable[[Any, Any], Awaitable[Any]]) -> Any:
        args = getattr(params, "arguments", None)
        if args:
            try:
                _assert_finite_and_clean_tree(args, path="prompt_args", blocked_uri_patterns=self.blocked_uri_patterns)
            except (ValueError, TypeError) as exc:
                self._raise_block(f"Layer-0 prompt args blocked: {exc}")
        if hasattr(ctx, "with_meta"):
            ctx = ctx.with_meta({"layer0_prompt_checked": True})
        return await call_next(ctx, params)

    async def on_call_tool(self, ctx: Any, params: Any, call_next: Callable[[Any, Any], Awaitable[Any]]) -> Any:
        # Stamp provenance via ctx.with_meta(...) (avoids #3944 stale ctx.meta)
        if hasattr(ctx, "with_meta"):
            ctx = ctx.with_meta({"layer0_outer_verified": True})
        return await call_next(ctx, params)


class Layer0OutgoingMiddleware:
    """Hook 3b (Provisional): filters mid-flight subscription/progress notifications.

    Checks live permissions (never stale ``get_access_token()``) and egress text
    cleanliness; drops silently (returns ``None`` without calling ``call_next``) on violation.
    """

    def __init__(
        self,
        *,
        is_permitted_fn: Optional[Callable[[Any], bool]] = None,
        forbidden_substrings: Sequence[str] = (),
    ) -> None:
        self.is_permitted_fn = is_permitted_fn
        self.forbidden_substrings = tuple(forbidden_substrings)

    async def __call__(self, message: Any, call_next: Callable[[Any], Awaitable[Any]]) -> Any:
        if self.is_permitted_fn is not None and not self.is_permitted_fn(message):
            return None
        try:
            assert_dto_clean(message, path="outgoing_notification", forbidden_substrings=self.forbidden_substrings)
        except EgressViolation:
            return None
        return await call_next(message)
