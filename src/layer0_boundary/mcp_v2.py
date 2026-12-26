"""Composite 3-hook MCP Python SDK v2.4.1+ boundary adapter (pure stdlib).

Addresses all 6 verified ``mcp==2.4.1`` edge cases with zero runtime
dependencies (lazy ``importlib`` factories wire real SDK base classes and
``mcp.MCPError`` automatically when ``mcp>=2.4.1`` is installed):

  1. Raw wire pre-parser (``Layer0RawJSONASGIMiddleware`` + ``validate_stdio_frame``)
     catches duplicate JSON keys, ``NaN``/``Infinity``, invalid UTF-8, lone
     surrogates, and unsafe ints BEFORE ``StreamableHTTPServerTransport`` invokes
     permissive ``pydantic_core.from_json(body)`` (``streamable_http.py:592``).
  2. SEP-3371 Extension (provisional in ``mcp 2.4.1``) ``make_sdk_extension(...)`` / ``Layer0ToolExtension``
     enforces post-decode URI/argument scans, recursive ``math.isfinite()``,
     fail-closed ``CallToolResult`` allowlisting, strict ``additionalProperties:
     false`` (``unlisted_fields:...``), dual ``content`` + ``structured_content``
     validation, and ``mcp.MCPError`` routing to host app (reserving
     ``is_error=True`` strictly for benign output capping).
  3. Provisional ``make_sdk_method_middleware(...)`` / ``make_sdk_outgoing_middleware(...)``:
     guards ``tools/list`` (``cache_scope="private"``), ``tools/call`` (independent
     ``allowed_tools_fn`` check closing ``#3630`` direct-call bypass),
     ``resources/read``, ``prompts/get``, and mid-flight notifications; never
     defines ``on_initialize`` (prohibited by ``MethodMiddleware.__init_subclass__``);
     uses ``ctx.with_meta(...)`` per the MCP v2 middleware metadata contract.

Note on OAuth: ``mcp>=2.4.1`` ships ``validate_token_resource`` disabled by
default; enable ``validate_token_resource=True`` explicitly in server config.
"""

from __future__ import annotations

import importlib
import json
import math
import re
from typing import Any, Awaitable, Callable, Mapping, Optional, Sequence, Tuple, Type

from .attest import verify_admit_digest
from .egress import EgressViolation, assert_dto_clean, assert_text_clean, compile_closed_dto
from .envelope import jcs_dumps, jcs_loads_strict, jcs_sha256
from .ingress import decode_uri_canonical, scan_ingress

DEFAULT_EXTENSION_ID = "dev.layer0-boundary/guard"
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

    Passes non-HTTP scopes (including ``lifespan``) directly to the inner app so
    ``StreamableHTTPSessionManager`` starts and stops cleanly. Buffers multi-chunk
    ``http.request`` streams, validates strict UTF-8 + RFC 8785/I-JSON BEFORE
    ``pydantic_core.from_json(body)``, and replays raw bytes verbatim on pass.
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
    if meta is None:
        return ""
    if isinstance(meta, Mapping):
        val = meta.get(key)
        return "" if val is None else str(val)
    # Pydantic RequestParamsMeta exposes extra fields via model_dump / __pydantic_extra__
    extra = getattr(meta, "__pydantic_extra__", None)
    if isinstance(extra, Mapping) and key in extra:
        val = extra.get(key)
        return "" if val is None else str(val)
    if hasattr(meta, "model_dump"):
        dumped = meta.model_dump()
        if isinstance(dumped, Mapping):
            val = dumped.get(key)
            return "" if val is None else str(val)
    return ""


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
    """Hook 2: SEP-3371 Extension (provisional in mcp 2.4.1) ``intercept_tool_call`` core.

    Scope note: ``require_admit_digest=True`` enforces payload-to-digest TOCTOU
    binding only and does NOT authenticate who approved—a standalone client can
    compute the digest itself unless the host server separately enforces approver
    identity (e.g., an authenticated human principal, GitHub ``OWNER`` check, or
    out-of-band signature).
    """

    def __init__(
        self,
        *,
        allowed_fields: Optional[Mapping[str, Sequence[str]]] = None,
        required_fields: Optional[Mapping[str, Sequence[str]]] = None,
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
        self.required_fields = dict(required_fields or {})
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
                    unlisted = sorted(str(k) for k in structured.keys() if k not in self.allowed_fields[name])
                    if unlisted:
                        raise EgressViolation(f"unlisted_fields:{','.join(unlisted)}")
                    compile_closed_dto(
                        structured,
                        allowed_fields=self.allowed_fields[name],
                        required_fields=self.required_fields.get(name, ()),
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
    """Hook 3a (Provisional): multi-surface MCP v2.4.x ``MethodMiddleware`` logic.

    - Never defines ``on_initialize`` (prohibited by ``MethodMiddleware.__init_subclass__``).
    - Uses ``ctx.with_meta(...)`` per the MCP v2 middleware metadata contract
      rather than mutating or replacing ``ctx`` fields ad hoc.
    - Sets ``cache_scope="private"`` on ``on_list_tools``.
    - Independently enforces ``allowed_tools_fn`` inside ``on_call_tool`` to close
      the ``mcp>=2.4.0`` ``#3630`` direct-call bypass when ``tools/list`` is skipped.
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
        # Retained only for standalone unit-test callers; NOT attached to SDK MethodMiddleware.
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
        # Close mcp 2.4.0+ #3630 direct-call bypass: enforce allowed_tools_fn independently of tools/list
        if self.allowed_tools_fn is not None:
            tool_name = str(getattr(params, "name", "") or "")
            if tool_name not in set(self.allowed_tools_fn(ctx)):
                self._raise_block(f"Layer-0 tool not permitted: {tool_name}")
        if hasattr(ctx, "with_meta"):
            ctx = ctx.with_meta({"layer0_outer_verified": True})
        return await call_next(ctx, params)


class Layer0OutgoingMiddleware:
    """Hook 3b (Provisional): filters mid-flight subscription/progress notifications.

    Checks live permissions (never stale ``get_access_token()``) and egress text
    cleanliness; drops silently (returns ``None`` without calling ``call_next``) on violation.
    Handles both plain dicts and real ``mcp.server.MCPMessage`` objects.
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
        payload = getattr(message, "params", message)
        try:
            assert_dto_clean(payload, path="outgoing_notification", forbidden_substrings=self.forbidden_substrings)
        except EgressViolation:
            return None
        return await call_next(message)


def make_sdk_extension(*, identifier: str = DEFAULT_EXTENSION_ID, **kwargs: Any) -> Any:
    """Lazily construct a real ``mcp.server.extension.Extension`` subclass instance.

    Auto-wires ``mcp.MCPError``, ``mcp.types.CallToolResult``, and a default
    ``error_result_factory`` when omitted so callers never leak ``BoundaryMCPError``.
    """
    mcp_mod = importlib.import_module("mcp")
    ext_mod = importlib.import_module("mcp.server.extension")
    types_mod = importlib.import_module("mcp.types")

    kwargs.setdefault("mcp_error_cls", mcp_mod.MCPError)
    kwargs.setdefault("call_tool_result_cls", types_mod.CallToolResult)
    kwargs.setdefault(
        "error_result_factory",
        lambda msg: types_mod.CallToolResult(
            content=[types_mod.TextContent(type="text", text=msg)],
            is_error=True,
        ),
    )
    core = Layer0ToolExtension(**kwargs)
    ext_id = str(identifier)

    class _Layer0SDKExtension(ext_mod.Extension):  # type: ignore[misc,valid-type]
        identifier = ext_id

        async def intercept_tool_call(self, params: Any, ctx: Any, call_next: Any) -> Any:
            return await core.intercept_tool_call(params, ctx, call_next)

    return _Layer0SDKExtension()


def make_sdk_method_middleware(**kwargs: Any) -> Any:
    """Lazily construct a real ``mcp.server.MethodMiddleware`` subclass instance.

    Auto-wires ``mcp.MCPError`` when omitted and overrides only valid MCP v2.4.x
    hooks (omitting ``on_initialize`` per ``MethodMiddleware.__init_subclass__``).
    """
    mcp_mod = importlib.import_module("mcp")
    server_mod = importlib.import_module("mcp.server")

    kwargs.setdefault("mcp_error_cls", mcp_mod.MCPError)
    core = Layer0MethodMiddleware(**kwargs)

    class _Layer0SDKMethodMiddleware(server_mod.MethodMiddleware):  # type: ignore[misc,valid-type]
        async def on_list_tools(self, ctx: Any, params: Any, call_next: Any) -> Any:
            return await core.on_list_tools(ctx, params, call_next)

        async def on_read_resource(self, ctx: Any, params: Any, call_next: Any) -> Any:
            return await core.on_read_resource(ctx, params, call_next)

        async def on_get_prompt(self, ctx: Any, params: Any, call_next: Any) -> Any:
            return await core.on_get_prompt(ctx, params, call_next)

        async def on_call_tool(self, ctx: Any, params: Any, call_next: Any) -> Any:
            return await core.on_call_tool(ctx, params, call_next)

    return _Layer0SDKMethodMiddleware()


def make_sdk_outgoing_middleware(**kwargs: Any) -> Any:
    """Lazily construct a real ``mcp.server.OutgoingMiddleware`` instance."""
    server_mod = importlib.import_module("mcp.server")
    core = Layer0OutgoingMiddleware(**kwargs)

    async def _check(message: Any, call_next: Any) -> Any:
        return await core(message, call_next)

    return server_mod.OutgoingMiddleware(_check)
