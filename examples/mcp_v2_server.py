"""Composite 3-hook MCP Python SDK v2.4.1+ reference integration (Python >=3.11).

Install optional extra:
    pip install "layer0-boundary[mcp]"

Note on OAuth: ``validate_token_resource`` ships disabled by default in MCP v2.4.x;
enable ``validate_token_resource=True`` explicitly when configuring OAuth resource auth.
"""

from __future__ import annotations

from layer0_boundary import (
    Layer0MethodMiddleware,
    Layer0OutgoingMiddleware,
    Layer0RawJSONASGIMiddleware,
    Layer0ToolExtension,
)


def build_guarded_asgi_app():
    from mcp import MCPError
    from mcp.server import MCPServer
    from mcp.types import CallToolResult, TextContent

    ext = Layer0ToolExtension(
        allowed_fields={"read_summary": ("summary", "sha256")},
        forbidden_substrings=("INTERNAL_CANARY_TOKEN",),
        require_admit_digest=True,
        blocked_uri_patterns=(r"payroll\.csv$", r"\.env$"),
        max_output_chars=8192,
        call_tool_result_cls=CallToolResult,
        mcp_error_cls=MCPError,
        error_result_factory=lambda msg: CallToolResult(
            content=[TextContent(type="text", text=msg)],
            is_error=True,
        ),
    )
    mw = Layer0MethodMiddleware(blocked_uri_patterns=(r"payroll\.csv$", r"\.env$"))
    out_mw = Layer0OutgoingMiddleware(forbidden_substrings=("INTERNAL_CANARY_TOKEN",))

    server = MCPServer(
        "layer0-guarded-demo",
        middleware=[mw],
        # Attach ``ext`` via the server's SEP-3371 extension registry and ``out_mw``
        # via OutgoingMiddleware when wiring your live deployment.
        # Enable OAuth resource audience check explicitly: validate_token_resource=True.
    )
    # Hook 1 wraps the ASGI app BEFORE StreamableHTTPServerTransport calls pydantic_core.from_json
    asgi_app = Layer0RawJSONASGIMiddleware(server.streamable_http_app())
    return asgi_app, ext, out_mw
