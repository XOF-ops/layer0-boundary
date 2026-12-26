"""Composite 3-hook MCP Python SDK v2.4.1+ reference integration (Python >=3.11).

Install optional extra:
    pip install "layer0-boundary[mcp]"

Note on OAuth: ``validate_token_resource`` ships disabled by default in MCP v2.4.x;
enable ``validate_token_resource=True`` explicitly when configuring OAuth resource auth.
"""

from __future__ import annotations

from layer0_boundary import (
    Layer0RawJSONASGIMiddleware,
    make_sdk_extension,
    make_sdk_method_middleware,
    make_sdk_outgoing_middleware,
)


def build_guarded_asgi_app():
    from mcp.server import MCPServer

    # Hook 2 (SEP-3371 Extension, provisional in mcp 2.4.1; auto-wires mcp.MCPError & CallToolResult)
    ext = make_sdk_extension(
        allowed_fields={"read_summary": ("summary", "sha256")},
        forbidden_substrings=("INTERNAL_CANARY_TOKEN",),
        require_admit_digest=True,
        blocked_uri_patterns=(r"payroll\.csv$", r"\.env$"),
        max_output_chars=8192,
    )
    # Hook 3a (Provisional MethodMiddleware; closes #3630 direct-call bypass)
    method_mw = make_sdk_method_middleware(
        blocked_uri_patterns=(r"payroll\.csv$", r"\.env$"),
        allowed_tools_fn=lambda ctx: ("read_summary",),
    )
    # Hook 3b (Provisional OutgoingMiddleware; filters mid-flight notifications)
    outgoing_mw = make_sdk_outgoing_middleware(
        forbidden_substrings=("INTERNAL_CANARY_TOKEN",),
    )

    server = MCPServer(
        "layer0-guarded-demo",
        extensions=[ext],
        middleware=[method_mw, outgoing_mw],
    )

    @server.tool()
    def read_summary(uri: str) -> dict[str, str]:
        return {"summary": "ok", "sha256": "0" * 64}

    # Hook 1 wraps the ASGI app BEFORE StreamableHTTPServerTransport calls pydantic_core.from_json
    return Layer0RawJSONASGIMiddleware(server.streamable_http_app())
