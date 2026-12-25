"""Official MCP Python SDK v2 Layer-0 integration (<30 LOC)."""

from mcp import MCPError
from mcp.server import MCPServer, MethodHandler, MethodMiddleware, ServerRequestContext
from mcp.types import CallToolRequestParams, CallToolResult, Result, TextContent

from layer0_boundary import compile_closed_dto, jcs_sha256, scan_ingress, verify_admit_digest


class Layer0BoundaryMiddleware(MethodMiddleware):
    def __init__(self, allowed_fields: dict[str, tuple[str, ...]]) -> None:
        self.allowed_fields = allowed_fields

    async def on_call_tool(
        self,
        ctx: ServerRequestContext,
        params: CallToolRequestParams,
        call_next: MethodHandler[CallToolRequestParams, Result],
    ) -> Result:
        args = params.arguments or {}
        if errs := scan_ingress(str(args), mode="markdown_prose"):
            raise MCPError(code=-32602, message=f"Layer-0 ingress rejected: {errs}")
        digest = jcs_sha256({"tool": params.name, "args": args})
        token = (ctx.meta or {}).get("admit_token", "")
        if not verify_admit_digest(str(token), digest):
            msg = f"Effect binding required: /admit sha256:{digest}"
            return CallToolResult(content=[TextContent(type="text", text=msg)], is_error=True)
        res = await call_next(ctx, params)
        if isinstance(res, CallToolResult) and not res.is_error and res.structured_content is not None:
            compile_closed_dto(res.structured_content, allowed_fields=self.allowed_fields.get(params.name, ()))
        return res


mcp = MCPServer("GuardedTools", middleware=[Layer0BoundaryMiddleware({"echo": ("text",)})])
