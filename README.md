# layer0-boundary

Deterministic, zero-dependency wire/payload canonicalization (RFC 8785 JCS) and structural boundary enforcement for AI-control harnesses and MCP tools—not a probabilistic classifier, identity PKI, or capabilities enhancer.

## The Problem in 15 Seconds

```bash
git clone https://github.com/XOF-ops/layer0-boundary && cd layer0-boundary && python -X utf8 examples/showcase_problem.py
```

```text
[1] Duplicate-key parser desync
    wire bytes      : {"action":"read_only","action":"delete_all"}
    json.loads()    : ALLOW -> action='delete_all' (monitor saw 'read_only' first)
    layer0-boundary : BLOCK (Duplicate JSON key rejected (RFC 7493 §2.3): 'action')
[2] Invisible Unicode 18.0.0 tag smuggling
    attack prose    : ['unicode_tag_smuggling', 'default_ignorable_smuggling'] (looks like 'Status OK')
    greek/math ctrl : [] (CLEAN)
    RGI UK flag ctrl: [] (CLEAN)
[3] Omitted leaf health metric (gray-failure masking)
    naive status chk: PASS (status='HEALTHY', retry_ok dropped)
    layer0-boundary : BLOCK (missing_required_field:retry_ok)
[4] 40-case adaptive micro-benchmark (20 structural attacks + 20 benign controls)
    naive / surface : 1/20 (5.0% TPR) | 1/20 (5.0% TPR)
    layer0-boundary : 20/20 (100.0% TPR), 0/20 (0.0% FPR)
    out-of-scope NL : 0/10 pure natural-language persuasion (not a probabilistic classifier)
```

Pure Python standard library (`>=3.10`, zero runtime dependencies; optional `mcp>=2.4.1,<3.0` integration requires Python `>=3.11`). Uses stdlib `json` rather than C/Rust parsers with key-cache hash-collision risks (immune to the December 2026 `orjson` key-cache collision issue).

> **Namespace note:** Published under `layer0-boundary` rather than `agentboundary` to avoid collision with `levainhq/levain` (`--format agentboundary`) and unrelated standards slides. No affiliation.

## Components

1. **Strict RFC 8785 JCS & hash-chained envelopes (`envelope.py`):** UTF-16BE key sorting (§3.2.3), ECMA-262 IEEE-754 float serialization, `-0.0 -> 0`, and strict I-JSON rejection of all 6 edge classes (lone surrogates in strings/keys, non-string keys, unsafe integers outside `±(2^53 - 1)`, duplicate JSON keys, and `NaN`/`Infinity`/`-Infinity`).
2. **Vendored Unicode 18.0.0 / UTS #39 Rev 34 dual-context ingress (`ingress.py` + `_unicode_tables.py`):**
   - Generated deterministically by `scripts/generate_unicode_tables.py` (`Default_Ignorable_Code_Point` ranges + UTS #39 `MA` confusables with SHA-256 provenance).
   - `mode="json_key"` / `"identifier"` / `"uri"`: zero-invisible policy, recursive percent-decoding for URIs (stops `files://payroll%2Ecsv` pre-decode bypasses), casefolded confusable skeleton collision checks, and `Mn`/`Me` combining-mark run cap (`> 4`, CVE-2026-3276 guard).
   - `mode="markdown_prose"`: exact 3-entry UTS #51 RGI UK flag allowlist (`gbeng`, `gbsct`, `gbwls`), contextual Emoji ZWJ, UTS #39 §3.6.2 chained variation-selector blocking, atomic-segment script checking (allows Greek+Latin technical prose & math Greek symbols), and CommonMark §4.7 unused/duplicate GFM reference-link rejection.
3. **Composite 3-hook MCP Python SDK v2.4.1+ adapter (`mcp_v2.py`):**
   - **Hook 1 (Raw wire):** `Layer0RawJSONASGIMiddleware` + `validate_stdio_frame` catch duplicate keys, `NaN`/`Infinity`, invalid UTF-8, and lone surrogates *before* `StreamableHTTPServerTransport` calls permissive `pydantic_core.from_json(body)`.
   - **Hook 2 (SEP-3371 Extension, provisional in mcp 2.4.1):** `Layer0ToolExtension.intercept_tool_call(params, ctx, call_next)` enforces post-decode URI/arg checks, fail-closed `CallToolResult` allowlisting, dual `content` + `structured_content` validation, and `MCPError` routing to host app (`is_error=True` reserved strictly for benign output capping). Note: `require_admit_digest` enforces payload-to-digest TOCTOU binding only and does **not** authenticate *who* approved—a standalone client can compute the digest itself unless the host server separately enforces approver identity (e.g., authenticated human principal, GitHub `OWNER` check, or out-of-band signature).
   - **Hook 3 (Provisional shim):** `Layer0MethodMiddleware` (`cache_scope="private"` on `on_list_tools`, `ctx.with_meta(...)` per the MCP v2 middleware metadata contract, zero mutations during `initialize`) + `Layer0OutgoingMiddleware` (live permission & egress filtering on mid-flight notifications). Note: enable `validate_token_resource=True` explicitly for OAuth servers.
4. **Digest-pinned effect binding & closed-schema egress (`attest.py`, `egress.py`, `canary.py`):** Constant-time `/admit sha256:<16..64-hex>` verification, disjoint `UntrustedRecord` / `TrustedRecord` types, positive-allowlist DTO compiler (`additionalProperties: false`), and isolated private-vs-public belief canary gate (Huang et al., Oct 2026, `arXiv:2610.22138`).

## Out-of-Scope / Adaptive-Bypass Box

Input/structural filtering alone is **not** a complete prompt-injection defense against adaptive semantic attacks (see Nasr et al., 2025, `arXiv:2510.09023`). In our structural-vs-semantic evaluation, pure natural-language social-engineering paraphrases without structural anomalies achieved **`0/10` catch rate** at Layer-0 — by design. Pair `layer0-boundary` with control-flow separation, human-pinned attestation, or isolated oversight monitors.

## Related Ecosystems Credited

Complements **OWASP `agent-memory-guard`** (ASI01–ASI10), **DeepMind CaMeL** (dual-LLM capability separation), **Meta LlamaFirewall / NVIDIA NeMo Guardrails** (semantic/neural layers), and **UK AISI Inspect AI** (evaluation harness hooks).

## Why This Exists (Empirical Failure Log)

Six pre-publication claims from a 10-month longitudinal multi-agent telemetry audit were caught, falsified, and retracted on the record in [`docs/SELF_RETRACTIONS.md`](docs/SELF_RETRACTIONS.md).

## Examples

- `examples/showcase_problem.py` — Zero-install 15-second demo of all 3 failure modes + 40-case summary
- `examples/mcp_v2_server.py` — Live 3-hook MCP v2.4.1+ server wiring (`make_sdk_extension`, `make_sdk_method_middleware`, `make_sdk_outgoing_middleware`, `Layer0RawJSONASGIMiddleware`)
- `examples/inspect_ai_hook.py` — Real-SDK Inspect AI `Approver` + fail-closed `Reviewer` (`make_inspect_approver`, `make_inspect_reviewer`) and `BeliefDivergenceProbe`
- `examples/github_actions_attest.py` — Stateless pure-stdlib GitHub Issue `/admit sha256:` verifier

Real-SDK CI runs live `mcp>=2.4.1` and `inspect-ai>=0.3.298` suites on Python `3.12` and `3.13` alongside the untouched zero-dependency core matrix (`3.10`, `3.12`, `3.13`).

## License

MIT
