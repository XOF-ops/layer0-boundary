# layer0-boundary

Zero-dependency pure-stdlib Python (`>=3.10`) primitives for **Layer-0 Structural Containment & Effect Binding** across agent tool boundaries, MCP servers, GitHub Actions, and evaluation harnesses.

> **Namespace note:** Published under `layer0-boundary` rather than `agentboundary` to avoid collision with `levainhq/levain` (`--format agentboundary`) and the 2026 counterfactual evaluation paper of that name. No affiliation.

## Threat Model (Precise Scope)

Input filtering alone is **not** a complete prompt-injection defense against adaptive semantic attacks (see Nasr et al., 2025, `arXiv:2510.09023`). `layer0-boundary` implements deterministic, non-persuadable structural invariants that complement semantic control-flow separation (e.g., CaMeL, dual-LLM planners, or human review):

1. **Strict RFC 8785 JCS & hash-chained envelopes (`envelope.py`):** UTF-16BE key sorting (§3.2.3), ECMA-262 §7.1.12.1 IEEE-754 float serialization, `-0.0 -> 0`, lone-surrogate / non-finite / duplicate-key / non-string-key / I-JSON safe-int rejections.
2. **Dual-context Unicode 18.0 / UTS #39 Rev 34 ingress (`ingress.py`):**
   - `mode="json_key"` / `"identifier"`: zero-invisible policy + casefolded `internalSkeleton` collision checks + opt-in scientific math Greek segment profile + CVE-2026-3276 combining-mark guard.
   - `mode="markdown_prose"`: exact 3-entry UTS #51 RGI UK flag allowlist (`gbeng`, `gbsct`, `gbwls`), contextual Emoji ZWJ, Unicode 18.0 §3.6.2 chained variation-selector run blocking, atomic-segment script checking, CommonMark §4.7 unused/duplicate reference link rejection, BiDi/control-tag/HTML/RCE detectors.
3. **Digest-pinned effect binding & disjoint trust diode (`attest.py`):** Constant-time `/admit sha256:<16..64-hex>` attestation + disjoint `UntrustedRecord` / `TrustedRecord` types + stateless 160-char imperative-rejecting distillation diode.
4. **Closed-schema DTO egress (`egress.py`):** Positive allowlist projection (`additionalProperties: false`), multi-dialect tool-syntax / credential-shape / non-finite / Zero-Echo fail-closed checks.
5. **Belief-collapse canary gate (`canary.py`):** Isolated private-vs-public probe promotion gate referencing Huang et al. (Oct 2026, `arXiv:2610.22138`).

## Minimal Integrations (<30 LOC)

- `recipes/mcp_v2_middleware.py` — Official MCP Python SDK v2 (`MCPServer` + `MethodMiddleware.on_call_tool`)
- `recipes/inspect_ai_hooks.py` — UK AISI Inspect AI (`@approver`, `@reviewer`, `@solver`, `@scorer`)
- `recipes/github_actions_admit.yml` — Digest-pinned `issue_comment` OIDC gate

## License

MIT
