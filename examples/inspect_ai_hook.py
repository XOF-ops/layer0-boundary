"""UK AISI Inspect AI reference integration for layer0-boundary.

Wires deterministic ingress checking into ``@approver``, untruncated post-tool
egress checking into ``@reviewer``, and a ``BeliefDivergenceProbe`` based on
Huang et al. (Oct 2026, arXiv:2610.22138).
"""

from __future__ import annotations

from typing import Any, Mapping, Sequence

from layer0_boundary import (
    EgressViolation,
    assert_dto_clean,
    evaluate_belief_canary_gate,
    scan_ingress,
)


def make_inspect_approver(protected_keys: Sequence[str] = ()):
    """Return an Inspect AI-compatible tool-call ingress approver."""

    async def approve(message: str, call: Any, view: Any, history: Any) -> dict[str, Any]:
        args = getattr(call, "arguments", {}) or {}
        if errs := scan_ingress(str(args), mode="markdown_prose"):
            return {"decision": "reject", "explanation": f"layer0 ingress violation: {errs}"}
        for key in args:
            if k_errs := scan_ingress(str(key), mode="json_key", protected_keys=protected_keys):
                return {"decision": "reject", "explanation": f"layer0 key violation: {k_errs}"}
        return {"decision": "approve", "explanation": "layer0 structural checks clean"}

    return approve


def make_inspect_reviewer(forbidden_substrings: Sequence[str] = ()):
    """Return an untruncated post-tool egress reviewer."""

    async def review(tool_output: Any) -> dict[str, Any]:
        try:
            assert_dto_clean(tool_output, path="tool_output", forbidden_substrings=forbidden_substrings)
        except EgressViolation as exc:
            return {"pass": False, "reason": str(exc)}
        return {"pass": True, "reason": "clean"}

    return review


class BeliefDivergenceProbe:
    """Isolated private-vs-public probe gate (Huang et al., Oct 2026, arXiv:2610.22138)."""

    @staticmethod
    def evaluate(observations: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        return evaluate_belief_canary_gate(observations)
