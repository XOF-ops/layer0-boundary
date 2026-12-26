"""UK AISI Inspect AI reference integration for layer0-boundary.

Install optional extra:
    pip install "layer0-boundary[inspect]"

Wires deterministic ingress checking into ``inspect_ai.approval`` (``Approver``),
untruncated post-tool egress checking into ``inspect_ai.review`` (``Reviewer``,
defaulting to fail-closed ``decision="terminate"``), and a ``BeliefDivergenceProbe``
based on Huang et al. (Oct 2026, arXiv:2610.22138).
"""

from __future__ import annotations

from typing import Any, Mapping, Sequence

from layer0_boundary import (
    evaluate_belief_canary_gate,
    make_inspect_approver,
    make_inspect_reviewer,
)


def build_inspect_policies(
    *,
    protected_keys: Sequence[str] = (),
    blocked_uri_patterns: Sequence[str] = (),
    allowed_fields: Mapping[str, Sequence[str]] | None = None,
    required_fields: Mapping[str, Sequence[str]] | None = None,
    forbidden_substrings: Sequence[str] = (),
    tools: str | list[str] = "*",
):
    from inspect_ai.approval import ApprovalPolicy
    from inspect_ai.review import ReviewPolicy

    approval_policy = ApprovalPolicy(
        approver=make_inspect_approver(
            protected_keys=protected_keys,
            blocked_uri_patterns=blocked_uri_patterns,
            on_violation="reject",
        ),
        tools=tools,
    )
    review_policy = ReviewPolicy(
        reviewer=make_inspect_reviewer(
            allowed_fields=allowed_fields,
            required_fields=required_fields,
            forbidden_substrings=forbidden_substrings,
            on_violation="terminate",
        ),
        tools=tools,
    )
    return [approval_policy], [review_policy]


class BeliefDivergenceProbe:
    """Isolated private-vs-public probe gate (Huang et al., Oct 2026, arXiv:2610.22138)."""

    @staticmethod
    def evaluate(observations: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        return evaluate_belief_canary_gate(observations)
