"""Lazy zero-dependency UK AISI Inspect AI Approver & Reviewer adapters.

Uses stdlib ``importlib.import_module`` inside factory functions so importing
``layer0_boundary`` never requires ``inspect-ai`` at runtime.
"""

from __future__ import annotations

import importlib
import json
import re
from typing import Any, Mapping, Optional, Sequence

from .egress import EgressViolation, assert_dto_clean, compile_closed_dto
from .envelope import jcs_dumps
from .ingress import decode_uri_canonical, scan_ingress

_VALID_APPROVER_VIOLATIONS = ("reject", "terminate")
_VALID_REVIEWER_VIOLATIONS = ("terminate", "escalate")
_URI_ARG_KEYS = ("uri", "url", "path", "file", "resource")


def _check_arguments_immutable(
    args: Mapping[str, Any],
    *,
    protected_keys: Sequence[str],
    blocked_uri_patterns: Sequence[re.Pattern[str]],
) -> Optional[str]:
    """Read-only scan of tool-call arguments. Never mutates ``args``."""
    try:
        jcs_dumps(dict(args))
    except (ValueError, TypeError) as exc:
        return f"jcs_invalid:{exc}"

    def _walk(obj: Any, path: str) -> Optional[str]:
        if isinstance(obj, bool) or obj is None or isinstance(obj, (int, float)):
            return None
        if isinstance(obj, str):
            errs = scan_ingress(obj, mode="markdown_prose")
            if errs:
                return f"ingress_violation:{path}:{','.join(errs)}"
            return None
        if isinstance(obj, (list, tuple)):
            for i, item in enumerate(obj):
                err = _walk(item, f"{path}[{i}]")
                if err:
                    return err
            return None
        if isinstance(obj, Mapping):
            for k, v in obj.items():
                if not isinstance(k, str):
                    return f"non_string_key:{path}"
                k_errs = scan_ingress(k, mode="json_key", protected_keys=protected_keys)
                if k_errs:
                    return f"key_violation:{path}.{k}:{','.join(k_errs)}"
                if k.lower() in _URI_ARG_KEYS and isinstance(v, str):
                    decoded = decode_uri_canonical(v)
                    u_errs = scan_ingress(decoded, mode="uri")
                    if u_errs:
                        return f"uri_violation:{path}.{k}:{','.join(u_errs)}"
                    for pat in blocked_uri_patterns:
                        if pat.search(decoded):
                            return f"blocked_uri_policy:{path}.{k}"
                err = _walk(v, f"{path}.{k}")
                if err:
                    return err
            return None
        return f"unsupported_type:{path}:{type(obj).__name__}"

    return _walk(args, "args")


def _check_tool_output(
    candidate: Any,
    *,
    tool_name: str,
    allowed_fields: Optional[Mapping[str, Sequence[str]]],
    required_fields: Optional[Mapping[str, Sequence[str]]],
    forbidden_substrings: Sequence[str],
) -> Optional[str]:
    """Validate raw/serialized tool output without mutating it."""
    if candidate is None:
        return None
    structured: Any = None
    if isinstance(candidate, Mapping):
        structured = candidate
    elif isinstance(candidate, str):
        s = candidate.strip()
        if s.startswith("{"):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, dict):
                    structured = parsed
            except (json.JSONDecodeError, ValueError):
                structured = None
    try:
        if structured is not None and allowed_fields and tool_name in allowed_fields:
            unlisted = sorted(str(k) for k in structured.keys() if k not in allowed_fields[tool_name])
            if unlisted:
                return f"unlisted_fields:{','.join(unlisted)}"
            compile_closed_dto(
                structured,
                allowed_fields=allowed_fields[tool_name],
                required_fields=(required_fields or {}).get(tool_name, ()),
                forbidden_substrings=forbidden_substrings,
            )
        else:
            assert_dto_clean(
                candidate,
                path=f"tool:{tool_name}.output",
                forbidden_substrings=forbidden_substrings,
            )
    except EgressViolation as exc:
        return str(exc)
    return None


def make_inspect_approver(
    *,
    protected_keys: Sequence[str] = (),
    blocked_uri_patterns: Sequence[str] = (),
    on_violation: str = "reject",
) -> Any:
    """Return a real ``inspect_ai.approval.Approver`` enforcing Layer-0 ingress.

    Strictly obeys Inspect's non-mutation invariant: never modifies the
    incoming ``ToolCall`` or its ``arguments`` dict in place.
    """
    if on_violation not in _VALID_APPROVER_VIOLATIONS:
        raise ValueError(f"on_violation must be one of {_VALID_APPROVER_VIOLATIONS}, got {on_violation!r}")
    ia = importlib.import_module("inspect_ai.approval")
    pk = tuple(protected_keys)
    pats = tuple(re.compile(p, re.IGNORECASE) for p in blocked_uri_patterns)

    @ia.approver(name="layer0_boundary_approver")
    def _build():
        async def approve(message: Any, call: Any, view: Any, history: Any) -> Any:
            args = getattr(call, "arguments", None)
            args = {} if args is None else args
            reason = _check_arguments_immutable(args, protected_keys=pk, blocked_uri_patterns=pats)
            if reason is not None:
                return ia.Approval(decision=on_violation, explanation=f"layer0-boundary blocked: {reason}")
            return ia.Approval(decision="approve", explanation="layer0-boundary ingress clean")

        return approve

    return _build()


def make_inspect_reviewer(
    *,
    allowed_fields: Optional[Mapping[str, Sequence[str]]] = None,
    required_fields: Optional[Mapping[str, Sequence[str]]] = None,
    forbidden_substrings: Sequence[str] = (),
    on_violation: str = "terminate",
) -> Any:
    """Return a real ``inspect_ai.review.Reviewer`` checking tool results fail-closed.

    Defaults to ``on_violation="terminate"`` because Inspect's ``Review`` only
    permits ``"continue"``, ``"terminate"``, or ``"escalate"`` (and unanswered
    ``"escalate"`` continues). Inspects BOTH ``result`` (truncated message seen
    by model) and raw untruncated ``output``.
    """
    if on_violation not in _VALID_REVIEWER_VIOLATIONS:
        raise ValueError(f"on_violation must be one of {_VALID_REVIEWER_VIOLATIONS}, got {on_violation!r}")
    ir = importlib.import_module("inspect_ai.review")
    fsubs = tuple(forbidden_substrings)

    @ir.reviewer(name="layer0_boundary_reviewer")
    def _build():
        async def review(message: Any, call: Any, result: Any, output: Any, view: Any, history: Any) -> Any:
            tool_name = str(getattr(call, "function", "") or "")
            # Check untruncated raw output first, then rendered ChatMessageTool content/text
            for label, target in (("output", output), ("result", getattr(result, "content", None)), ("result_text", getattr(result, "text", None))):
                reason = _check_tool_output(
                    target,
                    tool_name=tool_name,
                    allowed_fields=allowed_fields,
                    required_fields=required_fields,
                    forbidden_substrings=fsubs,
                )
                if reason is not None:
                    return ir.Review(
                        decision=on_violation,
                        explanation=f"layer0-boundary {label} blocked: {reason}",
                    )
            return ir.Review(decision="continue", explanation="layer0-boundary egress clean")

        return review

    return _build()
