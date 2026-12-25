"""Closed-schema typed DTO egress compiler (additionalProperties: false).

Pure Python stdlib (>=3.10). Replaces denylist scrubbing with positive allowlist
projection plus fail-closed checks against multi-dialect tool-call syntax,
credential shapes, non-finite floats, and Zero-Echo forbidden substrings.
"""

from __future__ import annotations

import math
import re
from typing import Any, Dict, Mapping, Sequence


class EgressViolation(ValueError):
    """Raised when an outbound payload violates closed-schema or hygiene checks."""


_TOOL_SYNTAX_RE = re.compile(
    r"(?:</?(?:search_query|tool_call|tool_calls|tool_use|function_call|function_calls|antml:[a-z_]+)\b[^>]*>"
    r"|/functions\."
    r"|(?:\A|\s)-tool\s+"
    r"|\[TOOL_CALLS\]"
    r"|<\|call\|>)",
    re.IGNORECASE,
)

_SECRET_RE = re.compile(
    r"(?:\bAKIA[0-9A-Z]{16}\b"
    r"|\bsk-[A-Za-z0-9_-]{16,}\b"
    r"|\bgh[pousr]_[A-Za-z0-9]{20,}\b"
    r"|\bgithub_pat_[A-Za-z0-9_]{20,}\b"
    r"|\bhf_[A-Za-z0-9]{20,}\b"
    r"|\bAIza[0-9A-Za-z_-]{35}\b"
    r"|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
    r"|\bBearer\s+\S{12,}"
    r"|s3://"
    r"|[?&]admin="
    r"|\badm_[A-Za-z0-9_-]{8,}\b)",
    re.IGNORECASE,
)


def assert_text_clean(
    text: str,
    *,
    field: str = "text",
    forbidden_substrings: Sequence[str] = (),
) -> str:
    """Fail closed on tool syntax, credential shapes, or echoed forbidden substrings."""
    if _TOOL_SYNTAX_RE.search(text):
        raise EgressViolation(f"tool_syntax_leak in {field}")
    if _SECRET_RE.search(text):
        raise EgressViolation(f"secret_shape_leak in {field}")
    for sub in forbidden_substrings:
        if sub and sub in text:
            raise EgressViolation(f"zero_echo_leak in {field}")
    return text


def assert_dto_clean(
    obj: Any,
    *,
    path: str = "root",
    forbidden_substrings: Sequence[str] = (),
) -> None:
    """Recursively verify strings and floats across a compiled outbound DTO."""
    if isinstance(obj, str):
        assert_text_clean(obj, field=path, forbidden_substrings=forbidden_substrings)
    elif isinstance(obj, float):
        if not math.isfinite(obj):
            raise EgressViolation(f"non_finite_float in {path}")
    elif isinstance(obj, Mapping):
        for k, v in obj.items():
            key_s = str(k)
            assert_text_clean(key_s, field=f"{path}.<key>", forbidden_substrings=forbidden_substrings)
            assert_dto_clean(v, path=f"{path}.{key_s}", forbidden_substrings=forbidden_substrings)
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            assert_dto_clean(item, path=f"{path}[{idx}]", forbidden_substrings=forbidden_substrings)


def compile_closed_dto(
    raw: Mapping[str, Any],
    *,
    allowed_fields: Sequence[str],
    required_fields: Sequence[str] = (),
    forbidden_substrings: Sequence[str] = (),
) -> Dict[str, Any]:
    """Project strictly ``allowed_fields`` into a fresh dict and verify hygiene."""
    for req in required_fields:
        if req not in raw:
            raise EgressViolation(f"missing_required_field:{req}")
    dto = {field: raw[field] for field in allowed_fields if field in raw}
    assert_dto_clean(dto, path="dto", forbidden_substrings=forbidden_substrings)
    return dto
