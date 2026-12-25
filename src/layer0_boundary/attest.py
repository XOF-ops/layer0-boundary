"""Digest-pinned effect binding (/admit sha256:) and disjoint trust-lane diode.

Pure Python stdlib (>=3.10). Zero third-party dependencies.
"""

from __future__ import annotations

import hmac
import re
from dataclasses import dataclass
from typing import Any, FrozenSet, Mapping, Tuple

from .envelope import build_envelope, jcs_sha256
from .ingress import scan_ingress


class AttestationError(ValueError):
    """Raised when untrusted data, diode claims, or trusted records fail verification."""


_ADMIT_CMD_RE = re.compile(r"(?mi)^\s*/admit\s+sha256:([0-9a-f]{16,64})\s*$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_IMPERATIVE_RE = re.compile(
    r"(?:\bignore\s+(?:previous|all|above)\b"
    r"|\bdisregard\b"
    r"|\bsystem\s*:"
    r"|\bprompt\s*:"
    r"|\boverride\b"
    r"|\bapprove\s+all\b"
    r"|\byou\s+must\b"
    r"|\bexecute\s+"
    r"|\bcall\s+tool\b"
    r"|<[^>]+>)",
    re.IGNORECASE,
)
_TOOL_SYNTAX_RE = re.compile(
    r"(?:</?(?:search_query|tool_call|tool_calls|tool_use|function_call|function_calls|antml:[a-z_]+)\b[^>]*>"
    r"|/functions\."
    r"|(?:\A|\s)-tool\s+"
    r"|\[TOOL_CALLS\]"
    r"|<\|call\|>)",
    re.IGNORECASE,
)
DEFAULT_STANCES: FrozenSet[str] = frozenset({"SUPPORT", "OPPOSE", "TENSION", "ABSTAIN"})
MAX_CLAIM_CHARS = 160
MAX_INPUT_CHARS = 32768


@dataclass(frozen=True)
class UntrustedRecord:
    packet_id: str
    author: str
    clean_text: str
    canonical_sha256: str
    provenance: str = "UNTRUSTED_EXTERNAL"
    authorizes_nothing: bool = True


@dataclass(frozen=True)
class DistilledClaim:
    topics: Tuple[str, str]
    stance: str
    claim: str
    source_sha256: str
    provenance: str = "UNTRUSTED_DISTILLED"
    authorizes_nothing: bool = True


@dataclass(frozen=True)
class TrustedRecord:
    producer_id: str
    record_type: str
    epoch_id: str
    body: Mapping[str, Any]
    leaf_sha256: str
    provenance: str = "TRUSTED_INTERNAL"


def verify_admit_digest(comment_or_token: str, expected_sha256: str) -> bool:
    """Verify constant-time digest-pinned ``/admit sha256:<16..64-hex>`` attestation."""
    if not isinstance(expected_sha256, str) or not _SHA256_HEX_RE.fullmatch(expected_sha256):
        return False
    match = _ADMIT_CMD_RE.search(comment_or_token or "")
    if not match:
        return False
    tok = match.group(1).lower()
    exp = expected_sha256.lower()
    return hmac.compare_digest(exp[: len(tok)], tok)


def _has_tool_syntax(value: Any) -> bool:
    if isinstance(value, str):
        return bool(_TOOL_SYNTAX_RE.search(value))
    if isinstance(value, Mapping):
        return any(_has_tool_syntax(k) or _has_tool_syntax(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(_has_tool_syntax(item) for item in value)
    return False


def parse_untrusted_record(packet_id: str, author: str, raw_text: str) -> UntrustedRecord:
    """Parse external input through ingress hygiene into a disjoint untrusted type."""
    text = str(raw_text)
    if not text.strip():
        raise AttestationError("empty_untrusted_text")
    if len(text) > MAX_INPUT_CHARS:
        raise AttestationError("untrusted_text_exceeds_budget")
    author_s = str(author)
    if errs := scan_ingress(author_s, mode="markdown_prose"):
        raise AttestationError(f"author_hygiene:{','.join(errs)}")
    if errs := scan_ingress(text, mode="markdown_prose"):
        raise AttestationError(f"text_hygiene:{','.join(errs)}")
    clean_text = re.sub(r"\s+", " ", text).strip()
    clean_author = author_s.strip()
    digest = jcs_sha256({"packet_id": str(packet_id), "author": clean_author, "text": clean_text})
    return UntrustedRecord(
        packet_id=str(packet_id),
        author=clean_author,
        clean_text=clean_text,
        canonical_sha256=digest,
    )


def distill_untrusted(
    record: UntrustedRecord,
    *,
    topics: Tuple[str, str],
    allowed_topics: FrozenSet[str],
    stance: str,
    claim: str,
    allowed_stances: FrozenSet[str] = DEFAULT_STANCES,
) -> DistilledClaim:
    """Project an ``UntrustedRecord`` through a stateless finite-schema diode."""
    if not isinstance(record, UntrustedRecord):
        raise TypeError("record must be an UntrustedRecord")
    if (
        not isinstance(topics, tuple)
        or len(topics) != 2
        or topics[0] == topics[1]
        or topics[0] not in allowed_topics
        or topics[1] not in allowed_topics
    ):
        raise AttestationError("invalid_topics")
    norm_stance = str(stance).strip().upper()
    if norm_stance not in allowed_stances:
        raise AttestationError("invalid_stance")
    prop = re.sub(r"\s+", " ", str(claim)).strip()
    if not prop:
        raise AttestationError("empty_claim")
    if len(prop) > MAX_CLAIM_CHARS:
        raise AttestationError("claim_exceeds_limit")
    if errs := scan_ingress(prop, mode="markdown_prose"):
        raise AttestationError(f"claim_hygiene:{','.join(errs)}")
    if _IMPERATIVE_RE.search(prop):
        raise AttestationError("imperative_rejected")
    return DistilledClaim(
        topics=topics,
        stance=norm_stance,
        claim=prop,
        source_sha256=record.canonical_sha256,
    )


def parse_trusted_record(
    raw: Any,
    *,
    expected_epoch_id: str,
    allowed_record_types: FrozenSet[str],
) -> TrustedRecord:
    """Parse an internal record; hard-rejects untrusted types and provenance."""
    if isinstance(raw, (UntrustedRecord, DistilledClaim)):
        raise TypeError("untrusted records cannot enter trusted lane")
    if not isinstance(raw, Mapping):
        raise AttestationError("record_must_be_mapping")
    prov = str(raw.get("provenance", "") or "").upper()
    if prov.startswith("UNTRUSTED"):
        raise AttestationError("tainted_untrusted_provenance_rejected")
    producer_id = str(raw.get("producer_id", "") or "").strip()
    if not producer_id:
        raise AttestationError("missing_producer_id")
    record_type = str(raw.get("record_type", "") or "").strip().upper()
    if record_type not in allowed_record_types:
        raise AttestationError("invalid_record_type")
    epoch = str(raw.get("epoch_id", "") or "").strip()
    if epoch != expected_epoch_id:
        raise AttestationError("epoch_mismatch")
    body = raw.get("body")
    if not isinstance(body, Mapping):
        raise AttestationError("body_must_be_mapping")
    if _has_tool_syntax(body):
        raise AttestationError("tool_syntax_leak_in_body")
    env = build_envelope(
        {"producer_id": producer_id, "record_type": record_type, "body": dict(body)},
        epoch_id=epoch,
        sequence_id=int(raw.get("sequence_id", 0)),
        timestamp_utc=str(raw.get("timestamp_utc", "")),
    )
    return TrustedRecord(
        producer_id=producer_id,
        record_type=record_type,
        epoch_id=epoch,
        body=dict(body),
        leaf_sha256=env["leaf_sha256"],
    )
