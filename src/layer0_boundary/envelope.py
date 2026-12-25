"""Strict RFC 8785 JSON Canonicalization Scheme (JCS) and hash-chained envelopes.

Pure Python stdlib (>=3.10). Fixes all 9 divergences vs. json.dumps:
  1. UTF-16BE code-unit object key sort (§3.2.3)
  2. +0.0 and -0.0 -> "0"
  3. Integral IEEE-754 floats < 1e21 omit ".0"
  4. Fixed-point decimal down to 1e-6 inclusive
  5. Unscaled integer up to < 1e21
  6. Unpadded scientific exponents (e-7, e+23)
  7. Reject NaN / +Infinity / -Infinity
  8. Reject lone UTF-16 surrogates (U+D800..U+DFFF); no NFC/NFKC mutation
  9. Reject duplicate JSON keys, non-str dict keys, and ints outside +/-(2^53 - 1)
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
from typing import Any, Dict, Mapping, Sequence

ENVELOPE_SCHEMA = "layer0.envelope/v1"
INT_MIN = -(2**53 - 1)
INT_MAX = 2**53 - 1
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ESC = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
}
_REQUIRED_KEYS = (
    "schema",
    "epoch_id",
    "sequence_id",
    "prev_leaf_sha256",
    "timestamp_utc",
    "payload",
    "leaf_sha256",
)


def _jcs_str(s: str) -> str:
    try:
        s.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"RFC 8785 lone surrogate rejected: {exc}") from exc
    return '"' + "".join(_ESC.get(c, f"\\u{ord(c):04x}" if ord(c) < 0x20 else c) for c in s) + '"'


def _jcs_num(v: int | float) -> str:
    if isinstance(v, bool):
        raise TypeError("bool must serialize as JSON literal, not number")
    if isinstance(v, int):
        if v < INT_MIN or v > INT_MAX:
            raise ValueError(f"Integer {v} outside I-JSON safe range [{INT_MIN}, {INT_MAX}]")
        return str(v)
    if not math.isfinite(v):
        raise ValueError(f"Non-finite float not permitted in RFC 8785: {v!r}")
    if v == 0.0:
        return "0"
    sign, raw = ("-" if v < 0 else ""), repr(abs(v))
    if "e" in raw or "E" in raw:
        mant, exp_s = raw.lower().split("e")
        exp = int(exp_s)
    else:
        mant, exp = raw, 0
    if "." in mant:
        ip, fp = mant.split(".")
        digits = ip + fp
        nz = len(digits) - len(digits.lstrip("0"))
        s, n = digits[nz:].rstrip("0"), exp + len(ip) - nz
    else:
        s, n = mant.rstrip("0"), exp + len(mant)
    k = len(s)
    if k <= n <= 21:
        body = s + ("0" * (n - k))
    elif 0 < n <= 21:
        body = f"{s[:n]}.{s[n:]}"
    elif -6 < n <= 0:
        body = "0." + ("0" * (-n)) + s
    else:
        ev = n - 1
        es = "+" if ev >= 0 else "-"
        body = f"{s}e{es}{abs(ev)}" if k == 1 else f"{s[0]}.{s[1:]}e{es}{abs(ev)}"
    return sign + body


def jcs_dumps(obj: Any) -> bytes:
    """Serialize ``obj`` deterministically to strict RFC 8785 JCS UTF-8 bytes."""
    if obj is None:
        return b"null"
    if isinstance(obj, bool):
        return b"true" if obj else b"false"
    if isinstance(obj, (int, float)):
        return _jcs_num(obj).encode("ascii")
    if isinstance(obj, str):
        return _jcs_str(obj).encode("utf-8")
    if isinstance(obj, (list, tuple)):
        return b"[" + b",".join(jcs_dumps(x) for x in obj) + b"]"
    if isinstance(obj, dict):
        items = []
        for k, v in obj.items():
            if not isinstance(k, str):
                raise TypeError(f"RFC 8785 object key must be str, got {type(k).__name__}")
            try:
                sk = k.encode("utf-16-be")
            except UnicodeEncodeError as exc:
                raise ValueError(f"Lone surrogate in object key: {exc}") from exc
            items.append((sk, k, v))
        items.sort(key=lambda t: t[0])
        return b"{" + b",".join(_jcs_str(k).encode("utf-8") + b":" + jcs_dumps(v) for _, k, v in items) + b"}"
    raise TypeError(f"Unsupported type for RFC 8785 JCS: {type(obj).__name__}")


canonicalize_jcs = jcs_dumps


def jcs_sha256(obj: Any) -> str:
    """Return lowercase hex SHA-256 over strict RFC 8785 JCS bytes."""
    return hashlib.sha256(jcs_dumps(obj)).hexdigest()


def jcs_loads_strict(raw: str | bytes) -> Any:
    """Parse JSON rejecting duplicate keys, non-standard constants, surrogates, and unsafe ints."""
    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"Duplicate JSON key rejected (RFC 7493 §2.3): {k!r}")
            out[k] = v
        return out

    def _no_const(c: str) -> Any:
        raise ValueError(f"Non-standard JSON constant rejected: {c!r}")

    text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
    parsed = json.loads(text, object_pairs_hook=_no_dups, parse_constant=_no_const)
    jcs_dumps(parsed)
    return parsed


def compute_epoch_id(active_policy_ids: Sequence[str]) -> str:
    """Return content-addressed SHA-256 over sorted unique policy/rule identifiers."""
    cleaned = [str(item).strip().upper() for item in active_policy_ids if str(item).strip()]
    if not cleaned:
        raise ValueError("active_policy_ids must be non-empty")
    if len(set(cleaned)) != len(cleaned):
        raise ValueError("active_policy_ids must be unique")
    return jcs_sha256(sorted(cleaned))


def build_envelope(
    payload: Mapping[str, Any],
    *,
    epoch_id: str,
    sequence_id: int,
    prev_leaf_sha256: str = "",
    timestamp_utc: str = "",
) -> Dict[str, Any]:
    """Wrap ``payload`` in an immutable RFC 8785 hash-chained envelope."""
    if not isinstance(payload, Mapping):
        raise TypeError("payload must be a mapping")
    if not isinstance(epoch_id, str) or not _SHA256_RE.fullmatch(epoch_id):
        raise ValueError("epoch_id must be 64 lowercase hex chars")
    if isinstance(sequence_id, bool) or not isinstance(sequence_id, int) or sequence_id < 0:
        raise ValueError("sequence_id must be a non-negative integer")
    if prev_leaf_sha256 and not _SHA256_RE.fullmatch(prev_leaf_sha256):
        raise ValueError("prev_leaf_sha256 must be empty or 64 lowercase hex chars")
    body: Dict[str, Any] = {
        "schema": ENVELOPE_SCHEMA,
        "epoch_id": epoch_id,
        "sequence_id": sequence_id,
        "prev_leaf_sha256": prev_leaf_sha256,
        "timestamp_utc": str(timestamp_utc),
        "payload": dict(payload),
    }
    body["leaf_sha256"] = jcs_sha256(body)
    return body


def verify_envelope(envelope: Mapping[str, Any]) -> bool:
    """Verify required envelope fields and constant-time RFC 8785 SHA-256 digest."""
    if not isinstance(envelope, Mapping) or not all(k in envelope for k in _REQUIRED_KEYS):
        return False
    claimed = envelope.get("leaf_sha256")
    if not isinstance(claimed, str) or not _SHA256_RE.fullmatch(claimed):
        return False
    body = {k: v for k, v in envelope.items() if k != "leaf_sha256"}
    try:
        expected = jcs_sha256(body)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(expected, claimed)
