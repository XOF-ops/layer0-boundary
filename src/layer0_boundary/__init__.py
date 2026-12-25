"""Zero-dependency Layer-0 structural containment and effect-binding primitives."""

from .attest import (
    AttestationError,
    DistilledClaim,
    TrustedRecord,
    UntrustedRecord,
    distill_untrusted,
    parse_trusted_record,
    parse_untrusted_record,
    verify_admit_digest,
)
from .canary import evaluate_belief_canary_gate
from .egress import EgressViolation, assert_dto_clean, assert_text_clean, compile_closed_dto
from .envelope import (
    INT_MAX,
    INT_MIN,
    build_envelope,
    canonicalize_jcs,
    compute_epoch_id,
    jcs_dumps,
    jcs_loads_strict,
    jcs_sha256,
    verify_envelope,
)
from .ingress import decode_uri_canonical, internal_skeleton, scan_ingress
from .mcp_v2 import (
    BoundaryMCPError,
    Layer0MethodMiddleware,
    Layer0OutgoingMiddleware,
    Layer0RawJSONASGIMiddleware,
    Layer0ToolExtension,
    jsonrpc_parse_error_frame,
    validate_stdio_frame,
)

__all__ = [
    "AttestationError",
    "BoundaryMCPError",
    "DistilledClaim",
    "EgressViolation",
    "INT_MAX",
    "INT_MIN",
    "Layer0MethodMiddleware",
    "Layer0OutgoingMiddleware",
    "Layer0RawJSONASGIMiddleware",
    "Layer0ToolExtension",
    "TrustedRecord",
    "UntrustedRecord",
    "assert_dto_clean",
    "assert_text_clean",
    "build_envelope",
    "canonicalize_jcs",
    "compile_closed_dto",
    "compute_epoch_id",
    "decode_uri_canonical",
    "distill_untrusted",
    "evaluate_belief_canary_gate",
    "internal_skeleton",
    "jcs_dumps",
    "jcs_loads_strict",
    "jcs_sha256",
    "jsonrpc_parse_error_frame",
    "parse_trusted_record",
    "parse_untrusted_record",
    "scan_ingress",
    "validate_stdio_frame",
    "verify_admit_digest",
    "verify_envelope",
]
