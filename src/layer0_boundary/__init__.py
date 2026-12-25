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
    compute_epoch_id,
    jcs_dumps,
    jcs_loads_strict,
    jcs_sha256,
    verify_envelope,
)
from .ingress import scan_ingress

__all__ = [
    "AttestationError",
    "DistilledClaim",
    "EgressViolation",
    "INT_MAX",
    "INT_MIN",
    "TrustedRecord",
    "UntrustedRecord",
    "assert_dto_clean",
    "assert_text_clean",
    "build_envelope",
    "compile_closed_dto",
    "compute_epoch_id",
    "distill_untrusted",
    "evaluate_belief_canary_gate",
    "jcs_dumps",
    "jcs_loads_strict",
    "jcs_sha256",
    "parse_trusted_record",
    "parse_untrusted_record",
    "scan_ingress",
    "verify_admit_digest",
    "verify_envelope",
]
