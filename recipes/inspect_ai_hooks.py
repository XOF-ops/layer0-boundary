"""UK AISI Inspect AI Layer-0 integration hooks (<30 LOC per pattern)."""

from inspect_ai.approval import Approval, Approver, approver
from inspect_ai.review import Review, Reviewer, reviewer

from layer0_boundary import EgressViolation, compile_closed_dto, jcs_sha256, scan_ingress, verify_admit_digest


@approver
def boundary_approver() -> Approver:
    async def approve(message, call, view, history) -> Approval:
        if errs := scan_ingress(str(call.arguments), mode="markdown_prose"):
            return Approval(decision="reject", explanation=f"Ingress violation: {errs}")
        digest = jcs_sha256({"tool": call.function, "args": call.arguments})
        if not verify_admit_digest(str(getattr(message, "text", "")), digest):
            return Approval(decision="escalate", explanation=f"Requires /admit sha256:{digest}")
        return Approval(decision="approve")

    return approve


@reviewer
def boundary_reviewer(allowed_fields: dict[str, tuple[str, ...]]) -> Reviewer:
    async def review(message, call, result, output, view, history) -> Review:
        if errs := scan_ingress(str(output), mode="markdown_prose"):
            return Review(decision="terminate", explanation=f"Egress ingress violation: {errs}")
        if isinstance(output, dict) and call.function in allowed_fields:
            try:
                compile_closed_dto(output, allowed_fields=allowed_fields[call.function])
            except EgressViolation as exc:
                return Review(decision="terminate", explanation=str(exc))
        return Review(decision="continue")

    return review
