"""Human-in-the-loop finding review with evidence-backed verification gates."""
from __future__ import annotations

from typing import Optional

from nextrace.domain.enums import AuditEventType, FindingStatus
from nextrace.domain.models import AuditEvent
from nextrace.security.redaction import RedactionEngine
from nextrace.storage.repositories import AuditRepository, EvidenceRepository, FindingRepository


_REVIEWABLE_STATUSES = {
    FindingStatus.CANDIDATE,
    FindingStatus.NEEDS_REVIEW,
    FindingStatus.VERIFIED,
    FindingStatus.FALSE_POSITIVE,
    FindingStatus.ACCEPTED_RISK,
    FindingStatus.FIXED,
    FindingStatus.REOPENED,
}


def review_finding(
    finding_id: str,
    new_status: FindingStatus,
    review_reason: str,
    *,
    finding_repo: FindingRepository,
    evidence_repo: EvidenceRepository,
    audit_repo: Optional[AuditRepository] = None,
    actual_behavior: Optional[str] = None,
    expected_behavior: Optional[str] = None,
    reproduction_steps_md: Optional[str] = None,
    remediation_md: Optional[str] = None,
    actor: str = "analyst",
) -> dict:
    """Apply an analyst decision; scanner output alone can never verify a finding."""
    if not isinstance(new_status, FindingStatus) or new_status not in _REVIEWABLE_STATUSES:
        raise ValueError("Unsupported analyst review status")
    if not isinstance(finding_id, str) or not finding_id.strip():
        raise ValueError("Finding ID is required")
    if not isinstance(review_reason, str):
        raise ValueError("A non-empty analyst review reason is required")
    reason = RedactionEngine().redact_text(review_reason.strip())[:2000]
    if not reason:
        raise ValueError("A non-empty analyst review reason is required")

    optional_text = {
        "actual_behavior": actual_behavior,
        "expected_behavior": expected_behavior,
        "reproduction_steps_md": reproduction_steps_md,
        "remediation_md": remediation_md,
        "actor": actor,
    }
    limits = {
        "actual_behavior": 4000,
        "expected_behavior": 4000,
        "reproduction_steps_md": 8000,
        "remediation_md": 8000,
        "actor": 80,
    }
    for field, value in optional_text.items():
        if value is not None and not isinstance(value, str):
            raise ValueError(f"{field} must be text")
        if isinstance(value, str) and len(value) > limits[field]:
            raise ValueError(f"{field} exceeds the {limits[field]} character limit")

    finding = finding_repo.get(finding_id)
    if finding is None:
        raise ValueError("Finding does not exist")

    evidence_ids = list(dict.fromkeys(finding.evidence_ids))
    if new_status == FindingStatus.VERIFIED:
        if not evidence_ids:
            raise ValueError("Verification requires at least one linked evidence item")
        if not (actual_behavior or "").strip() or not (expected_behavior or "").strip():
            raise ValueError("Verification requires both actual and expected behavior")
        if not (reproduction_steps_md or "").strip():
            raise ValueError("Verification requires reproducible steps")

    # Evidence must exist, belong to this program, and remain readable from the
    # repository's controlled evidence directory before it can support a decision.
    valid_evidence = []
    for evidence_id in evidence_ids:
        evidence = evidence_repo.get(evidence_id)
        if evidence is None or evidence.program_id != finding.program_id:
            continue
        if evidence_repo.read_content(evidence_id, max_bytes=256 * 1024) is None:
            continue
        valid_evidence.append(evidence_id)

    if new_status == FindingStatus.VERIFIED and not valid_evidence:
        raise ValueError("No readable, program-owned evidence is linked to this finding")

    clean = RedactionEngine()
    # An omitted field means "leave the previous analyst note unchanged". An
    # explicit empty string clears it. This prevents a status-only transition
    # from silently erasing the review record.
    actual_source = finding.actual_behavior if actual_behavior is None else actual_behavior
    expected_source = finding.expected_behavior if expected_behavior is None else expected_behavior
    reproduction_source = finding.reproduction_steps_md if reproduction_steps_md is None else reproduction_steps_md
    remediation_source = finding.remediation_md if remediation_md is None else remediation_md
    actual = clean.redact_text(actual_source or "")[:4000] or None
    expected = clean.redact_text(expected_source or "")[:4000] or None
    reproduction = clean.redact_text(reproduction_source or "")[:8000] or None
    remediation = clean.redact_text(remediation_source or "")[:8000] or None

    finding_repo.update_review(
        finding_id,
        new_status,
        reason,
        actual_behavior=actual,
        expected_behavior=expected,
        reproduction_steps_md=reproduction,
        remediation_md=remediation,
    )

    if audit_repo is not None:
        audit_repo.log(AuditEvent(
            actor=clean.redact_text(actor.strip() or "analyst")[:80],
            action=AuditEventType.FINDING_STATUS_CHANGED,
            entity_type="finding",
            entity_id=finding_id,
            result="success",
            summary_safe=clean.redact_text(
                f"Finding reviewed: {new_status.value}; evidence items checked: {len(valid_evidence)}"
            )[:300],
        ))

    updated = finding_repo.get(finding_id)
    return {
        "finding_id": finding_id,
        "status": updated.status.value,
        "review_reason": updated.review_reason,
        "verified_at": updated.verified_at,
        "evidence_checked": len(valid_evidence),
        "human_reviewed": True,
    }
