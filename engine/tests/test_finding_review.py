import tempfile
from pathlib import Path

import pytest

from nextrace.analysis.finding_review import review_finding
from nextrace.domain.enums import Confidence, EvidenceType, FindingStatus, Severity
from nextrace.domain.models import Finding, Program
from nextrace.storage.database import Database
from nextrace.storage.migrations import MigrationRunner
from nextrace.storage.repositories import (
    AuditRepository,
    EvidenceRepository,
    FindingRepository,
    ProgramRepository,
)


def _repos(root: Path):
    db = Database(root / "review.db")
    MigrationRunner(db, Path(__file__).resolve().parent.parent / "migrations").run_pending_migrations()
    programs = ProgramRepository(db)
    findings = FindingRepository(db)
    evidence = EvidenceRepository(db)
    audit = AuditRepository(db)
    program = programs.create(Program(name="Finding Review Test"))
    return db, program, findings, evidence, audit


def test_verified_finding_requires_evidence_behavior_and_reproduction():
    with tempfile.TemporaryDirectory() as tmp:
        db, program, findings, evidence, audit = _repos(Path(tmp))
        try:
            finding = findings.create(Finding(
                program_id=program.id,
                title="Potential access control issue",
                category="authorization",
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                status=FindingStatus.NEEDS_REVIEW,
            ))
            args = dict(
                finding_id=finding.id,
                new_status=FindingStatus.VERIFIED,
                review_reason="Confirmed in isolated test account",
                finding_repo=findings,
                evidence_repo=evidence,
                audit_repo=audit,
                actual_behavior="User A can read User B's test record",
                expected_behavior="User A must not read User B's record",
                reproduction_steps_md="1. Authenticate as A\n2. Request B's fixture record",
            )
            with pytest.raises(ValueError, match="linked evidence"):
                review_finding(**args)

            ev = evidence.create_text_evidence(
                program.id, EvidenceType.HTTP_EXCHANGE, "Controlled lab exchange",
                "GET /fixture/record/2 -> HTTP 200; fixture only",
                source_ref="controlled-lab",
            )
            findings.link_evidence(finding.id, ev.id)
            with pytest.raises(ValueError, match="reproducible steps"):
                review_finding(**{**args, "reproduction_steps_md": ""})

            result = review_finding(**args)
            stored = findings.get(finding.id)
            assert result["status"] == "verified"
            assert result["evidence_checked"] == 1
            assert stored.status == FindingStatus.VERIFIED
            assert stored.actual_behavior.startswith("User A")
            assert stored.expected_behavior.startswith("User A")
            assert stored.reproduction_steps_md.startswith("1.")
            assert stored.verified_at is not None
            events = audit.list_events()
            assert len(events) == 1
            assert events[0].entity_id == finding.id
        finally:
            db.close()


def test_status_only_review_preserves_existing_review_details_and_redacts_secrets():
    with tempfile.TemporaryDirectory() as tmp:
        db, program, findings, evidence, audit = _repos(Path(tmp))
        try:
            finding = findings.create(Finding(
                program_id=program.id,
                title="Potential header issue",
                category="headers",
                severity=Severity.LOW,
                status=FindingStatus.NEEDS_REVIEW,
                actual_behavior="Authorization: Bearer abc.def.ghi",
                expected_behavior="No authorization header exposed",
                reproduction_steps_md="1. Open the controlled fixture",
                remediation_md="Remove the exposed header",
            ))
            result = review_finding(
                finding.id, FindingStatus.FALSE_POSITIVE, "Validated against fixture",
                finding_repo=findings, evidence_repo=evidence,
            )
            stored = findings.get(finding.id)
            assert result["status"] == "false_positive"
            assert "abc.def.ghi" not in stored.actual_behavior
            assert "REDACTED" in stored.actual_behavior
            assert stored.expected_behavior == "No authorization header exposed"
            assert stored.reproduction_steps_md == "1. Open the controlled fixture"
            assert stored.remediation_md == "Remove the exposed header"
        finally:
            db.close()


def test_review_rejects_non_text_fields_before_persistence():
    with tempfile.TemporaryDirectory() as tmp:
        db, program, findings, evidence, audit = _repos(Path(tmp))
        try:
            finding = findings.create(Finding(
                program_id=program.id,
                title="Potential header issue",
                category="headers",
                severity=Severity.LOW,
            ))
            with pytest.raises(ValueError, match="actual_behavior must be text"):
                review_finding(
                    finding.id, FindingStatus.NEEDS_REVIEW, "Reviewed",
                    finding_repo=findings, evidence_repo=evidence,
                    actual_behavior={"unexpected": "object"},
                )
            assert findings.get(finding.id).status == FindingStatus.CANDIDATE
        finally:
            db.close()


def test_false_positive_requires_reason_and_persists_analyst_decision():
    with tempfile.TemporaryDirectory() as tmp:
        db, program, findings, evidence, audit = _repos(Path(tmp))
        try:
            finding = findings.create(Finding(
                program_id=program.id,
                title="Potential header issue",
                category="headers",
                severity=Severity.LOW,
                status=FindingStatus.NEEDS_REVIEW,
            ))
            with pytest.raises(ValueError, match="reason"):
                review_finding(
                    finding.id, FindingStatus.FALSE_POSITIVE, " ",
                    finding_repo=findings, evidence_repo=evidence,
                )
            result = review_finding(
                finding.id, FindingStatus.FALSE_POSITIVE, "Header is set by the edge proxy",
                finding_repo=findings, evidence_repo=evidence, audit_repo=audit,
            )
            assert result["status"] == "false_positive"
            assert findings.get(finding.id).review_reason == "Header is set by the edge proxy"
        finally:
            db.close()
