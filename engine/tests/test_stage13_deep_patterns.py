import base64
import json
from pathlib import Path
import tempfile

from nextrace.analysis.api_deep_auditor import audit_api_schema_deep
from nextrace.analysis.correlation_engine import synthesize_attack_chains
from nextrace.analysis.jwt_analyzer import analyze_jwts
from nextrace.analysis.tls_dns_auditor import audit_tls_posture, inspect_cname_takeover_candidates
from nextrace.domain.enums import AssetType, MatcherType, ScopeRuleType, ScopeStatus, Severity
from nextrace.domain.models import Asset, Finding, Program, ScopeRule
from nextrace.scope.guard import ScopeGuard
from nextrace.storage.database import Database
from nextrace.storage.migrations import MigrationRunner
from nextrace.storage.repositories import (
    EvidenceRepository,
    FindingRepository,
    ProgramRepository,
)


def _b64(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


def test_deep_jwt_analyzer_flags_critical_and_high_patterns():
    with tempfile.TemporaryDirectory() as tmpdir:
        db = Database(Path(tmpdir) / "jwt.db")
        try:
            MigrationRunner(db, Path(__file__).resolve().parent.parent / "migrations").run_pending_migrations()
            prog = ProgramRepository(db).create(Program(name="JWT Target"))
            finding_repo = FindingRepository(db)
            ev_repo = EvidenceRepository(db)

            unsigned_jwt = f"{_b64({'alg': 'none', 'jku': 'https://attacker.invalid/jwks.json', 'kid': '../../etc/passwd'})}.{_b64({'sub': 'u1', 'role': 'admin', 'api_key': 'supersecret123'})}."
            res = analyze_jwts(
                f"Authorization: Bearer {unsigned_jwt}",
                program_id=prog.id,
                finding_repo=finding_repo,
                evidence_repo=ev_repo,
                create_candidates=True,
            )
            kinds = {i["kind"] for i in res["issues"]}
            assert "jwt_alg_none" in kinds
            assert "jwt_header_jku" in kinds
            assert "jwt_suspicious_kid" in kinds
            assert "jwt_missing_exp" in kinds
            assert "jwt_sensitive_payload" in kinds
            assert "supersecret123" not in json.dumps(res)
            assert res["created_candidate_findings"] >= 5
        finally:
            db.close()


def test_deep_openapi_and_graphql_auditor_flags_owasp_api_top10():
    openapi_spec = json.dumps({
        "openapi": "3.0.3",
        "paths": {
            "/admin/users/{id}": {
                "put": {
                    "parameters": [{"name": "callback_url", "in": "query"}],
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "email": {"type": "string"},
                                        "is_admin": {"type": "boolean"},
                                        "tenant_id": {"type": "string"},
                                    },
                                }
                            }
                        }
                    },
                    "responses": {
                        "200": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {"id": {"type": "string"}, "password_hash": {"type": "string"}},
                                    }
                                }
                            }
                        }
                    },
                }
            }
        },
    })
    oa_res = audit_api_schema_deep(openapi_spec)
    oa_kinds = {i["kind"] for i in oa_res["issues"]}
    assert "unprotected_operation" in oa_kinds
    assert "ssrf_redirect_sink" in oa_kinds
    assert "mass_assignment" in oa_kinds
    assert "excessive_data_exposure" in oa_kinds

    gql_spec = json.dumps({
        "data": {
            "__schema": {
                "mutationType": {"name": "Mutation"},
                "types": [
                    {"name": "Mutation", "fields": [{"name": "promoteToAdmin"}, {"name": "deleteUser"}]},
                    {"name": "User", "fields": [{"name": "id"}, {"name": "passwordHash"}]},
                ],
            }
        }
    })
    gql_res = audit_api_schema_deep(gql_spec)
    gql_kinds = {i["kind"] for i in gql_res["issues"]}
    assert "graphql_introspection" in gql_kinds
    assert "graphql_privileged_mutation" in gql_kinds
    assert "graphql_sensitive_field" in gql_kinds


def test_tls_posture_cname_takeover_and_attack_chain_correlation():
    guard = ScopeGuard([
        ScopeRule(program_id="p1", rule_type=ScopeRuleType.INCLUDE, matcher_type=MatcherType.DOMAIN, pattern="example.com", wildcard=True)
    ])

    # CNAME takeover candidates
    takeover = inspect_cname_takeover_candidates(
        [
            {"host": "docs.example.com", "cname": "org.github.io"},
            {"host": "outside.evil.org", "cname": "app.herokuapp.com"},
        ],
        guard,
    )
    assert len(takeover) == 1
    assert takeover[0]["provider"] == "GitHub Pages"

    # TLS deprecated protocol & expired certificate
    tls_res = audit_tls_posture(
        "p1",
        "legacy.example.com",
        guard,
        create_candidates=False,
        tls_probe=lambda _h, _p, _t: {
            "protocol": "TLSv1.0",
            "cipher": "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
            "not_after": "Jan 01 00:00:00 2020 GMT",
        },
    )
    tls_kinds = {i["kind"] for i in tls_res["issues"]}
    assert "deprecated_tls_protocol" in tls_kinds
    assert "weak_tls_cipher" in tls_kinds
    assert "expired_tls_certificate" in tls_kinds

    # Attack chain synthesis across CORS + JWT + BOLA + Mass Assignment + CISA KEV
    assets = [
        Asset(program_id="p1", asset_type=AssetType.URL, canonical_value="https://api.example.com/admin", display_value="https://api.example.com/admin", scope_status=ScopeStatus.IN_SCOPE),
        Asset(program_id="p1", asset_type=AssetType.TECHNOLOGY, canonical_value="next.js@14.0.0", display_value="Next.js@14.0.0", scope_status=ScopeStatus.IN_SCOPE),
    ]
    findings = [
        Finding(program_id="p1", title="Arbitrary CORS Reflection", category="cors_misconfiguration", severity=Severity.HIGH),
        Finding(program_id="p1", title="Unsigned JWT alg:none", category="authentication_jwt", severity=Severity.CRITICAL),
        Finding(program_id="p1", title="BOLA on /v1/orders/42", category="BOLA", severity=Severity.HIGH),
        Finding(program_id="p1", title="Mass Assignment is_admin", category="mass_assignment", severity=Severity.HIGH),
        Finding(program_id="p1", title="AWS Key in bundle.js", category="secret_exposure", severity=Severity.HIGH),
    ]
    corr = synthesize_attack_chains(assets, findings)
    assert corr["chain_count"] == 4
    assert corr["summary"]["critical_chains"] == 3
    assert corr["posture_score"] < 50
