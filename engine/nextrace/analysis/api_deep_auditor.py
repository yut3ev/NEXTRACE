"""Deep OpenAPI & GraphQL Security Analyzer (OWASP API Security Top 10, Offline).

Analyzes OpenAPI 2.0/3.x and GraphQL Introspection specifications locally to
uncover high-impact API design & authorization risks:
  - API1/API5 (BOLA/BFLA): unauthenticated or optional-auth state-changing/admin endpoints
  - API3 (Mass Assignment / Excessive Data Exposure): writable privilege/billing/tenant fields
    in request bodies or sensitive secrets/PII in response schemas
  - API4 (Unrestricted Resource Consumption): unbounded list/search endpoints
  - API7 (SSRF / Open Redirect Sinks): url/callback/webhook/redirect/proxy parameters
  - GraphQL: dangerous mutations, sensitive fields, and exposed introspection schemas
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional

import yaml

from nextrace.domain.enums import Confidence, EvidenceType, FindingStatus, Severity
from nextrace.domain.models import Finding
from nextrace.storage.repositories import EvidenceRepository, FindingRepository

_MASS_ASSIGNMENT_RE = re.compile(r"^(role|roles|is_?admin|admin|permissions|scope|scopes|balance|credits?|verified|is_?verified|tenant_?id|org_?id|owner_?id|user_?id|price|discount|status|tier)$", re.I)
_SENSITIVE_RESPONSE_RE = re.compile(r"(password|passwd|password_?hash|secret|api_?key|private_?key|access_?token|refresh_?token|ssn|credit_?card|salt)", re.I)
_SSRF_PARAM_RE = re.compile(r"(^|_)(url|uri|callback|webhook|redirect|redirect_uri|return_url|next|dest|destination|proxy|fetch|target|endpoint|host|avatar_url|image_url)$", re.I)
_ADMIN_PATH_RE = re.compile(r"/(admin|internal|staff|manage|console|superuser|system|billing|audit|debug)", re.I)
_DANGEROUS_GQL_MUTATION_RE = re.compile(r"(delete|remove|drop|grant|promote|admin|role|impersonate|resetPassword|transfer|refund|credit)", re.I)


def _resolve_schema(spec: Dict[str, Any], schema: Any, depth: int = 0) -> Dict[str, Any]:
    if not isinstance(schema, dict) or depth > 4:
        return {}
    ref = schema.get("$ref")
    if isinstance(ref, str) and ref.startswith("#/"):
        node: Any = spec
        for part in ref[2:].split("/"):
            if isinstance(node, dict) and part in node:
                node = node[part]
            else:
                return {}
        return _resolve_schema(spec, node, depth + 1)
    return schema


def _collect_properties(spec: Dict[str, Any], schema: Any) -> Dict[str, Any]:
    resolved = _resolve_schema(spec, schema)
    props: Dict[str, Any] = {}
    if isinstance(resolved.get("properties"), dict):
        props.update(resolved["properties"])
    for key in ("allOf", "anyOf", "oneOf"):
        for sub in resolved.get(key, []) or []:
            props.update(_collect_properties(spec, sub))
    return props


def audit_api_schema_deep(
    raw_content: str,
    program_id: Optional[str] = None,
    finding_repo: Optional[FindingRepository] = None,
    evidence_repo: Optional[EvidenceRepository] = None,
    create_candidates: bool = False,
) -> Dict[str, Any]:
    if not isinstance(raw_content, str) or not raw_content.strip():
        raise ValueError("API schema content is required")
    try:
        doc = json.loads(raw_content) if raw_content.strip().startswith("{") else yaml.safe_load(raw_content)
    except Exception as exc:
        raise ValueError(f"Failed to parse OpenAPI/GraphQL document: {exc}") from exc
    if not isinstance(doc, dict):
        raise ValueError("Schema document must be a JSON/YAML object")

    issues: List[Dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def add_issue(owasp: str, kind: str, severity: str, title: str, target: str, detail: str) -> None:
        key = (kind, target)
        if key in seen or len(issues) >= 150:
            return
        seen.add(key)
        issues.append({
            "owasp_api": owasp,
            "kind": kind,
            "severity": severity,
            "title": title,
            "target": target,
            "detail": detail,
            "status": "candidate",
        })

    # Mode A: GraphQL Introspection Schema
    gql_schema = doc.get("data", {}).get("__schema") if isinstance(doc.get("data"), dict) else doc.get("__schema")
    if isinstance(gql_schema, dict):
        add_issue("API8:2023", "graphql_introspection", "medium", "GraphQL Introspection Schema Available", "GraphQL __schema", "Full GraphQL schema introspection exposes all queries, mutations, and internal types.")
        mut_name = (gql_schema.get("mutationType") or {}).get("name")
        for t in gql_schema.get("types", []) or []:
            if not isinstance(t, dict):
                continue
            tname = str(t.get("name") or "")
            if tname.startswith("__"):
                continue
            for field in t.get("fields", []) or []:
                if not isinstance(field, dict) or not field.get("name"):
                    continue
                fname = str(field["name"])
                if tname == mut_name and _DANGEROUS_GQL_MUTATION_RE.search(fname):
                    add_issue("API5:2023", "graphql_privileged_mutation", "high", f"Privileged GraphQL mutation '{fname}' requires authorization review", f"Mutation.{fname}", "Verify server-side role/object authorization checks on this state-changing mutation.")
                if _SENSITIVE_RESPONSE_RE.search(fname):
                    add_issue("API3:2023", "graphql_sensitive_field", "high", f"Sensitive GraphQL field '{tname}.{fname}' exposed in schema", f"{tname}.{fname}", "Verify field-level authorization prevents unauthorized reads of sensitive attributes.")
    # Mode B: OpenAPI 2.0 / 3.x
    elif isinstance(doc.get("paths"), dict):
        global_sec = doc.get("security")
        for path, methods in doc["paths"].items():
            if not isinstance(methods, dict):
                continue
            path_params = methods.get("parameters", []) if isinstance(methods.get("parameters"), list) else []
            for method, op in methods.items():
                m_low = str(method).lower()
                if m_low not in {"get", "post", "put", "patch", "delete"} or not isinstance(op, dict):
                    continue
                op_ref = f"{m_low.upper()} {path}"

                # 1. BFLA / Missing Auth on state-changing or admin routes
                op_sec = op.get("security", global_sec)
                unprotected = (op_sec is None) or (isinstance(op_sec, list) and (len(op_sec) == 0 or any(isinstance(s, dict) and len(s) == 0 for s in op_sec)))
                if unprotected and (m_low in {"post", "put", "patch", "delete"} or _ADMIN_PATH_RE.search(path)):
                    sev = "high" if _ADMIN_PATH_RE.search(path) or m_low == "delete" else "medium"
                    add_issue("API5:2023", "unprotected_operation", sev, f"No mandatory security declared on {op_ref}", op_ref, "Operation allows unauthenticated or optional-auth invocation in OpenAPI spec; verify server-side auth enforcement.")

                # 2. SSRF / Open Redirect parameter sinks
                all_params = list(path_params) + (op.get("parameters", []) if isinstance(op.get("parameters"), list) else [])
                for p in all_params:
                    if not isinstance(p, dict):
                        continue
                    pname = str(p.get("name") or "")
                    if _SSRF_PARAM_RE.search(pname):
                        add_issue("API7:2023", "ssrf_redirect_sink", "high", f"Potential SSRF / Redirect parameter '{pname}' on {op_ref}", f"{op_ref}:{pname}", f"Parameter '{pname}' accepts URL/redirect-like values; verify strict allowlist and outbound egress controls.")

                # 3. Mass Assignment in requestBody (OpenAPI 3) or body param (Swagger 2)
                req_props: Dict[str, Any] = {}
                req_body = op.get("requestBody")
                if isinstance(req_body, dict):
                    for media in (req_body.get("content") or {}).values():
                        if isinstance(media, dict) and "schema" in media:
                            req_props.update(_collect_properties(doc, media["schema"]))
                for p in all_params:
                    if isinstance(p, dict) and p.get("in") == "body" and "schema" in p:
                        req_props.update(_collect_properties(doc, p["schema"]))

                writable_sensitive = [
                    name for name, prop_schema in req_props.items()
                    if _MASS_ASSIGNMENT_RE.match(str(name)) and not (isinstance(prop_schema, dict) and prop_schema.get("readOnly") is True)
                ]
                if writable_sensitive:
                    add_issue(
                        "API3:2023",
                        "mass_assignment",
                        "high",
                        f"Potential Mass Assignment ({', '.join(writable_sensitive[:4])}) on {op_ref}",
                        op_ref,
                        f"Request schema accepts writable privileged/ownership properties: {', '.join(writable_sensitive)}. Verify server ignores client-supplied values.",
                    )

                # 4. Excessive Data Exposure in 2xx responses
                for status_key, resp_obj in (op.get("responses") or {}).items():
                    if not str(status_key).startswith("2") or not isinstance(resp_obj, dict):
                        continue
                    resp_props: Dict[str, Any] = {}
                    for media in (resp_obj.get("content") or {}).values():
                        if isinstance(media, dict) and "schema" in media:
                            resp_props.update(_collect_properties(doc, media["schema"]))
                    if "schema" in resp_obj:
                        resp_props.update(_collect_properties(doc, resp_obj["schema"]))
                    leaked_fields = [name for name in resp_props.keys() if _SENSITIVE_RESPONSE_RE.search(str(name))]
                    if leaked_fields:
                        add_issue(
                            "API3:2023",
                            "excessive_data_exposure",
                            "high",
                            f"Sensitive fields ({', '.join(leaked_fields[:4])}) in {status_key} response of {op_ref}",
                            op_ref,
                            f"Response schema includes sensitive properties: {', '.join(leaked_fields)}. Verify DTO filtering.",
                        )
    else:
        raise ValueError("Document is neither an OpenAPI specification (missing paths) nor GraphQL Introspection (missing __schema)")

    created_findings = 0
    if create_candidates and program_id and finding_repo is not None and evidence_repo is not None:
        for item in issues[:25]:
            ev = evidence_repo.create_text_evidence(
                program_id=program_id,
                evidence_type=EvidenceType.FILE,
                title=f"API Deep Audit: {item['title'][:100]}",
                raw_content=f"OWASP API: {item['owasp_api']}\nTarget: {item['target']}\nKind: {item['kind']}\nDetail: {item['detail']}",
                source_ref="api_deep_auditor",
            )
            finding_repo.create(
                Finding(
                    program_id=program_id,
                    title=item["title"],
                    category=item["kind"],
                    severity=Severity(item["severity"]),
                    confidence=Confidence.MEDIUM,
                    status=FindingStatus.NEEDS_REVIEW,
                    impact=item["detail"],
                    evidence_ids=[ev.id],
                )
            )
            created_findings += 1

    return {
        "schema_type": "graphql" if isinstance(gql_schema, dict) else "openapi",
        "issue_count": len(issues),
        "high_severity_count": sum(1 for i in issues if i["severity"] in {"high", "critical"}),
        "issues": issues,
        "created_candidate_findings": created_findings,
        "network_used": False,
        "notice": "Deep offline API/GraphQL security audit complete. Verify each candidate against live authorization behavior.",
    }
