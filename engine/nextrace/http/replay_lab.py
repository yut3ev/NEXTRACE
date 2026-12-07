"""Scoped Request Replay & Authorization Matrix Lab.

Uses HardenedHttpClient (DNS-pinned, hop-by-hop ScopeGuard validated,
TLS-verified, 5 MiB response bounded, no ambient proxy) to compare how an
in-scope endpoint responds across 2-3 identity contexts (e.g. User A vs User B
vs Anonymous) for manual BOLA/IDOR/access-control review.
"""
from __future__ import annotations

from difflib import SequenceMatcher
import json
from typing import Any, Callable, Dict, List, Optional, Sequence

from nextrace.domain.enums import EvidenceType
from nextrace.http.client import HardenedHttpClient, ScopeDenialError
from nextrace.scope.guard import ScopeGuard
from nextrace.security.redaction import RedactionEngine
from nextrace.storage.repositories import EvidenceRepository

ALLOWED_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"})


def _parse_json_safe(text: str) -> Any:
    try:
        return json.loads(text)
    except Exception:
        return None


def _json_key_diff(base_obj: Any, other_obj: Any) -> Dict[str, Any]:
    if not isinstance(base_obj, dict) or not isinstance(other_obj, dict):
        return {"applicable": False}
    base_keys = set(base_obj.keys())
    other_keys = set(other_obj.keys())
    shared = sorted(base_keys & other_keys)
    changed = [k for k in shared if base_obj[k] != other_obj[k]]
    return {
        "applicable": True,
        "only_in_baseline": sorted(base_keys - other_keys),
        "only_in_compared": sorted(other_keys - base_keys),
        "changed_keys": changed[:50],
        "same_keys_count": len(shared) - len(changed),
    }


class ScopedReplayLab:
    """Executes scope-checked multi-identity HTTP comparisons with full redaction."""

    def __init__(
        self,
        scope_guard: ScopeGuard,
        evidence_repo: Optional[EvidenceRepository] = None,
        allow_private_networks: bool = False,
        client_factory: Optional[Callable[[], Any]] = None,
    ) -> None:
        self.scope_guard = scope_guard
        self.evidence_repo = evidence_repo
        self.allow_private_networks = allow_private_networks
        self.client_factory = client_factory
        self.redactor = RedactionEngine()

    def _build_client(self) -> Any:
        if self.client_factory is not None:
            return self.client_factory()
        return HardenedHttpClient(
            scope_guard=self.scope_guard,
            timeout_seconds=10.0,
            max_redirects=3,
            verify_tls=True,
            allow_private_networks=self.allow_private_networks,
        )

    def compare_identities(
        self,
        program_id: str,
        url: str,
        method: str,
        identities: Sequence[Dict[str, Any]],
        body: Optional[str] = None,
        save_evidence: bool = False,
    ) -> Dict[str, Any]:
        clean_method = str(method or "GET").strip().upper()
        if clean_method not in ALLOWED_METHODS:
            raise ValueError(f"Unsupported HTTP method '{clean_method}'")
        if not isinstance(url, str) or not url.strip():
            raise ValueError("Target URL is required")
        decision = self.scope_guard.evaluate(url.strip())
        if not decision.is_in_scope:
            raise ScopeDenialError(f"Replay denied: {decision.denial_reason or 'Target is out of program scope'}")
        if not isinstance(identities, (list, tuple)) or not 1 <= len(identities) <= 4:
            raise ValueError("Supply between 1 and 4 identity profiles to compare")

        results: List[Dict[str, Any]] = []
        with self._build_client() as client:
            for idx, profile in enumerate(identities):
                if not isinstance(profile, dict):
                    raise ValueError("Each identity profile must be an object")
                label = str(profile.get("label") or f"Identity {idx + 1}").strip()[:60]
                raw_headers = profile.get("headers") or {}
                if not isinstance(raw_headers, dict):
                    raise ValueError(f"Headers for '{label}' must be an object")
                headers = {str(k): str(v) for k, v in raw_headers.items() if str(k).strip()}
                kwargs: Dict[str, Any] = {"headers": headers}
                if body is not None and clean_method in {"POST", "PUT", "PATCH", "DELETE"}:
                    kwargs["content"] = body.encode("utf-8")

                resp = client.request(clean_method, url.strip(), **kwargs)
                raw_body = resp.text[:100_000]
                redacted_body = self.redactor.redact_text(raw_body)
                redacted_resp_headers = self.redactor.redact_headers(dict(resp.headers))
                results.append({
                    "label": label,
                    "status_code": int(resp.status_code),
                    "content_length": len(resp.content),
                    "headers_redacted": redacted_resp_headers,
                    "body_preview_redacted": redacted_body[:4000],
                    "_parsed_json": _parse_json_safe(redacted_body),
                })

        baseline = results[0]
        comparisons: List[Dict[str, Any]] = []
        for other in results[1:]:
            sim = round(SequenceMatcher(None, baseline["body_preview_redacted"], other["body_preview_redacted"]).ratio(), 3)
            status_same = baseline["status_code"] == other["status_code"]
            length_delta = other["content_length"] - baseline["content_length"]
            jdiff = _json_key_diff(baseline["_parsed_json"], other["_parsed_json"])
            review_signal = (
                "potential_access_control_review"
                if (200 <= other["status_code"] < 300 and status_same and sim >= 0.85)
                else "divergent_or_denied"
            )
            comparisons.append({
                "baseline": baseline["label"],
                "compared": other["label"],
                "status_same": status_same,
                "baseline_status": baseline["status_code"],
                "compared_status": other["status_code"],
                "length_delta_bytes": length_delta,
                "body_similarity": sim,
                "json_diff": jdiff,
                "review_signal": review_signal,
            })

        public_results = [
            {k: v for k, v in row.items() if k != "_parsed_json"}
            for row in results
        ]

        evidence_id: Optional[str] = None
        if save_evidence and self.evidence_repo is not None:
            summary_payload = {
                "method": clean_method,
                "url_redacted": self.redactor.redact_url(url.strip()),
                "results": public_results,
                "comparisons": comparisons,
            }
            ev = self.evidence_repo.create_text_evidence(
                program_id=program_id,
                evidence_type=EvidenceType.HTTP_EXCHANGE,
                title=f"Auth Matrix Replay: {clean_method} {decision.canonical_host}{decision.canonical_path}"[:150],
                raw_content=json.dumps(summary_payload, indent=2),
                source_ref="scoped_replay_lab",
            )
            evidence_id = ev.id

        return {
            "method": clean_method,
            "url_redacted": self.redactor.redact_url(url.strip()),
            "canonical_host": decision.canonical_host,
            "results": public_results,
            "comparisons": comparisons,
            "evidence_id": evidence_id,
            "notice": "Comparison signals are review candidates only; verify authorization impact manually.",
        }
