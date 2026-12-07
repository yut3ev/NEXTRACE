"""Deterministic test planning from persisted, scope-validated assets.

Planning is intentionally side-effect free: it creates recommendations only.
Execution still goes through the normal job, scope, approval, and egress gates.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Mapping

from nextrace.domain.enums import AssetType, ScopeStatus
from nextrace.domain.models import Asset


@dataclass(frozen=True)
class PlannedTest:
    asset_id: str
    asset_value: str
    test_id: str
    title: str
    stage: str
    tool_id: str
    rationale: str
    priority: int
    active: bool
    requires_approval: bool
    prerequisites: tuple[str, ...]


class TestPlanner:
    """Build a bounded, deterministic test plan without launching tools."""

    def plan(
        self,
        assets: Iterable[Asset],
        *,
        completed_test_ids: Iterable[str] = (),
        include_active: bool = True,
    ) -> list[PlannedTest]:
        completed = set(completed_test_ids)
        planned: list[PlannedTest] = []
        for asset in assets:
            if asset.scope_status != ScopeStatus.IN_SCOPE:
                continue
            for candidate in self._candidates(asset, include_active=include_active):
                if candidate.test_id in completed:
                    continue
                planned.append(candidate)
        return sorted(planned, key=lambda item: (-item.priority, item.asset_value, item.test_id))

    def _candidates(self, asset: Asset, *, include_active: bool) -> list[PlannedTest]:
        base_priority = max(1, min(5, int(asset.importance)))
        common = {
            "asset_id": asset.id,
            "asset_value": asset.canonical_value,
            "requires_approval": True,
        }
        tests: list[PlannedTest] = []

        if asset.asset_type in {AssetType.DOMAIN, AssetType.SUBDOMAIN}:
            tests.append(PlannedTest(
                **common,
                test_id=f"{asset.id}:dns",
                title="Resolve authorized DNS records",
                stage="asset_discovery",
                tool_id="dnsx",
                rationale="A domain or subdomain needs bounded DNS observations before web checks.",
                priority=base_priority + 2,
                active=True,
                prerequisites=("scope_snapshot", "egress_allowlist"),
            ))
            if include_active:
                tests.append(PlannedTest(
                    **common,
                    test_id=f"{asset.id}:http",
                    title="Probe authorized HTTP services",
                    stage="endpoint_discovery",
                    tool_id="httpx",
                    rationale="HTTP probing is proposed only after DNS evidence and explicit active approval.",
                    priority=base_priority + 1,
                    active=True,
                    prerequisites=("dns_observation", "scope_snapshot", "egress_allowlist"),
                ))
        elif asset.asset_type in {AssetType.URL, AssetType.ENDPOINT}:
            tests.append(PlannedTest(
                **common,
                test_id=f"{asset.id}:crawl",
                title="Discover linked endpoints",
                stage="endpoint_discovery",
                tool_id="katana",
                rationale="An in-scope URL/endpoint can be crawled with bounded depth and rate limits.",
                priority=base_priority + 1,
                active=True,
                prerequisites=("scope_snapshot", "egress_allowlist", "rate_limit"),
            ))
            if include_active:
                tests.append(PlannedTest(
                    **common,
                    test_id=f"{asset.id}:templates",
                    title="Run selected vulnerability templates",
                    stage="vulnerability_checks",
                    tool_id="nuclei",
                    rationale="Template checks require evidence-backed scope and explicit human approval.",
                    priority=base_priority,
                    active=True,
                    prerequisites=("http_observation", "scope_snapshot", "egress_allowlist", "approval"),
                ))
        elif asset.asset_type in {AssetType.JS_FILE, AssetType.SERVICE}:
            tests.append(PlannedTest(
                **common,
                test_id=f"{asset.id}:content",
                title="Enumerate bounded content paths",
                stage="content_discovery",
                tool_id="ffuf",
                rationale="Content discovery is limited to the authorized asset and configured wordlist bounds.",
                priority=base_priority,
                active=True,
                prerequisites=("scope_snapshot", "egress_allowlist", "rate_limit", "approval"),
            ))
        elif asset.asset_type == AssetType.TECHNOLOGY:
            tests.append(PlannedTest(
                **common,
                test_id=f"{asset.id}:tech-review",
                title=f"Review CVEs & hardening for {asset.display_value}",
                stage="vulnerability_checks",
                tool_id="cve_matcher",
                rationale="Fingerprinted technology stack should be cross-checked against local CVE/KEV advisories and OWASP configuration controls.",
                priority=base_priority + 1,
                active=False,
                prerequisites=("version_confirmation", "local_cve_catalog"),
            ))
        return tests


def planned_test_to_dict(test: PlannedTest) -> Mapping[str, object]:
    """Serialize a plan for IPC/UI without exposing executable command strings."""
    return {
        "asset_id": test.asset_id,
        "asset_value": test.asset_value,
        "test_id": test.test_id,
        "title": test.title,
        "stage": test.stage,
        "tool_id": test.tool_id,
        "rationale": test.rationale,
        "priority": test.priority,
        "active": test.active,
        "requires_approval": test.requires_approval,
        "prerequisites": list(test.prerequisites),
    }
