"""Attack Surface Graph builder from persisted workspace records."""
from __future__ import annotations

from typing import Any, Dict, List
from urllib.parse import urlsplit

from nextrace.domain.models import Asset, Evidence, Finding, Program


def build_attack_surface_graph(
    program: Program,
    assets: List[Asset],
    findings: List[Finding],
    evidence_items: List[Evidence],
) -> Dict[str, Any]:
    """Constructs a bounded node/edge graph linking Program -> Assets -> Tech -> Findings -> Evidence."""
    nodes: List[Dict[str, Any]] = []
    edges: List[Dict[str, str]] = []
    node_ids: set[str] = set()

    def add_node(node_id: str, kind: str, label: str, meta: Dict[str, Any]) -> None:
        if node_id in node_ids:
            return
        node_ids.add(node_id)
        nodes.append({"id": node_id, "kind": kind, "label": label[:80], "meta": meta})

    def add_edge(source: str, target: str, relation: str) -> None:
        if source in node_ids and target in node_ids and source != target:
            edges.append({"source": source, "target": target, "relation": relation})

    prog_node = f"program:{program.id}"
    add_node(prog_node, "program", program.name, {"program_id": program.id})

    host_nodes: Dict[str, str] = {}
    limited_assets = assets[:120]

    # First pass: domains, subdomains, IPs, services
    for asset in limited_assets:
        nid = f"asset:{asset.id}"
        add_node(nid, asset.asset_type.value, asset.display_value, {
            "asset_id": asset.id,
            "canonical_value": asset.canonical_value,
            "scope_status": asset.scope_status.value,
        })
        if asset.asset_type.value in {"domain", "subdomain", "ip"}:
            host_nodes[asset.canonical_value.lower()] = nid
            add_edge(prog_node, nid, "owns")

    # Second pass: URLs, endpoints, technologies, services linked to hosts or program
    for asset in limited_assets:
        nid = f"asset:{asset.id}"
        if asset.asset_type.value in {"domain", "subdomain", "ip"}:
            continue
        parent = prog_node
        if "://" in asset.canonical_value:
            host = (urlsplit(asset.canonical_value).hostname or "").lower()
            if host in host_nodes:
                parent = host_nodes[host]
        rel = "uses_tech" if asset.asset_type.value == "technology" else "exposes"
        add_edge(parent, nid, rel)

    # Findings & linked evidence
    evidence_by_id = {ev.id: ev for ev in evidence_items}
    for finding in findings[:80]:
        fnid = f"finding:{finding.id}"
        add_node(fnid, "finding", finding.title, {
            "finding_id": finding.id,
            "severity": finding.severity.value,
            "status": finding.status.value,
            "category": finding.category,
        })
        parent = f"asset:{finding.asset_id}" if finding.asset_id and f"asset:{finding.asset_id}" in node_ids else prog_node
        add_edge(parent, fnid, "has_finding")
        for eid in finding.evidence_ids[:10]:
            ev = evidence_by_id.get(eid)
            enid = f"evidence:{eid}"
            add_node(enid, "evidence", ev.title if ev else eid[:16], {
                "evidence_id": eid,
                "evidence_type": ev.evidence_type.value if ev else "unknown",
            })
            add_edge(fnid, enid, "evidenced_by")

    counts_by_kind: Dict[str, int] = {}
    for n in nodes:
        counts_by_kind[n["kind"]] = counts_by_kind.get(n["kind"], 0) + 1

    return {
        "program_id": program.id,
        "nodes": nodes,
        "edges": edges,
        "summary": {
            "total_nodes": len(nodes),
            "total_edges": len(edges),
            "by_kind": counts_by_kind,
        },
    }
