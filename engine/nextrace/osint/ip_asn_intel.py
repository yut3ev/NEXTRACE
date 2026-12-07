"""Built-in Pure-Python DNS Resolver & IP/ASN Intelligence Enricher.

Resolves A, AAAA, CNAME, MX, NS, and TXT records without external binaries
and enriches resolved IPs with ASN, network prefix, and organization metadata
via RDAP / BGPView, strictly gated by ScopeGuard.
"""
from __future__ import annotations

import ipaddress
import json
import socket
from typing import Any, Callable, Dict, List, Optional
import urllib.request

from nextrace.domain.enums import AssetType, ScopeStatus
from nextrace.domain.models import Asset, AssetObservation
from nextrace.scope.guard import ScopeGuard
from nextrace.storage.repositories import AssetRepository


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


def _default_doh_lookup(name: str, rtype: str, timeout: float = 5.0) -> List[str]:
    url = f"https://dns.google/resolve?name={name}&type={rtype}"
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": "NEXTRACE-DNS-Intel/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read(65_536).decode("utf-8", errors="replace"))
            return [str(ans.get("data", "")).strip().strip('"').rstrip(".") for ans in (data.get("Answer") or []) if ans.get("data")]
    except Exception:
        return []


def _default_asn_lookup(ip_str: str, timeout: float = 5.0) -> Dict[str, Any]:
    """Queries public RDAP for IP network/organization metadata; returns graceful fallback on failure."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved:
            return {"ip": ip_str, "asn": "PRIVATE", "org": "Private / Loopback Network", "prefix": f"{ip_str}/32", "country": "LOCAL"}
    except ValueError:
        return {"ip": ip_str, "asn": None, "org": None, "prefix": None, "country": None}

    url = f"https://rdap.arin.net/registry/ip/{ip_str}"
    req = urllib.request.Request(url, headers={"Accept": "application/rdap+json", "User-Agent": "NEXTRACE-ASN-Intel/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read(131_072).decode("utf-8", errors="replace"))
            cidr = None
            cidrs = data.get("cidr0_cidrs") or []
            if cidrs and isinstance(cidrs[0], dict):
                v4 = cidrs[0].get("v4prefix") or cidrs[0].get("v6prefix")
                length = cidrs[0].get("length")
                if v4 and length is not None:
                    cidr = f"{v4}/{length}"
            return {
                "ip": ip_str,
                "asn": data.get("handle") or data.get("name"),
                "org": data.get("name") or data.get("handle"),
                "prefix": cidr or f"{data.get('startAddress', ip_str)}-{data.get('endAddress', ip_str)}",
                "country": data.get("country"),
            }
    except Exception:
        return {"ip": ip_str, "asn": None, "org": None, "prefix": None, "country": None}


def enrich_dns_and_asn(
    target: str,
    *,
    program_id: Optional[str] = None,
    scope_guard: Optional[ScopeGuard] = None,
    asset_repo: Optional[AssetRepository] = None,
    persist: bool = False,
    dns_resolver: Optional[Callable[[str, str], List[str]]] = None,
    asn_lookup: Optional[Callable[[str], Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Resolves DNS records and enriches IP/ASN intelligence for an in-scope target."""
    clean = target.strip().lower().rstrip(".")
    if scope_guard is not None:
        decision = scope_guard.evaluate(clean)
        if not decision.is_in_scope:
            raise PermissionError(f"DNS/ASN intel denied: {decision.denial_reason or 'Target is outside program scope'}")
        clean = decision.canonical_host

    resolve = dns_resolver or _default_doh_lookup
    lookup_asn = asn_lookup or _default_asn_lookup

    records: Dict[str, List[str]] = {"A": [], "AAAA": [], "CNAME": [], "MX": [], "NS": [], "TXT": []}
    if _is_ip(clean):
        ip_obj = ipaddress.ip_address(clean.strip("[]"))
        records["AAAA" if ip_obj.version == 6 else "A"] = [ip_obj.compressed]
    else:
        for rtype in ("A", "AAAA", "CNAME", "MX", "NS", "TXT"):
            records[rtype] = resolve(clean, rtype)
        # Socket fallback if DoH returned no A/AAAA records
        if not records["A"] and not records["AAAA"] and dns_resolver is None:
            try:
                infos = socket.getaddrinfo(clean, None, type=socket.SOCK_STREAM)
                for info in infos:
                    addr = info[4][0].split("%", 1)[0]
                    if ":" in addr and addr not in records["AAAA"]:
                        records["AAAA"].append(addr)
                    elif "." in addr and addr not in records["A"]:
                        records["A"].append(addr)
            except OSError:
                pass

    ips = list(dict.fromkeys(records["A"] + records["AAAA"]))[:10]
    asn_profiles = [lookup_asn(ip) for ip in ips]

    persisted_assets = 0
    if persist and program_id and asset_repo is not None:
        for prof in asn_profiles:
            ip_val = prof["ip"]
            ip_status = ScopeStatus.IN_SCOPE
            if scope_guard is not None:
                ip_status = scope_guard.evaluate(ip_val).status
            saved = asset_repo.upsert(
                Asset(
                    program_id=program_id,
                    asset_type=AssetType.IP,
                    canonical_value=ip_val,
                    display_value=f"{ip_val} ({prof.get('org') or prof.get('asn') or 'IP'})",
                    scope_status=ip_status,
                    importance=2,
                )
            )
            asset_repo.add_observation(
                AssetObservation(
                    asset_id=saved.id,
                    source_type="osint",
                    source_name="dns_asn_intel",
                    summary_json={"resolved_from": clean, **prof},
                )
            )
            persisted_assets += 1

    return {
        "target": clean,
        "records": records,
        "ip_count": len(ips),
        "asn_intelligence": asn_profiles,
        "persisted_ip_assets": persisted_assets,
    }
