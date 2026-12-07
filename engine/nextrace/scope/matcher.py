import ipaddress
from typing import Optional
from urllib.parse import urlsplit

from nextrace.domain.enums import MatcherType
from nextrace.domain.models import ScopeRule
from nextrace.scope.canonicalizer import canonicalize_host, parse_and_canonicalize_target


def normalize_domain_pattern(pattern: str) -> tuple[str, bool]:
    """Extracts a clean canonical domain pattern and wildcard flag from user input.

    Handles users pasting full URLs (e.g. 'https://www.example.com/') or trailing
    slashes ('example.com/') into a DOMAIN rule without crashing IDNA encoding.
    """
    raw = pattern.strip().lower()
    is_wild = False
    if raw.startswith("*."):
        is_wild = True
        raw = raw[2:]
    if "://" in raw:
        parts = urlsplit(raw)
        raw = parts.hostname or ""
    elif "/" in raw:
        raw = raw.split("/", 1)[0]
    if raw.startswith("*."):
        is_wild = True
        raw = raw[2:]
    # Strip optional :port on non-IPv6 hostnames
    if ":" in raw and not raw.startswith("[") and raw.count(":") == 1:
        host_part, port_part = raw.rsplit(":", 1)
        if port_part.isdigit():
            raw = host_part
    canon = canonicalize_host(raw)
    return canon, is_wild


def matches_domain(target_host: str, pattern: str, wildcard: bool) -> bool:
    """
    Boundary-aware hostname matching.
    Protects against deceptive prefix/suffix collisions like:
    'evil-example.com' or 'example.com.evil.test'.
    """
    canon_target = canonicalize_host(target_host)
    canon_pattern, pattern_wild = normalize_domain_pattern(pattern)
    wildcard = wildcard or pattern_wild

    # Exact match
    if canon_target == canon_pattern:
        return True

    if wildcard:
        # Must end with dot + pattern to be a valid subdomain
        if canon_target.endswith("." + canon_pattern):
            return True

    return False


def matches_ip_or_cidr(target_host: str, pattern: str) -> bool:
    """
    Matches IP literal or CIDR range.
    """
    clean_target = target_host.strip("[]")
    clean_pattern = pattern.strip().strip("[]")

    try:
        target_ip = ipaddress.ip_address(clean_target)
    except ValueError:
        return False

    # Check if pattern is a CIDR network
    if "/" in clean_pattern:
        try:
            network = ipaddress.ip_network(clean_pattern, strict=False)
            return target_ip in network
        except ValueError:
            return False
    else:
        try:
            pattern_ip = ipaddress.ip_address(clean_pattern)
            return target_ip == pattern_ip
        except ValueError:
            return False


def _matches_scheme_port(
    scheme: Optional[str],
    port: Optional[int],
    required_scheme: Optional[str],
    required_port: Optional[int],
) -> bool:
    if required_scheme and (scheme is None or scheme.lower() != required_scheme.lower()):
        return False
    if required_port is not None:
        effective_port = port
        if effective_port is None and scheme:
            effective_port = {"http": 80, "https": 443}.get(scheme.lower())
        if effective_port != required_port:
            return False
    return True


def matches_scope_rule(rule: ScopeRule, target_host: str, scheme: Optional[str] = None, port: Optional[int] = None, path: str = "/") -> bool:
    """
    Evaluates whether a target matches a specific ScopeRule.
    """
    if not _matches_scheme_port(scheme, port, rule.scheme, rule.port):
        return False

    if rule.matcher_type == MatcherType.DOMAIN:
        return matches_domain(target_host, rule.pattern, rule.wildcard)

    elif rule.matcher_type in (MatcherType.IP, MatcherType.CIDR):
        return matches_ip_or_cidr(target_host, rule.pattern)

    elif rule.matcher_type == MatcherType.URL_PREFIX:
        # Pattern can be full URL prefix or host + path prefix
        p_host, p_scheme, p_port, p_path = parse_and_canonicalize_target(rule.pattern)
        if not matches_domain(target_host, p_host, rule.wildcard):
            return False

        if not _matches_scheme_port(scheme, port, p_scheme, p_port):
            return False

        # Path prefix check
        clean_target_path = path if path.startswith("/") else "/" + path
        clean_pattern_path = p_path if p_path.startswith("/") else "/" + p_path

        if clean_pattern_path == "/":
            return True

        if clean_target_path == clean_pattern_path:
            return True

        if clean_target_path.startswith(clean_pattern_path.rstrip("/") + "/"):
            return True

        return False

    return False
