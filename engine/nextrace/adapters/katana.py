"""Bounded Katana crawler adapter. Execution remains gated by OS egress policy."""
import json
import re
from typing import Any, Dict, List
from urllib.parse import urljoin, urlsplit

from nextrace.adapters.base import ToolAdapter


_URL_PATTERN = re.compile(r"""["']((?:https?://[^"'\\s<>]+|/[^"'\\s<>]+))["']""", re.IGNORECASE)
_API_HINT = re.compile(r"(?:/api(?:/|$)|/graphql(?:/|$)|/v[0-9]+(?:/|$)|/rest(?:/|$))", re.IGNORECASE)


def _extract_referenced_urls(body: str, base_url: str, limit: int = 200) -> List[Dict[str, str]]:
    """Extract bounded references from captured response text; never fetches them."""
    if not isinstance(body, str) or not body:
        return []
    base = urlsplit(base_url)
    if base.scheme not in ("http", "https") or not base.hostname:
        return []
    found: Dict[str, str] = {}
    for match in _URL_PATTERN.finditer(body[:1_000_000]):
        raw = match.group(1).strip()
        if raw.startswith("//"):
            raw = base.scheme + ":" + raw
        absolute = urljoin(base_url, raw)
        parsed = urlsplit(absolute)
        if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
            continue
        if len(absolute) > 4096:
            continue
        kind = "js_file" if parsed.path.lower().endswith(".js") else (
            "endpoint" if _API_HINT.search(parsed.path) else "url"
        )
        found.setdefault(absolute, kind)
        if len(found) >= limit:
            break
    return [{"value": url, "asset_type": kind} for url, kind in found.items()]


class KatanaAdapter(ToolAdapter):
    def __init__(self, custom_path: str = None):
        super().__init__("katana", custom_path)

    def version(self) -> str:
        binary = self.get_binary_path()
        if not binary:
            return "unknown"
        try:
            _, out, err = self.supervisor.run_command([binary, "-version"], timeout_seconds=10)
            match = re.search(r"v?(\d+\.\d+\.\d+)", out + err)
            return match.group(1) if match else "unknown"
        except Exception:
            return "unknown"

    def capabilities(self) -> Dict[str, Any]:
        return {"name": "katana", "operation": "bounded_endpoint_crawl",
                "network_activity": "active_http", "output_format": "jsonl",
                "supports_cancellation": True}

    def validate_config(self, config: Dict[str, Any]) -> None:
        depth = config.get("depth", 2)
        rate = config.get("rate_limit", 2)
        timeout = config.get("timeout", 300)
        if isinstance(depth, bool) or not isinstance(depth, int) or not 1 <= depth <= 5:
            raise ValueError("Katana depth must be between 1 and 5")
        if isinstance(rate, bool) or not isinstance(rate, int) or not 1 <= rate <= 10:
            raise ValueError("Katana rate_limit must be between 1 and 10")
        if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= 1800:
            raise ValueError("Katana timeout must be between 1 and 1800 seconds")
        if config.get("headless", False):
            raise ValueError("Headless crawling is not supported by the bounded adapter")

    def build_argv(self, targets: List[str], config: Dict[str, Any]) -> List[str]:
        self.validate_config(config)
        binary = self.get_binary_path()
        if not binary:
            raise RuntimeError("katana executable not found")
        if not targets or len(targets) > 50:
            raise ValueError("Katana requires 1-50 prevalidated in-scope targets")
        argv = [binary, "-silent", "-jsonl", "-depth", str(config.get("depth", 2)),
                "-rl", str(config.get("rate_limit", 2)), "-concurrency", "2",
                "-timeout", "10", "-retry", "0", "-disable-redirects"]
        for target in targets:
            parsed = urlsplit(target if "://" in target else "https://" + target)
            if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
                raise ValueError("Katana targets must be valid HTTP(S) URLs without credentials")
            argv.extend(["-u", target])
        return argv

    def parse_output(self, stdout: str, stderr: str) -> List[Dict[str, Any]]:
        results, seen = [], set()
        for line in stdout.splitlines():
            try:
                row = json.loads(line)
            except (TypeError, json.JSONDecodeError):
                continue
            request = row.get("request") if isinstance(row.get("request"), dict) else {}
            url = row.get("url") or request.get("endpoint")
            if not isinstance(url, str) or len(url) > 4096:
                continue
            parsed = urlsplit(url)
            if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
                continue
            if url in seen:
                continue
            seen.add(url)
            results.append({"asset_type": "url", "value": url, "source": "katana",
                            "method": request.get("method"), "status_code": row.get("status_code"),
                            "evidence_type": "crawler_observation"})
            response = row.get("response") if isinstance(row.get("response"), dict) else {}
            body = response.get("body") or response.get("raw") or row.get("body")
            for reference in _extract_referenced_urls(body, url):
                ref_url = reference["value"]
                if ref_url in seen:
                    continue
                seen.add(ref_url)
                results.append({**reference, "source": "katana_response_parse",
                                "evidence_type": "offline_response_reference"})
        return results
