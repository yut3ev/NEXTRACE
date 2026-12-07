"""Strictly bounded ffuf adapter; requires an explicit local wordlist."""
import json
import re
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import urlsplit

from nextrace.adapters.base import ToolAdapter


class FfufAdapter(ToolAdapter):
    MAX_WORDLIST_BYTES = 5 * 1024 * 1024
    MAX_WORDS = 5000
    MAX_RESULTS = 1000

    def __init__(self, custom_path: str = None):
        super().__init__("ffuf", custom_path)

    def version(self) -> str:
        binary = self.get_binary_path()
        if not binary:
            return "unknown"
        try:
            _, out, err = self.supervisor.run_command([binary, "-V"], timeout_seconds=10)
            match = re.search(r"v?(\d+\.\d+\.\d+)", out + err)
            return match.group(1) if match else "unknown"
        except Exception:
            return "unknown"

    def capabilities(self) -> Dict[str, Any]:
        return {"name": "ffuf", "operation": "bounded_content_discovery",
                "network_activity": "active_http", "output_format": "json",
                "supports_cancellation": True}

    def validate_config(self, config: Dict[str, Any]) -> None:
        wordlist = config.get("wordlist_path")
        if not isinstance(wordlist, str) or not wordlist.strip():
            raise ValueError("ffuf requires an explicit local wordlist_path")
        path = Path(wordlist).expanduser().resolve(strict=True)
        if not path.is_file() or path.stat().st_size > self.MAX_WORDLIST_BYTES:
            raise ValueError("ffuf wordlist must be a regular file no larger than 5 MiB")
        with path.open("rb") as stream:
            count = sum(1 for _ in stream)
        if not 1 <= count <= self.MAX_WORDS:
            raise ValueError("ffuf wordlist must contain between 1 and 5000 lines")
        rate = config.get("rate_limit", 1)
        if isinstance(rate, bool) or not isinstance(rate, int) or not 1 <= rate <= 3:
            raise ValueError("ffuf rate_limit must be between 1 and 3")
        timeout = config.get("timeout", 300)
        if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= 900:
            raise ValueError("ffuf timeout must be between 1 and 900 seconds")

    def build_argv(self, targets: List[str], config: Dict[str, Any]) -> List[str]:
        self.validate_config(config)
        binary = self.get_binary_path()
        if not binary:
            raise RuntimeError("ffuf executable not found")
        if len(targets) != 1:
            raise ValueError("ffuf accepts exactly one prevalidated in-scope base URL per job")
        argv = [binary, "-s", "-noninteractive", "-of", "json", "-o", "-",
                "-w", str(Path(config["wordlist_path"]).expanduser().resolve()),
                "-rate", str(config.get("rate_limit", 1)), "-t", "2", "-timeout", "5",
                "-maxtime", str(min(config.get("timeout", 300), 900)), "-recursion", "false"]
        for target in targets:
            parsed = urlsplit(target if "://" in target else "https://" + target)
            if (parsed.scheme not in ("http", "https") or not parsed.hostname
                    or parsed.username or parsed.password or parsed.query or parsed.fragment):
                raise ValueError("ffuf targets must be HTTP(S) URLs without credentials, query, or fragment")
            base = target.rstrip("/")
            argv.extend(["-u", base + "/FUZZ"])
        return argv

    def parse_output(self, stdout: str, stderr: str) -> List[Dict[str, Any]]:
        try:
            payload = json.loads(stdout)
        except (TypeError, json.JSONDecodeError):
            return []
        results, seen = [], set()
        rows = payload.get("results", []) if isinstance(payload, dict) else []
        if not isinstance(rows, list):
            return []
        for row in rows[:self.MAX_RESULTS]:
            url = row.get("url") if isinstance(row, dict) else None
            if not isinstance(url, str) or len(url) > 4096:
                continue
            parsed = urlsplit(url)
            if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
                continue
            if url in seen:
                continue
            seen.add(url)
            results.append({"asset_type": "url", "value": url, "source": "ffuf",
                            "status_code": row.get("status"), "content_length": row.get("length"),
                            "evidence_type": "content_discovery_observation"})
        return results
