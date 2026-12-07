import json
from pathlib import Path
from typing import List
from urllib.parse import urlunsplit

from nextrace.domain.enums import AssetType
from nextrace.domain.models import Asset, AssetObservation, HttpExchange, utc_now_iso
from nextrace.scope.guard import ScopeGuard
from nextrace.security.redaction import RedactionEngine
from nextrace.storage.repositories import AssetRepository

MAX_HAR_FILE_BYTES = 100 * 1024 * 1024  # 100 MB max HAR size
MAX_HAR_INLINE_BYTES = 8 * 1024 * 1024  # 8 MB inline IPC bound


class HarImportError(ValueError):
    pass


class HarImporter:
    """
    Imports HTTP Archive (HAR 1.2) files from Burp Suite, OWASP ZAP, or browser devtools.
    Enforces file size limits and scrubs credentials before returning records.
    """

    def __init__(self, asset_repo: AssetRepository, redaction_engine: RedactionEngine = None):
        self.asset_repo = asset_repo
        self.redactor = redaction_engine or RedactionEngine()

    def import_file(self, file_path: Path, program_id: str, scope_guard: ScopeGuard) -> List[HttpExchange]:
        path = Path(file_path)
        if not path.exists():
            raise HarImportError(f"File not found: {file_path}")

        file_size = path.stat().st_size
        if file_size > MAX_HAR_FILE_BYTES:
            raise HarImportError(f"HAR file size ({file_size} bytes) exceeds limit ({MAX_HAR_FILE_BYTES} bytes)")

        content = path.read_text(encoding="utf-8", errors="replace")
        return self.import_content(content, program_id, scope_guard, source_name=path.name)

    def import_content(
        self,
        raw_content: str,
        program_id: str,
        scope_guard: ScopeGuard,
        source_name: str = "har_import",
        max_bytes: int = MAX_HAR_FILE_BYTES,
    ) -> List[HttpExchange]:
        encoded_size = len(raw_content.encode("utf-8"))
        if encoded_size > max_bytes:
            raise HarImportError(f"HAR content size ({encoded_size} bytes) exceeds limit ({max_bytes} bytes)")

        try:
            data = json.loads(raw_content)
        except Exception as e:
            raise HarImportError(f"Failed to parse HAR JSON: {str(e)}") from e

        if not isinstance(data, dict) or not isinstance(data.get("log"), dict) or not isinstance(data["log"].get("entries"), list):
            raise HarImportError("Invalid HAR 1.2 document: missing log.entries array")

        log_data = data.get("log", {})
        entries = log_data.get("entries", [])
        exchanges: List[HttpExchange] = []
        observed_assets: set[str] = set()

        for entry in entries:
            if not isinstance(entry, dict):
                continue
            req = entry.get("request", {})
            resp = entry.get("response", {})
            raw_url = req.get("url", "")
            if not isinstance(raw_url, str) or not raw_url:
                continue

            # Scope check
            decision = scope_guard.evaluate(raw_url)
            method = str(req.get("method", "GET")).upper()

            # Redact headers
            req_headers = {str(h.get("name", "")): str(h.get("value", "")) for h in req.get("headers", []) if isinstance(h, dict)}
            resp_headers = {str(h.get("name", "")): str(h.get("value", "")) for h in resp.get("headers", []) if isinstance(h, dict)}
            redacted_req_headers = self.redactor.redact_headers(req_headers)
            redacted_resp_headers = self.redactor.redact_headers(resp_headers)
            redacted_url = self.redactor.redact_url(raw_url)

            # Register asset with scope classification
            asset_id = None
            if decision.canonical_host and decision.canonical_host != "invalid":
                scheme = (decision.scheme or "https").lower()
                default_port = 443 if scheme == "https" else 80 if scheme == "http" else None
                authority = decision.canonical_host
                if decision.port is not None and decision.port != default_port:
                    authority = f"{authority}:{decision.port}"
                canonical_url = urlunsplit(
                    (scheme, authority, decision.canonical_path or "/", "", "")
                )
                asset = Asset(
                    program_id=program_id,
                    asset_type=AssetType.URL,
                    canonical_value=canonical_url,
                    display_value=redacted_url,
                    scope_status=decision.status,
                )
                saved = self.asset_repo.upsert(asset)
                asset_id = saved.id
                if asset_id not in observed_assets:
                    observed_assets.add(asset_id)
                    self.asset_repo.add_observation(
                        AssetObservation(
                            asset_id=asset_id,
                            source_type="import",
                            source_name=f"har:{source_name[:80]}",
                            summary_json={"method": method, "status": resp.get("status"), "collector_name": "HarImporter"},
                        )
                    )

            exchange = HttpExchange(
                program_id=program_id,
                asset_id=asset_id,
                source_type="har_import",
                method=method,
                url_redacted=redacted_url,
                request_headers_redacted_json=redacted_req_headers,
                response_status=resp.get("status"),
                response_headers_redacted_json=redacted_resp_headers,
                duration_ms=int(entry.get("time", 0) or 0),
                observed_at=entry.get("startedDateTime", utc_now_iso()),
            )
            exchanges.append(exchange)

        return exchanges
