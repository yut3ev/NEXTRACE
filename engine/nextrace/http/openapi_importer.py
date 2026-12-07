import json
from pathlib import Path
from typing import List
from urllib.parse import urlparse

import yaml

from nextrace.domain.enums import AssetType, ScopeStatus
from nextrace.domain.models import Asset, AssetObservation
from nextrace.scope.guard import ScopeGuard
from nextrace.storage.repositories import AssetRepository

MAX_OPENAPI_FILE_BYTES = 10 * 1024 * 1024  # 10 MB
MAX_OPENAPI_INLINE_BYTES = 8 * 1024 * 1024  # 8 MB inline IPC bound


class OpenAPIImportError(ValueError):
    pass


class OpenAPIImporter:
    """
    Parses OpenAPI 2.0 / 3.0 / 3.1 specifications in JSON or YAML format.
    Extracts API endpoints and parameters into normalized inventory assets.
    Enforces safe YAML parsing and size bounds.
    """

    def __init__(self, asset_repo: AssetRepository):
        self.asset_repo = asset_repo

    def import_file(self, file_path: Path, program_id: str, scope_guard: ScopeGuard) -> List[Asset]:
        path = Path(file_path)
        if not path.exists():
            raise OpenAPIImportError(f"File not found: {file_path}")

        file_size = path.stat().st_size
        if file_size > MAX_OPENAPI_FILE_BYTES:
            raise OpenAPIImportError(f"OpenAPI file size exceeds limit: {file_size} bytes")

        raw_content = path.read_text(encoding="utf-8", errors="replace")
        return self.import_content(raw_content, program_id, scope_guard, source_name=path.name)

    def import_content(
        self,
        raw_content: str,
        program_id: str,
        scope_guard: ScopeGuard,
        source_name: str = "openapi_import",
        max_bytes: int = MAX_OPENAPI_FILE_BYTES,
    ) -> List[Asset]:
        encoded_size = len(raw_content.encode("utf-8"))
        if encoded_size > max_bytes:
            raise OpenAPIImportError(f"OpenAPI content size exceeds limit: {encoded_size} bytes")

        # Parse YAML or JSON safely
        try:
            if raw_content.strip().startswith("{"):
                spec = json.loads(raw_content)
            else:
                spec = yaml.safe_load(raw_content)
        except Exception as e:
            raise OpenAPIImportError(f"Failed to parse OpenAPI YAML/JSON: {str(e)}") from e

        if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
            raise OpenAPIImportError("OpenAPI specification must be a dictionary with a paths object")

        # Extract base host / servers
        base_host = ""
        if "servers" in spec and isinstance(spec["servers"], list) and spec["servers"]:
            first_server = spec["servers"][0]
            server_url = first_server.get("url", "") if isinstance(first_server, dict) else ""
            if server_url.startswith("http"):
                base_host = urlparse(server_url).hostname or ""
            else:
                base_host = server_url
        elif "host" in spec:
            base_host = spec.get("host", "")

        paths = spec.get("paths", {})
        created_assets: List[Asset] = []

        for route, route_item in paths.items():
            if not isinstance(route_item, dict):
                continue

            for method in ("get", "post", "put", "delete", "patch", "options", "head"):
                if method in route_item:
                    target_repr = f"{base_host}{route}" if base_host else route

                    dec = scope_guard.evaluate(target_repr if "://" in target_repr else f"https://{target_repr}")

                    asset = Asset(
                        program_id=program_id,
                        asset_type=AssetType.ENDPOINT,
                        canonical_value=f"{method.upper()} {route}",
                        display_value=f"[{method.upper()}] {route}",
                        scope_status=dec.status if dec.canonical_host != "invalid" else ScopeStatus.UNKNOWN,
                        importance=2,
                    )
                    saved = self.asset_repo.upsert(asset)
                    self.asset_repo.add_observation(
                        AssetObservation(
                            asset_id=saved.id,
                            source_type="import",
                            source_name=f"openapi:{source_name[:80]}",
                            summary_json={"method": method.upper(), "route": route, "collector_name": "OpenAPIImporter"},
                        )
                    )
                    created_assets.append(saved)

        return created_assets
