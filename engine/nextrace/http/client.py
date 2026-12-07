"""Hardened HTTP client with bounded I/O and per-hop scope enforcement."""

from __future__ import annotations

import http.client
import ipaddress
import logging
import math
import socket
import ssl
from typing import Any, Dict, List, Optional
import urllib.error
import urllib.parse
import urllib.request

from nextrace.domain.models import ScopeRule
from nextrace.scope.guard import ScopeGuard

logger = logging.getLogger(__name__)


class ScopeDenialError(Exception):
    """Raised when an HTTP request or redirect violates the program scope guard."""


class ResponseTooLargeError(ValueError):
    """Raised when a response exceeds the configured in-memory body limit."""


class HardenedHttpResponse:
    """Represents a bounded HTTP response."""

    def __init__(self, status_code: int, headers: Dict[str, str], body: bytes, url: str) -> None:
        self.status_code = status_code
        self.headers = headers
        self.body = body
        self.url = url

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    @property
    def content(self) -> bytes:
        return self.body


class HardenedHttpClient:
    """HTTP client that validates every redirect and bounds response memory use."""

    REDIRECT_CODES = (301, 302, 303, 307, 308)
    SAFE_CROSS_ORIGIN_REDIRECT_HEADERS = {
        "accept",
        "accept-encoding",
        "accept-language",
        "cache-control",
        "if-modified-since",
        "if-none-match",
        "range",
        "user-agent",
    }

    def __init__(
        self,
        scope_rules: List[ScopeRule],
        timeout: float = 10.0,
        max_redirects: int = 5,
        verify_tls: bool = True,
        user_agent: str = "NEXTRACE-Security-Engine/1.0",
        max_response_bytes: int = 5 * 1024 * 1024,
        allow_private_networks: bool = False,
    ) -> None:
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or timeout <= 0
        ):
            raise ValueError("timeout must be a finite positive number")
        if (
            isinstance(max_redirects, bool)
            or not isinstance(max_redirects, int)
            or not 0 <= max_redirects <= 20
        ):
            raise ValueError("max_redirects must be an integer between 0 and 20")
        if (
            isinstance(max_response_bytes, bool)
            or not isinstance(max_response_bytes, int)
            or max_response_bytes <= 0
        ):
            raise ValueError("max_response_bytes must be a positive integer")
        if not isinstance(allow_private_networks, bool):
            raise ValueError("allow_private_networks must be a boolean")

        self.guard = ScopeGuard(scope_rules)
        self.timeout = timeout
        self.max_redirects = max_redirects
        self.verify_tls = verify_tls
        self.user_agent = user_agent
        self.max_response_bytes = max_response_bytes
        self.allow_private_networks = allow_private_networks

    @staticmethod
    def _read_bounded(stream: Any, limit: int) -> bytes:
        """Read at most limit bytes plus one sentinel byte, never an unbounded body."""
        body = stream.read(limit + 1)
        if len(body) > limit:
            raise ResponseTooLargeError(f"HTTP response exceeded {limit} bytes")
        return body

    def validate_url_in_scope(self, url: str) -> None:
        decision = self.guard.validate_target(url)
        if not decision.is_in_scope:
            reason = decision.denial_reason or "Target out of scope"
            raise ScopeDenialError(f"Request blocked by engine ScopeGuard: {reason}")

    @staticmethod
    def _origin(url: str) -> tuple[str, str, int]:
        parsed = urllib.parse.urlsplit(url)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").rstrip(".").lower()
        try:
            port = parsed.port
        except ValueError as exc:
            raise ScopeDenialError("Invalid port in redirect URL") from exc
        effective_port = port if port is not None else (443 if scheme == "https" else 80 if scheme == "http" else 0)
        return scheme, host, effective_port

    @classmethod
    def _headers_for_redirect(
        cls,
        headers: Dict[str, str],
        current_url: str,
        next_url: str,
        data: Optional[bytes] = None,
    ) -> Dict[str, str]:
        current_origin = cls._origin(current_url)
        next_origin = cls._origin(next_url)
        if current_origin[0] == "https" and next_origin[0] == "http":
            raise ScopeDenialError("HTTPS-to-HTTP redirects are blocked")
        if current_origin == next_origin:
            return dict(headers)
        if data is not None:
            raise ScopeDenialError("Cross-origin redirects with request bodies are blocked")
        return {
            key: value
            for key, value in headers.items()
            if key.lower() in cls.SAFE_CROSS_ORIGIN_REDIRECT_HEADERS
        }

    def _resolve_pinned_addresses(self, host: str, port: int) -> List[str]:
        """Resolve once per request hop and reject unsafe addresses by default."""
        try:
            literal = ipaddress.ip_address(host)
            addresses = [str(literal)]
        except ValueError:
            try:
                infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            except OSError as exc:
                raise ScopeDenialError(f"DNS resolution failed for {host}") from exc
            addresses = list(dict.fromkeys(info[4][0].split("%", 1)[0] for info in infos))

        safe_addresses = []
        for raw_address in addresses:
            try:
                address = ipaddress.ip_address(raw_address)
            except ValueError as exc:
                raise ScopeDenialError("Resolver returned an invalid IP address") from exc
            if address.is_multicast or address.is_unspecified or address.is_reserved:
                raise ScopeDenialError(f"Unsafe destination address rejected: {address}")
            if not self.allow_private_networks and not address.is_global:
                raise ScopeDenialError(
                    f"Non-public destination address rejected: {address}; "
                    "set allow_private_networks=True only for explicitly authorized internal testing"
                )
            safe_addresses.append(str(address))

        if not safe_addresses:
            raise ScopeDenialError(f"No usable IP addresses resolved for {host}")
        return safe_addresses

    def _build_opener(self, pinned_addresses: List[str]) -> urllib.request.OpenerDirector:
        class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None

        class PinnedConnectionMixin:
            def __init__(self, host, addresses, **kwargs):
                self._pinned_addresses = addresses
                super().__init__(host, **kwargs)
                self._create_connection = self._connect_to_pinned

            def _connect_to_pinned(self, address, timeout=None, source_address=None):
                last_error = None
                for pinned_ip in self._pinned_addresses:
                    try:
                        return socket.create_connection(
                            (pinned_ip, address[1]),
                            timeout=timeout,
                            source_address=source_address,
                        )
                    except OSError as exc:
                        last_error = exc
                if last_error is not None:
                    raise last_error
                raise OSError("No pinned destination addresses available")

        class PinnedHTTPConnection(PinnedConnectionMixin, http.client.HTTPConnection):
            pass

        class PinnedHTTPSConnection(PinnedConnectionMixin, http.client.HTTPSConnection):
            pass

        context = ssl.create_default_context() if self.verify_tls else ssl._create_unverified_context()

        def http_factory(host, **kwargs):
            return PinnedHTTPConnection(host, pinned_addresses, **kwargs)

        def https_factory(host, **kwargs):
            return PinnedHTTPSConnection(host, pinned_addresses, **kwargs)

        class PinnedHTTPHandler(urllib.request.HTTPHandler):
            def http_open(self, req):
                return self.do_open(http_factory, req)

        class PinnedHTTPSHandler(urllib.request.HTTPSHandler):
            def https_open(self, req):
                return self.do_open(
                    https_factory,
                    req,
                    context=context,
                    check_hostname=context.check_hostname,
                )

        # Empty ProxyHandler disables ambient HTTP(S)_PROXY settings; a proxy
        # could otherwise resolve the hostname independently and bypass pinning.
        return urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            NoRedirectHandler(),
            PinnedHTTPHandler(),
            PinnedHTTPSHandler(context=context, check_hostname=context.check_hostname),
        )

    def request(
        self,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        data: Optional[bytes] = None,
        follow_redirects: bool = True,
    ) -> HardenedHttpResponse:
        method = method.upper()
        if not method.isalpha() or len(method) > 20:
            raise ValueError("Invalid HTTP method")
        current_url = url
        self.validate_url_in_scope(current_url)

        req_headers = dict(headers or {})
        if not any(key.lower() == "user-agent" for key in req_headers):
            req_headers["User-Agent"] = self.user_agent

        redirect_count = 0
        current_method = method
        current_data = data
        while True:
            parsed = urllib.parse.urlsplit(current_url)
            if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
                raise ScopeDenialError(f"Unsupported or invalid URL: {current_url}")
            port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
            host_header = next(
                (value for key, value in req_headers.items() if key.lower() == "host"),
                None,
            )
            if host_header is not None:
                try:
                    header_parts = urllib.parse.urlsplit("//" + host_header)
                    header_port = header_parts.port
                except ValueError as exc:
                    raise ScopeDenialError("Invalid Host header override") from exc
                if (
                    header_parts.hostname is None
                    or header_parts.username is not None
                    or header_parts.password is not None
                    or header_parts.hostname.rstrip(".").lower() != parsed.hostname.rstrip(".").lower()
                    or (header_port is not None and header_port != port)
                ):
                    raise ScopeDenialError("Host header override does not match the scoped request URL")
            pinned_addresses = self._resolve_pinned_addresses(parsed.hostname, port)
            opener = self._build_opener(pinned_addresses)

            req = urllib.request.Request(
                url=current_url,
                data=current_data,
                headers=req_headers,
                method=current_method,
            )

            try:
                with opener.open(req, timeout=self.timeout) as resp:
                    resp_headers = dict(resp.headers.items())
                    body = self._read_bounded(resp, self.max_response_bytes)
                    return HardenedHttpResponse(resp.status, resp_headers, body, current_url)
            except urllib.error.HTTPError as exc:
                try:
                    if exc.code in self.REDIRECT_CODES and follow_redirects:
                        if redirect_count >= self.max_redirects:
                            raise ScopeDenialError(
                                f"Too many redirects (exceeded limit of {self.max_redirects})"
                            )
                        location = exc.headers.get("Location") if exc.headers else None
                        if not location:
                            raise ScopeDenialError("Redirect response missing Location header")

                        next_url = urllib.parse.urljoin(current_url, location)
                        hop = self.guard.validate_redirect(current_url, next_url)
                        if not hop.is_in_scope:
                            reason = hop.denial_reason or "Redirect target out of scope"
                            raise ScopeDenialError(
                                f"Request blocked by engine ScopeGuard: {reason}"
                            )

                        req_headers = self._headers_for_redirect(
                            req_headers, current_url, next_url, current_data
                        )

                        if exc.code == 303 or (exc.code in (301, 302) and current_method == "POST"):
                            current_method, current_data = "GET", None
                        current_url = next_url
                        redirect_count += 1
                        continue

                    resp_headers = dict(exc.headers.items()) if exc.headers else {}
                    body = self._read_bounded(exc, self.max_response_bytes)
                    return HardenedHttpResponse(exc.code, resp_headers, body, current_url)
                finally:
                    exc.close()

    def get(self, url: str, **kwargs: Any) -> HardenedHttpResponse:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, data: Optional[bytes] = None, **kwargs: Any) -> HardenedHttpResponse:
        return self.request("POST", url, data=data, **kwargs)

    def __enter__(self) -> "HardenedHttpClient":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None
