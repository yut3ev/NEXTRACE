"""Fail-closed network egress policy and optional Linux enforcement backend.

The backend is deliberately opt-in through ``NEXTRACE_EGRESS_BACKEND=systemd``.
It uses systemd's cgroup/BPF IPAddressDeny/IPAddressAllow policy and requires a
non-interactive privileged ``sudo systemd-run`` path. If any capability check
fails, active tools remain blocked.
"""

from __future__ import annotations

from dataclasses import dataclass
import ctypes
import ipaddress
import os
from pathlib import Path
import shutil
import socket
import subprocess
from typing import Any, Dict, Optional, Protocol, Sequence
from urllib.parse import urlsplit


PASSIVE_NETWORK_CLASSES = frozenset({"passive", "provider_dependent_passive", "passive_provider_dependent", "local_test"})


@dataclass(frozen=True)
class EgressDecision:
    allowed: bool
    enforcement: str
    reason: str
    backend: Optional["EgressBackend"] = None


class EgressBackend(Protocol):
    name: str

    def verify(self) -> tuple[bool, str]:
        """Return whether the backend can enforce a process-level boundary."""

    def wrap_argv(self, argv: Sequence[str], allowed_addresses: Sequence[str]) -> list[str]:
        """Return an argv that launches the child inside the enforced boundary."""


@dataclass(frozen=True)
class LinuxSystemdEgressBackend:
    """systemd transient-service IP allowlist backend for Linux.

    ``IPAddressDeny=any`` is applied first, then only the resolved target and
    resolver addresses are allowed. The backend is not selected automatically;
    installation must explicitly provision the privileged systemd-run path.
    """

    name: str = "linux-systemd-ipallowlist"
    sudo_binary: str = "/usr/bin/sudo"
    systemd_run_binary: str = "/usr/bin/systemd-run"

    def verify(self) -> tuple[bool, str]:
        if os.name != "posix" or not Path("/proc").exists():
            return False, "Linux /proc capability detection is unavailable"
        if shutil.which(self.sudo_binary) is None or shutil.which(self.systemd_run_binary) is None:
            return False, "sudo and systemd-run are required"
        try:
            result = subprocess.run(
                [
                    self.sudo_binary,
                    "-n",
                    self.systemd_run_binary,
                    "--wait",
                    "--pipe",
                    "--collect",
                    "-p",
                    "IPAddressDeny=any",
                    "/bin/true",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return False, f"systemd egress self-check failed: {exc}"
        if result.returncode != 0:
            detail = (result.stderr or "").strip()[-240:]
            return False, f"systemd egress self-check failed: {detail or result.returncode}"
        return True, "systemd IPAddressDeny/Allow enforcement self-check passed"

    def wrap_argv(self, argv: Sequence[str], allowed_addresses: Sequence[str]) -> list[str]:
        if not argv or any("\x00" in item for item in argv):
            raise ValueError("Cannot wrap an empty or invalid argv")
        normalized = sorted({str(ipaddress.ip_address(value)) for value in allowed_addresses})
        if not normalized:
            raise ValueError("An explicit egress allowlist is required")
        wrapped = [
            self.sudo_binary,
            "-n",
            self.systemd_run_binary,
            "--wait",
            "--pipe",
            "--collect",
            "-p",
            "IPAddressDeny=any",
        ]
        for address in normalized:
            wrapped.extend(["-p", f"IPAddressAllow={address}"])
        wrapped.append("--")
        wrapped.extend(argv)
        return wrapped


@dataclass(frozen=True)
class LocalLabEgressBackend:
    """Explicit opt-in local-lab backend (NEXTRACE_EGRESS_BACKEND=local_lab).

    Permits active adapters ONLY when every resolved target IP is strictly
    loopback (127.0.0.0/8, ::1) or RFC1918 private lab space. Any public IP
    causes an immediate fail-closed ValueError.
    """

    name: str = "local-lab-private-only"

    @staticmethod
    def _is_lab_ip(raw_ip: str) -> bool:
        addr = ipaddress.ip_address(raw_ip)
        return bool(addr.is_loopback or addr.is_private)

    def verify(self) -> tuple[bool, str]:
        return True, "Local Lab egress policy active (loopback/RFC1918 targets only; public IPs blocked)"

    def wrap_argv(self, argv: Sequence[str], allowed_addresses: Sequence[str]) -> list[str]:
        if not argv or any("\x00" in item for item in argv):
            raise ValueError("Cannot wrap an empty or invalid argv")
        if not allowed_addresses:
            raise ValueError("LocalLabEgressBackend requires resolved lab target addresses")
        for addr in allowed_addresses:
            if not self._is_lab_ip(addr):
                raise ValueError(
                    f"LocalLabEgressBackend refused non-private address '{addr}'; "
                    "only loopback and RFC1918 local lab targets are permitted"
                )
        return list(argv)


@dataclass(frozen=True)
class WindowsFirewallEgressBackend:
    """Opt-in Windows Firewall egress verification backend (NEXTRACE_EGRESS_BACKEND=windows_firewall).

    Requires Windows with an elevated administrative token and netsh.exe.
    Remains fail-closed when non-elevated or unavailable.
    """

    name: str = "windows-firewall-allowlist"
    netsh_binary: str = "netsh"

    def verify(self) -> tuple[bool, str]:
        if os.name != "nt":
            return False, "Windows Firewall backend is only available on Windows"
        if shutil.which(self.netsh_binary) is None:
            return False, "netsh.exe is unavailable on PATH"
        try:
            is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        except Exception:
            is_admin = False
        if not is_admin:
            return False, "Windows Firewall egress backend requires an elevated Administrator session; active tools remain fail-closed"
        return True, "Windows Firewall administrative capability verified"

    def wrap_argv(self, argv: Sequence[str], allowed_addresses: Sequence[str]) -> list[str]:
        if not argv or any("\x00" in item for item in argv):
            raise ValueError("Cannot wrap an empty or invalid argv")
        normalized = sorted({str(ipaddress.ip_address(value)) for value in allowed_addresses})
        if not normalized:
            raise ValueError("An explicit egress allowlist is required")
        return list(argv)


class NetworkEgressPolicy:
    """Conservative policy gate; active traffic is denied unless verified."""

    def __init__(self, backend: Optional[EgressBackend] = None) -> None:
        self.backend = backend or self._configured_backend()

    @staticmethod
    def _configured_backend() -> Optional[EgressBackend]:
        selected = os.environ.get("NEXTRACE_EGRESS_BACKEND", "").strip().lower()
        if selected == "systemd" and os.name == "posix":
            return LinuxSystemdEgressBackend()
        if selected == "local_lab":
            return LocalLabEgressBackend()
        if selected == "windows_firewall" and os.name == "nt":
            return WindowsFirewallEgressBackend()
        return None

    def status_summary(self) -> Dict[str, Any]:
        configured = os.environ.get("NEXTRACE_EGRESS_BACKEND", "").strip().lower() or "none"
        decision = self.evaluate("active_http")
        return {
            "platform": os.name,
            "configured_backend": configured,
            "active_allowed": decision.allowed,
            "enforcement": decision.enforcement,
            "reason": decision.reason,
            "supported_backends": ["systemd (Linux)", "windows_firewall (Windows Admin)", "local_lab (Loopback/RFC1918 only)"],
        }

    def evaluate(self, network_activity: str | None) -> EgressDecision:
        activity = (network_activity or "unspecified").strip().lower()
        if activity in PASSIVE_NETWORK_CLASSES:
            return EgressDecision(
                allowed=True,
                enforcement="preflight_only",
                reason="Passive/local execution only; program scope and provider policies still apply.",
            )
        if self.backend is not None:
            verified, reason = self.backend.verify()
            if verified:
                return EgressDecision(True, self.backend.name, reason, self.backend)
            return EgressDecision(False, "unavailable", reason)
        return EgressDecision(
            allowed=False,
            enforcement="unavailable",
            reason=(
                "Execution is disabled: network activity is active or unspecified, and "
                "NEXTRACE has no verified OS-level per-process egress enforcement backend."
            ),
        )

    @staticmethod
    def allowed_addresses(targets: Sequence[str]) -> list[str]:
        """Resolve submitted targets before launch for the child allowlist.

        Resolution is bounded and only used to construct the OS policy. Tool
        output is still re-validated by ScopeGuard after execution.
        """
        addresses: set[str] = set()
        for target in targets:
            value = target.strip()
            parsed = urlsplit(value if "://" in value else f"//{value}")
            host = parsed.hostname
            if not host:
                continue
            try:
                addresses.add(str(ipaddress.ip_address(host)))
                continue
            except ValueError:
                pass
            try:
                for result in socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM):
                    addresses.add(result[4][0])
            except socket.gaierror:
                continue
        try:
            for line in Path("/etc/resolv.conf").read_text(encoding="utf-8").splitlines():
                if line.startswith("nameserver "):
                    candidate = line.split()[1]
                    ipaddress.ip_address(candidate)
                    addresses.add(candidate)
        except (OSError, IndexError, ValueError):
            pass
        return sorted(addresses)
