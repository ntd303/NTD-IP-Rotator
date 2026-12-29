"""Diagnostic checks and human-readable reports."""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass
from typing import Iterable

from . import __version__


@dataclass(frozen=True)
class DiagnosticCheck:
    name: str
    status: str  # ok | info | warn | error
    detail: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


def build_diagnostics_report(
    checks: Iterable[DiagnosticCheck],
    generated_at: float | None = None,
    app_version: str = __version__,
    backend: str = "tor",
) -> str:
    generated_at = time.time() if generated_at is None else generated_at
    stamp = time.strftime("%Y-%m-%d %H:%M:%S %Z", time.localtime(generated_at))
    lines = [
        "NTD IP Rotator Diagnostics",
        "==========================",
        f"Version: {app_version}",
        f"Generated: {stamp}",
        "",
    ]
    for check in checks:
        lines.append(f"[{check.status.upper()}] {check.name}: {check.detail}")
    if backend == "vpn":
        lines.extend(
            [
                "",
                "Recovery:",
                "- Retry connection from the Overview page.",
                "- If RiseupVPN cannot connect, check OpenVPN and user namespaces, then restart RiseupVPN.",
                "- Review the live log in the Logs tab for the most recent error.",
                "",
                "Privacy: RiseupVPN is not Tor and provides no onion routing. The provider",
                "sees your connecting client IP. Isolated Chrome traffic runs only inside the",
                "VPN network namespace and fails closed; there is no automatic Tor fallback.",
            ]
        )
    else:
        lines.extend(
            [
                "",
                "Recovery:",
                "- Retry connection from the Overview page.",
                "- If Tor cannot bootstrap, use Restart Tor and check your network connection.",
                "- Make sure no other service is using 127.0.0.1:9050 or 127.0.0.1:9051.",
                "- Review the live log in the Logs tab for the most recent error.",
                "",
                "Privacy: traffic from the isolated Chrome profile is forced through Tor's",
                "SOCKS5 proxy. NTD IP Rotator is not Tor Browser and does not make you anonymous.",
            ]
        )
    return "\n".join(lines)
