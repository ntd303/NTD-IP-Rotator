"""Dependency-free parsing of Linux process arguments, including Chrome titles."""

from __future__ import annotations

import shlex


def parse_cmdline(raw: bytes) -> list[str]:
    parts = [part.decode("utf-8", "replace") for part in raw.split(b"\0") if part]
    if len(parts) != 1 or not any(ch.isspace() for ch in parts[0]):
        return parts
    try:
        tokens = shlex.split(parts[0])
    except ValueError:
        tokens = parts[0].split()
    if not tokens:
        return parts
    rebuilt = [tokens[0]]
    for token in tokens[1:]:
        positional = token.startswith(
            ("http://", "https://", "about:", "chrome://", "chrome-extension://", "file://")
        )
        if token.startswith("--") or positional:
            rebuilt.append(token)
        elif rebuilt[-1].startswith((
            "--host-resolver-rules=", "--user-agent=", "--user-data-dir=",
        )):
            rebuilt[-1] += " " + token
        else:
            rebuilt.append(token)
    return rebuilt
