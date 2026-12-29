"""Plain data models shared by the backend and UI."""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field
from typing import Any

NO_LOCATION = "Location unavailable"


def format_location(city: str = "", region: str = "", country: str = "") -> str:
    """Build a compact location label without repeating city/region."""
    parts: list[str] = []
    for value in (city.strip(), region.strip(), country.strip()):
        if value and value.casefold() not in {p.casefold() for p in parts}:
            parts.append(value)
    return ", ".join(parts) if parts else NO_LOCATION


def _str(value: Any) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    return text


def _optional_bool(value: Any) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    return None


@dataclass
class IpInfo:
    """A public exit IP verified through the Tor SOCKS5 proxy."""

    ip: str
    is_tor: bool | None = None
    country_code: str = ""
    country: str = ""
    region: str = ""
    city: str = ""
    org: str = ""
    source: str = ""
    checked_at: float = field(default_factory=time.time)

    @property
    def location_label(self) -> str:
        return format_location(self.city, self.region, self.country)

    @property
    def flag_emoji(self) -> str:
        code = self.country_code.strip().upper()
        if len(code) != 2 or not code.isalpha():
            return ""
        return "".join(chr(0x1F1E6 + (ord(ch) - ord("A"))) for ch in code)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: Any) -> "IpInfo | None":
        if not isinstance(raw, dict):
            return None
        ip = _str(raw.get("ip"))
        if not ip:
            return None
        try:
            checked_at = float(raw.get("checked_at", time.time()))
        except (TypeError, ValueError):
            checked_at = time.time()
        return cls(
            ip=ip,
            is_tor=_optional_bool(raw.get("is_tor")),
            country_code=_str(raw.get("country_code")),
            country=_str(raw.get("country")),
            region=_str(raw.get("region")),
            city=_str(raw.get("city")),
            org=_str(raw.get("org")),
            source=_str(raw.get("source")),
            checked_at=checked_at,
        )


@dataclass
class HistoryEntry:
    """One verified exit-IP observation."""

    timestamp: float
    ip: str
    previous_ip: str = ""
    changed: bool = False
    trigger: str = "auto"  # initial | auto | manual
    identity_requested: bool = True
    is_tor: bool | None = None
    country_code: str = ""
    country: str = ""
    city: str = ""
    region: str = ""
    backend: str = "tor"

    @property
    def location_label(self) -> str:
        return format_location(self.city, self.region, self.country)

    @property
    def location(self) -> str:
        return self.location_label

    @property
    def flag_emoji(self) -> str:
        code = self.country_code.strip().upper()
        if len(code) != 2 or not code.isalpha():
            return ""
        return "".join(chr(0x1F1E6 + (ord(ch) - ord("A"))) for ch in code)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: Any) -> "HistoryEntry | None":
        if not isinstance(raw, dict):
            return None
        ip = _str(raw.get("ip"))
        if not ip:
            return None
        try:
            timestamp = float(raw.get("timestamp", 0.0))
        except (TypeError, ValueError):
            return None
        trigger = _str(raw.get("trigger")) or "auto"
        if trigger not in {"initial", "auto", "manual"}:
            trigger = "auto"
        return cls(
            timestamp=timestamp,
            ip=ip,
            previous_ip=_str(raw.get("previous_ip")),
            changed=bool(raw.get("changed", False)),
            trigger=trigger,
            identity_requested=bool(raw.get("identity_requested", trigger != "initial")),
            is_tor=_optional_bool(raw.get("is_tor")),
            country_code=_str(raw.get("country_code")),
            country=_str(raw.get("country")),
            city=_str(raw.get("city")),
            region=_str(raw.get("region")),
            backend=(
                _str(raw.get("backend"))
                if _str(raw.get("backend")) in {"tor", "vpn"}
                else "tor"
            ),
        )


@dataclass
class PersistentState:
    """Counters and last-known values persisted between sessions."""

    identity_requests: int = 0
    successful_changes: int = 0
    previous: IpInfo | None = None
    last_known: IpInfo | None = None
    last_rotation_at: float | None = None
    leak_check: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": 1,
            "identity_requests": self.identity_requests,
            "successful_changes": self.successful_changes,
            "previous": self.previous.to_dict() if self.previous else None,
            "last_known": self.last_known.to_dict() if self.last_known else None,
            "last_rotation_at": self.last_rotation_at,
            "leak_check": self.leak_check,
        }

    @classmethod
    def from_dict(cls, raw: Any) -> "PersistentState":
        if not isinstance(raw, dict):
            return cls()
        try:
            identity_requests = max(0, int(raw.get("identity_requests", 0)))
        except (TypeError, ValueError):
            identity_requests = 0
        try:
            successful_changes = max(0, int(raw.get("successful_changes", 0)))
        except (TypeError, ValueError):
            successful_changes = 0
        last_rotation_at: float | None
        try:
            last_rotation_at = (
                float(raw["last_rotation_at"]) if raw.get("last_rotation_at") is not None else None
            )
        except (TypeError, ValueError):
            last_rotation_at = None
        leak = raw.get("leak_check")
        return cls(
            identity_requests=identity_requests,
            successful_changes=successful_changes,
            previous=IpInfo.from_dict(raw.get("previous")),
            last_known=IpInfo.from_dict(raw.get("last_known")),
            last_rotation_at=last_rotation_at,
            leak_check=leak if isinstance(leak, dict) else None,
        )
