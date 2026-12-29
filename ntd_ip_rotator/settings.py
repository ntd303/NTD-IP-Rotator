"""Settings, history and state persistence with atomic private writes."""

from __future__ import annotations

import json
import logging
import os
import re
import threading
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any

from .models import HistoryEntry, PersistentState

LOG = logging.getLogger("ntd.storage")

INTERVAL_PRESETS: tuple[int, ...] = (10, 30, 60, 120, 300)
DEFAULT_INTERVAL = 30
MIN_INTERVAL = 10
MAX_INTERVAL = 86_400
DEFAULT_LAUNCH_URL = "https://check.torproject.org/"
VALID_BACKENDS: tuple[str, ...] = ("tor", "vpn")
DEFAULT_BACKEND = "tor"


def validate_backend(value: Any) -> str:
    """Return a supported network backend name or raise ValueError."""
    if not isinstance(value, str) or value not in VALID_BACKENDS:
        raise ValueError("Backend must be 'tor' or 'vpn'.")
    return value


def validate_interval(value: Any) -> int:
    """Return a valid whole-second interval or raise ValueError."""
    if isinstance(value, bool):
        raise ValueError("Interval must be a whole number of seconds.")
    if isinstance(value, int):
        seconds = value
    elif isinstance(value, str) and re.fullmatch(r"[0-9]+", value.strip()):
        seconds = int(value.strip())
    else:
        raise ValueError("Interval must be a whole number of seconds.")
    if seconds < MIN_INTERVAL or seconds > MAX_INTERVAL:
        raise ValueError(
            f"Interval must be between {MIN_INTERVAL} and {MAX_INTERVAL} seconds."
        )
    return seconds


def _read_json(path: Path) -> Any:
    try:
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        LOG.warning("Could not read %s: %s", path.name, exc)
        return None


def atomic_write_json(path: Path, data: Any) -> None:
    """Write JSON atomically with mode 0600."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        os.chmod(path, 0o600)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


@dataclass
class AppSettings:
    interval_seconds: int = DEFAULT_INTERVAL
    notifications: bool = True
    background_on_close: bool = True
    launch_url: str = DEFAULT_LAUNCH_URL
    backend: str = DEFAULT_BACKEND

    @classmethod
    def from_dict(cls, raw: Any) -> "AppSettings":
        settings = cls()
        if not isinstance(raw, dict):
            return settings
        if "backend" in raw:
            try:
                settings.backend = validate_backend(raw["backend"])
            except ValueError:
                LOG.warning("Ignoring invalid saved network backend; using Tor")
                settings.backend = DEFAULT_BACKEND
        if "interval_seconds" in raw:
            try:
                settings.interval_seconds = validate_interval(raw["interval_seconds"])
            except ValueError:
                LOG.warning("Ignoring invalid saved rotation interval; using default 30s")
                settings.interval_seconds = DEFAULT_INTERVAL
        if isinstance(raw.get("notifications"), bool):
            settings.notifications = raw["notifications"]
        if isinstance(raw.get("background_on_close"), bool):
            settings.background_on_close = raw["background_on_close"]
        url = raw.get("launch_url")
        if isinstance(url, str) and url.startswith(("https://", "http://")):
            settings.launch_url = url.strip()
        return settings

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def copy(self) -> "AppSettings":
        return replace(self)


class SettingsStore:
    def __init__(self, path: Path | str):
        self.path = Path(path)
        self._lock = threading.RLock()

    def load(self) -> AppSettings:
        with self._lock:
            return AppSettings.from_dict(_read_json(self.path))

    def save(self, settings: AppSettings) -> None:
        with self._lock:
            atomic_write_json(self.path, settings.to_dict())


class HistoryStore:
    """Bounded, newest-first history of verified exits."""

    def __init__(self, path: Path | str, max_entries: int = 250):
        self.path = Path(path)
        self.max_entries = max(1, int(max_entries))
        self._lock = threading.RLock()

    def load(self) -> list[HistoryEntry]:
        with self._lock:
            raw = _read_json(self.path)
            if not isinstance(raw, list):
                return []
            entries: list[HistoryEntry] = []
            for item in raw:
                entry = HistoryEntry.from_dict(item)
                if entry is not None:
                    entries.append(entry)
            entries.sort(key=lambda e: e.timestamp, reverse=True)
            return entries[: self.max_entries]

    def save(self, entries: list[HistoryEntry]) -> None:
        with self._lock:
            ordered = sorted(entries, key=lambda e: e.timestamp, reverse=True)
            ordered = ordered[: self.max_entries]
            atomic_write_json(self.path, [entry.to_dict() for entry in ordered])

    def append(self, entry: HistoryEntry) -> list[HistoryEntry]:
        with self._lock:
            entries = [entry, *self.load()]
            entries = entries[: self.max_entries]
            self.save(entries)
            return entries

    def clear(self) -> None:
        with self._lock:
            self.save([])


class PersistentStateStore:
    def __init__(self, path: Path | str):
        self.path = Path(path)
        self._lock = threading.RLock()

    def load(self) -> PersistentState:
        with self._lock:
            return PersistentState.from_dict(_read_json(self.path))

    def save(self, state: PersistentState) -> None:
        with self._lock:
            atomic_write_json(self.path, state.to_dict())
