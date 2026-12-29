"""Pure presentation helpers for the GTK interface.

Nothing in this module imports GTK, so the rules that decide what the window
shows can be unit-tested without a display server.
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Sequence

from ..models import HistoryEntry, IpInfo
from ..settings import INTERVAL_PRESETS

TRIGGER_LABELS = {
    "initial": "Initial",
    "auto": "Auto",
    "manual": "Manual",
}

LEVEL_LABELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")


def provider_disclosure_text() -> str:
    return (
        "RiseupVPN carries this browser's traffic and sees your connecting IP. "
        "It is not Tor and provides no onion routing. Provider configuration and "
        "an anonymous credential are fetched through app-owned Tor. Chrome runs "
        "inside an isolated VPN network namespace, fail-closed, with no automatic "
        "fallback to Tor or direct routing. Tor remains the default; RiseupVPN "
        "requires explicit opt-in. Gateway switches interrupt existing connections "
        "and calls; uninterrupted video and live OmeTV quality are not verified."
    )


# --------------------------------------------------------------------- intervals
def format_interval_short(seconds: int) -> str:
    """Compact human label for an interval: 30s, 1m, 2m 30s, 1h 5m."""
    try:
        total = int(seconds)
    except (TypeError, ValueError):
        return "—"
    total = max(0, total)
    if total < 60:
        return f"{total}s"
    minutes, secs = divmod(total, 60)
    if minutes < 60:
        return f"{minutes}m" if secs == 0 else f"{minutes}m {secs}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h" if minutes == 0 else f"{hours}h {minutes}m"


def preset_index_for(seconds: int) -> int | None:
    """Return the preset index for an interval, or None for custom values."""
    try:
        value = int(seconds)
    except (TypeError, ValueError):
        return None
    try:
        return INTERVAL_PRESETS.index(value)
    except ValueError:
        return None


def default_custom_interval(seconds: int) -> int:
    """Seed value for the custom interval control."""
    try:
        value = int(seconds)
    except (TypeError, ValueError):
        return 45
    if preset_index_for(value) is not None or value < 10:
        return 45
    return min(86_400, value)


# --------------------------------------------------------------------- countdown
def format_countdown(remaining: float) -> str:
    """Clock-style countdown rounded up to whole seconds (0:30, 1:02:03)."""
    try:
        value = float(remaining)
    except (TypeError, ValueError):
        value = 0.0
    if not math.isfinite(value):
        value = 0.0
    total = max(0, int(math.ceil(max(0.0, value))))
    hours, rem = divmod(total, 3600)
    minutes, secs = divmod(rem, 60)
    if hours:
        return f"{hours}:{minutes:02d}:{secs:02d}"
    return f"{minutes}:{secs:02d}"


def countdown_fraction(remaining: float, interval: float) -> float:
    """Fraction of the interval still left, clamped to 0..1."""
    try:
        interval_f = float(interval)
        remaining_f = float(remaining)
    except (TypeError, ValueError):
        return 0.0
    if not math.isfinite(interval_f) or interval_f <= 0:
        return 0.0
    if not math.isfinite(remaining_f):
        return 0.0
    return max(0.0, min(1.0, remaining_f / interval_f))


# ------------------------------------------------------------------ dates/times
def format_clock(timestamp: float | None) -> str:
    if timestamp is None:
        return "—"
    try:
        return time.strftime("%H:%M:%S", time.localtime(float(timestamp)))
    except (TypeError, ValueError, OSError, OverflowError):
        return "—"


def format_history_when(timestamp: float, now: float | None = None) -> tuple[str, str]:
    """Return (time label, day label) for a history row."""
    try:
        when = datetime.fromtimestamp(float(timestamp))
    except (TypeError, ValueError, OSError, OverflowError):
        return "—", ""
    reference = datetime.fromtimestamp(time.time() if now is None else float(now))
    if when.date() == reference.date():
        return when.strftime("%H:%M:%S"), "Today"
    if when.year == reference.year:
        return when.strftime("%H:%M"), f"{when.strftime('%b')} {when.day}"
    return when.strftime("%H:%M"), f"{when.strftime('%b')} {when.day}, {when.year}"


def history_signature(history: Sequence[HistoryEntry]) -> tuple[Any, ...]:
    """Cheap identity for the history list so the UI only rebuilds on change."""
    if not history:
        return ()
    newest = history[0]
    oldest = history[-1]
    return (
        len(history),
        newest.timestamp,
        newest.ip,
        newest.previous_ip,
        newest.changed,
        oldest.timestamp,
        oldest.ip,
    )


# ------------------------------------------------------------------- state view
@dataclass(frozen=True)
class StateView:
    state: str
    tone: str  # idle | starting | active | busy | warn | error
    pill_text: str
    pill_pulse: bool
    ip_text: str
    ip_kind: str  # placeholder | address | headline
    location_text: str
    flag: str
    verified_text: str
    verified_tone: str  # ok | warn | off
    source_text: str
    primary_label: str
    primary_icon: str
    primary_action: str  # start | stop | none
    primary_style: str  # start | stop | disabled
    rotate_sensitive: bool
    chrome_sensitive: bool
    chrome_label: str
    chrome_tooltip: str
    ring_mode: str  # idle | progress | countdown | spin | error
    ring_title: str
    ring_subtitle: str
    bootstrap_visible: bool
    bootstrap_fraction: float
    bootstrap_text: str
    recovery_visible: bool
    recovery_message: str


def _verified_for(current: IpInfo, backend: str = "tor") -> tuple[str, str]:
    if backend == "vpn":
        if current.is_tor is False:
            return "RiseupVPN verified", "ok"
        return "VPN check unavailable", "warn"
    if current.is_tor is True:
        return "Tor verified", "ok"
    if current.is_tor is False:
        return "Not verified as Tor", "warn"
    return "Tor check unavailable", "warn"


def build_state_view(snapshot: dict[str, Any]) -> StateView:
    """Map an engine snapshot onto everything the Overview page displays."""
    state = str(snapshot.get("state") or "stopped")
    error = str(snapshot.get("error") or "").strip()
    current = snapshot.get("current")
    if not isinstance(current, IpInfo):
        current = None
    bootstrap = snapshot.get("bootstrap") if isinstance(snapshot.get("bootstrap"), dict) else {}
    chrome = snapshot.get("chrome") if isinstance(snapshot.get("chrome"), dict) else {}
    interval = int(snapshot.get("interval_seconds") or 30)
    via_vpn = snapshot.get("backend") == "vpn"
    provider = "RiseupVPN" if via_vpn else "Tor"

    chrome_available = bool(chrome.get("available"))
    chrome_running = bool(chrome.get("running"))
    chrome_busy = bool(snapshot.get("chrome_op_running"))
    chrome_name = str(chrome.get("name") or "Google Chrome")
    connected = state == "connected"

    if not chrome_available:
        chrome_tooltip = "Google Chrome or Chromium was not found on this system."
    elif not connected:
        chrome_tooltip = f"Start protection first — Chrome never opens without {provider}."
    elif chrome_busy:
        chrome_tooltip = f"Launching {chrome_name} in the isolated {provider} profile…"
    elif chrome_running:
        chrome_tooltip = (
            f"{chrome_name} is already open in the isolated {provider} profile. "
            "Click to bring it forward (Ctrl+L)."
        )
    else:
        chrome_tooltip = (
            f"Open {chrome_name} in an isolated profile routed through {provider} (Ctrl+L)."
        )
    chrome_sensitive = connected and chrome_available and not chrome_busy
    chrome_label = "Launching…" if chrome_busy else "Launch Chrome"

    defaults: dict[str, Any] = dict(
        state=state,
        tone="idle",
        pill_text="Stopped",
        pill_pulse=False,
        ip_text="Not connected",
        ip_kind="placeholder",
        location_text=f"Start protection to route your exit through {provider}.",
        flag="",
        verified_text="",
        verified_tone="off",
        source_text="",
        primary_label="Start Protection",
        primary_icon="media-playback-start-symbolic",
        primary_action="start",
        primary_style="start",
        rotate_sensitive=False,
        chrome_sensitive=chrome_sensitive,
        chrome_label=chrome_label,
        chrome_tooltip=chrome_tooltip,
        ring_mode="idle",
        ring_title="--",
        ring_subtitle="Paused",
        bootstrap_visible=False,
        bootstrap_fraction=0.0,
        bootstrap_text="",
        recovery_visible=False,
        recovery_message="",
    )

    def view(**overrides: Any) -> StateView:
        merged = dict(defaults)
        merged.update(overrides)
        return StateView(**merged)

    if state == "connected" and current is not None:
        verified_text, verified_tone = _verified_for(current, "vpn" if via_vpn else "tor")
        source = f"Source: {current.source}" if current.source else ""
        confirmed = current.is_tor is (False if via_vpn else True)
        return view(
            tone="active" if confirmed else "warn",
            pill_text=f"Protected through {provider}" if confirmed else "Connected — not verified",
            ip_text=current.ip,
            ip_kind="address",
            location_text=current.location_label,
            flag=current.flag_emoji,
            verified_text=verified_text,
            verified_tone=verified_tone,
            source_text=source,
            primary_label="Stop Protection",
            primary_icon="media-playback-stop-symbolic",
            primary_action="stop",
            primary_style="stop",
            rotate_sensitive=True,
            ring_mode="countdown",
            ring_title=format_countdown(interval),
            ring_subtitle="Until next change",
        )

    if state == "rotating" and current is not None:
        return view(
            tone="busy",
            pill_text="Switching VPN gateway" if via_vpn else "Changing identity",
            pill_pulse=True,
            ip_text=current.ip,
            ip_kind="address",
            location_text=current.location_label,
            flag=current.flag_emoji,
            verified_text="Switching gateway" if via_vpn else "Rotating circuit",
            verified_tone="off",
            source_text=(
                "Switching RiseupVPN gateway and verifying a different public exit…"
                if via_vpn
                else "Requesting a fresh circuit and verifying the new exit…"
            ),
            primary_label="Stop Protection",
            primary_icon="media-playback-stop-symbolic",
            primary_action="stop",
            primary_style="stop",
            rotate_sensitive=False,
            ring_mode="spin",
            ring_title="Now",
            ring_subtitle="Changing exit",
        )

    if state == "starting":
        progress = int(bootstrap.get("progress") or 0)
        progress = max(0, min(100, progress))
        summary = str(bootstrap.get("summary") or "").strip() or f"Starting {provider}"
        return view(
            tone="starting",
            pill_text=f"Connecting to {provider} · {progress}%",
            pill_pulse=True,
            ip_text=summary,
            ip_kind="headline",
            location_text=(
                "Connecting an isolated tunnel to RiseupVPN; no direct fallback…"
                if via_vpn else "Bootstrapping a private circuit through the Tor network…"
            ),
            primary_label="Cancel",
            primary_icon="media-playback-stop-symbolic",
            primary_action="stop",
            primary_style="stop",
            ring_mode="progress",
            ring_title=f"{progress}%",
            ring_subtitle="Connecting",
            bootstrap_visible=True,
            bootstrap_fraction=progress / 100.0,
            bootstrap_text=f"{progress}% complete",
        )

    if state == "stopping":
        return view(
            tone="busy",
            pill_text="Stopping",
            pill_pulse=True,
            ip_text="Stopping…",
            ip_kind="headline",
            location_text=f"Closing the {provider} connection and clearing the session exit IP.",
            primary_label="Stopping…",
            primary_action="none",
            primary_style="disabled",
            ring_subtitle="Stopping",
        )

    if state == "error":
        message = error or f"{provider} is not connected."
        return view(
            tone="error",
            pill_text="Connection lost",
            ip_text=f"{provider} disconnected",
            ip_kind="headline",
            location_text=message,
            primary_label="Retry Connection",
            primary_icon="view-refresh-symbolic",
            primary_action="start",
            ring_mode="error",
            ring_title="!",
            ring_subtitle="Offline",
            recovery_visible=True,
            recovery_message=message,
        )

    return view()


# ------------------------------------------------------------------ list pieces
def trigger_label(entry: HistoryEntry) -> str:
    return TRIGGER_LABELS.get(entry.trigger, "Auto")


def history_row_kind(entry: HistoryEntry) -> str:
    """Dot tone for a history row: initial | changed | unchanged."""
    if entry.trigger == "initial":
        return "initial"
    return "changed" if entry.changed else "unchanged"


def chrome_summary(chrome: dict[str, Any], backend: str = "tor") -> tuple[str, str, str]:
    """Return (headline, detail, tone) describing the browser integration."""
    available = bool(chrome.get("available"))
    name = str(chrome.get("name") or "Google Chrome")
    version = str(chrome.get("version") or "")
    provider = "RiseupVPN" if backend == "vpn" else "Tor"
    if not available:
        return (
            "Chrome not found",
            f"Install Google Chrome or Chromium to launch an isolated browser through {provider}.",
            "error",
        )
    headline = f"{name} {version}".strip()
    detail = "Isolated profile · SOCKS5 127.0.0.1:9050 · DNS through Tor"
    if backend == "vpn":
        detail = "Isolated RiseupVPN namespace · VPN DNS · fail-closed · no Tor proxy"
    return headline, detail, "ok"


def chrome_running_text(chrome: dict[str, Any]) -> tuple[str, str]:
    if not chrome.get("available"):
        return "Unavailable", "error"
    if chrome.get("running"):
        return "Running", "ok"
    return "Not open", "idle"


def leak_summary(
    leak: dict[str, Any] | None, running: bool, backend: str = "tor"
) -> tuple[str, str, str]:
    """Return (headline, detail, tone) for the last Chrome leak check."""
    if running:
        return (
            "Running leak check…",
            "Headless Chrome is probing its exit, DNS and WebRTC behavior through "
            + ("RiseupVPN." if backend == "vpn" else "Tor."),
            "info",
        )
    if not isinstance(leak, dict):
        return (
            "Not checked yet",
            (
                "Verify that Chrome exits through RiseupVPN with VPN DNS and no "
                "WebRTC address outside the tunnel."
                if backend == "vpn" else
                "Verify that Chrome exits through Tor and does not expose DNS or WebRTC."
            ),
            "muted",
        )
    chrome_ip = str(leak.get("chrome_ip") or "unknown")
    exit_matches = leak.get("exit_matches_tor")
    if leak.get("passed"):
        if backend == "vpn":
            if exit_matches is not True or leak.get("is_tor") is not False:
                return "Issues found", "Chrome exit does not match the verified RiseupVPN exit.", "warn"
            return (
                "No leaks detected",
                f"Chrome exit {chrome_ip} · matches the app's RiseupVPN exit",
                "ok",
            )
        if exit_matches is False:
            detail = (
                f"Chrome exit {chrome_ip} · separate verified Tor circuit "
                "(normal: Tor picks exits per connection)"
            )
        elif exit_matches is True:
            detail = f"Chrome exit {chrome_ip} · matches the app's Tor exit"
        else:
            detail = f"Chrome exit {chrome_ip} · confirmed Tor exit"
        return "No leaks detected", detail, "ok"
    summary = str(leak.get("summary") or "Review the findings before using Chrome.").strip()
    return "Issues found", summary, "warn"


def leak_notes(leak: dict[str, Any] | None) -> str:
    if not isinstance(leak, dict):
        return ""
    notes = leak.get("notes") or []
    clean = [str(note).strip() for note in notes if str(note).strip()]
    return "\n".join(f"• {note}" for note in clean)


def log_line_parts(created: float, level: str, name: str, message: str) -> tuple[str, str, str, str]:
    """Split a log line into (time, level, short logger, message)."""
    clock = time.strftime("%H:%M:%S", time.localtime(float(created)))
    lvl = str(level or "INFO").upper()
    short = str(name or "ntd")
    if short.startswith("ntd."):
        short = short[4:]
    return clock, lvl, short, str(message or "")


def format_log_plain(created: float, level: str, name: str, message: str) -> str:
    clock, lvl, short, msg = log_line_parts(created, level, name, message)
    return f"{clock}  {lvl:<7}  {short}: {msg}"


# ---------------------------------------------------------------- next-rotation
def next_rotation_display(snapshot: dict[str, Any], now: float | None = None) -> tuple[str, str]:
    """Return (value, caption) for the "Next rotation" stat tile."""
    state = str(snapshot.get("state") or "stopped")
    current_now = time.time() if now is None else float(now)
    if state == "connected":
        target = snapshot.get("next_rotation_at")
        if target is None:
            return "—", "Scheduled after the next update"
        remaining = max(0.0, float(target) - current_now)
        caption = (
            "Automatic VPN gateway switch"
            if snapshot.get("backend") == "vpn" else "Automatic NEWNYM"
        )
        return format_countdown(remaining), caption
    if state == "rotating":
        return "Now", "Verifying the new exit"
    if state == "starting":
        provider = "RiseupVPN" if snapshot.get("backend") == "vpn" else "Tor"
        return "—", f"Waiting for {provider} to connect"
    if state == "stopping":
        return "—", "Shutting down"
    if state == "error":
        return "—", "Not scheduled"
    return "Paused", "Starts with protection"


def previous_summary(previous: IpInfo | None, last_rotation_at: float | None) -> tuple[str, str]:
    """Return (value, detail) for the previous-exit card."""
    if previous is None:
        return "—", "Your previous exit appears after the first rotation."
    flag = f"{previous.flag_emoji} " if previous.flag_emoji else ""
    detail = f"{flag}{previous.location_label}"
    if last_rotation_at is not None:
        detail += f" · rotated at {format_clock(last_rotation_at)}"
    return previous.ip, detail


def counters_summary(
    identity_requests: int, successful_changes: int, backend: str = "tor"
) -> str:
    if backend == "vpn":
        return (
            f"{identity_requests} identity requests / VPN gateway switches accepted and "
            f"{successful_changes} verified exit-IP changes recorded (all backends)."
        )
    return (
        f"{identity_requests} identity requests accepted and "
        f"{successful_changes} verified exit-IP changes recorded."
    )
