"""Tests for the pure presentation rules used by the GTK UI."""

from __future__ import annotations

import time
from datetime import datetime

import pytest

from ntd_ip_rotator.models import HistoryEntry, IpInfo
from ntd_ip_rotator.ui.formatting import (
    build_state_view,
    chrome_running_text,
    chrome_summary,
    countdown_fraction,
    default_custom_interval,
    format_clock,
    format_countdown,
    format_history_when,
    format_interval_short,
    format_log_plain,
    history_row_kind,
    history_signature,
    leak_notes,
    leak_summary,
    log_line_parts,
    next_rotation_display,
    preset_index_for,
    previous_summary,
    trigger_label,
)


def ip(**overrides) -> IpInfo:
    data = dict(
        ip="185.220.100.251",
        is_tor=True,
        country_code="DE",
        country="Germany",
        city="Nuremberg",
        source="check.torproject.org · Tor GeoIP",
        checked_at=1000.0,
    )
    data.update(overrides)
    return IpInfo(**data)


def entry(ts: float = 1000.0, **overrides) -> HistoryEntry:
    data = dict(
        timestamp=ts,
        ip="185.220.100.251",
        previous_ip="",
        changed=False,
        trigger="initial",
        identity_requested=False,
        is_tor=True,
        country_code="DE",
        country="Germany",
        city="Nuremberg",
    )
    data.update(overrides)
    return HistoryEntry(**data)


def snapshot(**overrides):
    data = {
        "state": "stopped",
        "error": None,
        "bootstrap": None,
        "current": None,
        "previous": None,
        "history": [],
        "interval_seconds": 30,
        "next_rotation_at": None,
        "last_rotation_at": None,
        "last_identity_at": None,
        "cooldown_remaining": 0.0,
        "identity_requests": 0,
        "successful_changes": 0,
        "settings": {
            "interval_seconds": 30,
            "notifications": True,
            "background_on_close": True,
            "launch_url": "https://check.torproject.org/",
        },
        "chrome": {
            "available": True,
            "name": "Google Chrome",
            "version": "158.0.8127.107",
            "path": "/usr/bin/google-chrome-stable",
            "running": False,
            "pid_count": 0,
            "profile_dir": "/tmp/profile",
        },
        "chrome_op_running": False,
        "leak_check": None,
        "leak_check_running": False,
        "diagnostics": None,
        "diagnostics_running": False,
        "tor_running": False,
        "now": 1000.0,
    }
    data.update(overrides)
    return data


# ---------------------------------------------------------------- interval helpers
@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (10, "10s"),
        (45, "45s"),
        (60, "1m"),
        (90, "1m 30s"),
        (120, "2m"),
        (300, "5m"),
        (3600, "1h"),
        (3660, "1h 1m"),
        (86_400, "24h"),
        (0, "0s"),
        ("nonsense", "—"),
    ],
)
def test_format_interval_short(value, expected):
    assert format_interval_short(value) == expected


def test_preset_lookup():
    assert preset_index_for(10) == 0
    assert preset_index_for(30) == 1
    assert preset_index_for(300) == 4
    assert preset_index_for(45) is None
    assert preset_index_for("bad") is None


def test_default_custom_interval_seeds_non_presets_only():
    assert default_custom_interval(30) == 45
    assert default_custom_interval(60) == 45
    assert default_custom_interval(45) == 45
    assert default_custom_interval(5) == 45
    assert default_custom_interval(900) == 900


# -------------------------------------------------------------------- countdown
@pytest.mark.parametrize(
    ("remaining", "expected"),
    [
        (30, "0:30"),
        (29.2, "0:30"),
        (29.0, "0:29"),
        (0, "0:00"),
        (-5, "0:00"),
        (59.1, "1:00"),
        (60, "1:00"),
        (3599, "59:59"),
        (3600, "1:00:00"),
        (3661, "1:01:01"),
        (float("nan"), "0:00"),
        (float("inf"), "0:00"),
    ],
)
def test_format_countdown(remaining, expected):
    assert format_countdown(remaining) == expected


def test_countdown_fraction_is_clamped():
    assert countdown_fraction(15, 30) == pytest.approx(0.5)
    assert countdown_fraction(40, 30) == 1.0
    assert countdown_fraction(-1, 30) == 0.0
    assert countdown_fraction(5, 0) == 0.0
    assert countdown_fraction(float("nan"), 30) == 0.0


# ----------------------------------------------------------------- dates/history
def test_format_history_when_today_and_older():
    now = datetime(2026, 12, 28, 22, 0, 0).timestamp()
    same_day = datetime(2026, 12, 28, 9, 5, 3).timestamp()
    earlier = datetime(2026, 12, 27, 23, 59, 0).timestamp()
    last_year = datetime(2025, 1, 2, 8, 0, 0).timestamp()
    assert format_history_when(same_day, now) == ("09:05:03", "Today")
    assert format_history_when(earlier, now) == ("23:59", "Dec 27")
    assert format_history_when(last_year, now) == ("08:00", "Jan 2, 2025")


def test_history_signature_changes_with_content():
    a = entry(1000.0)
    b = entry(2000.0, ip="204.8.96.114", trigger="manual", identity_requested=True)
    assert history_signature([]) == ()
    assert history_signature([a]) != history_signature([b, a])
    assert history_signature([b, a]) == history_signature([b, a])


def test_history_row_helpers():
    assert trigger_label(entry(trigger="manual")) == "Manual"
    assert trigger_label(entry(trigger="mystery")) == "Auto"
    assert history_row_kind(entry(trigger="initial", changed=False)) == "initial"
    assert history_row_kind(entry(trigger="auto", changed=True)) == "changed"
    assert history_row_kind(entry(trigger="auto", changed=False)) == "unchanged"


# ------------------------------------------------------------------ state views
def test_stopped_state_view():
    view = build_state_view(snapshot())
    assert view.tone == "idle"
    assert view.pill_text == "Stopped"
    assert view.ip_kind == "placeholder"
    assert view.primary_label == "Start Protection"
    assert view.primary_action == "start"
    assert view.primary_style == "start"
    assert view.rotate_sensitive is False
    assert view.chrome_sensitive is False
    assert view.ring_mode == "idle"
    assert view.bootstrap_visible is False
    assert view.recovery_visible is False


def test_connected_view_shows_verified_ip_and_actions():
    snap = snapshot(
        state="connected",
        current=ip(),
        next_rotation_at=1030.0,
        interval_seconds=30,
        tor_running=True,
    )
    view = build_state_view(snap)
    assert view.tone == "active"
    assert view.pill_text == "Protected through Tor"
    assert view.pill_pulse is False
    assert view.ip_text == "185.220.100.251"
    assert view.ip_kind == "address"
    assert view.location_text == "Nuremberg, Germany"
    assert view.flag == "🇩🇪"
    assert view.verified_text == "Tor verified"
    assert view.verified_tone == "ok"
    assert view.source_text == "Source: check.torproject.org · Tor GeoIP"
    assert view.primary_label == "Stop Protection"
    assert view.primary_action == "stop"
    assert view.primary_style == "stop"
    assert view.rotate_sensitive is True
    assert view.chrome_sensitive is True
    assert view.ring_mode == "countdown"
    assert view.ring_title == "0:30"
    assert view.ring_subtitle == "Until next change"


def test_connected_unverified_tone_is_warning():
    view = build_state_view(snapshot(state="connected", current=ip(is_tor=False)))
    assert view.tone == "warn"
    assert view.pill_text == "Connected — not verified"
    assert view.verified_text == "Not verified as Tor"
    assert view.verified_tone == "warn"


def test_connected_unknown_tor_check():
    view = build_state_view(snapshot(state="connected", current=ip(is_tor=None, source="")))
    assert view.verified_text == "Tor check unavailable"
    assert view.source_text == ""


def test_starting_view_uses_bootstrap_progress():
    snap = snapshot(
        state="starting",
        bootstrap={"progress": 45, "tag": "requesting_descriptors", "summary": "Asking for relay descriptors", "done": False},
    )
    view = build_state_view(snap)
    assert view.tone == "starting"
    assert view.pill_text == "Connecting to Tor · 45%"
    assert view.pill_pulse is True
    assert view.ip_text == "Asking for relay descriptors"
    assert view.primary_label == "Cancel"
    assert view.primary_action == "stop"
    assert view.rotate_sensitive is False
    assert view.chrome_sensitive is False
    assert view.ring_mode == "progress"
    assert view.ring_title == "45%"
    assert view.bootstrap_visible is True
    assert view.bootstrap_fraction == pytest.approx(0.45)
    assert view.bootstrap_text == "45% complete"


def test_rotating_view_keeps_ip_and_disables_actions():
    snap = snapshot(state="rotating", current=ip(), interval_seconds=30, tor_running=True)
    view = build_state_view(snap)
    assert view.tone == "busy"
    assert view.pill_text == "Changing identity"
    assert view.pill_pulse is True
    assert view.ip_text == "185.220.100.251"
    assert view.verified_text == "Rotating circuit"
    assert view.primary_label == "Stop Protection"
    assert view.primary_action == "stop"
    assert view.rotate_sensitive is False
    assert view.chrome_sensitive is False
    assert view.ring_mode == "spin"
    assert view.ring_subtitle == "Changing exit"


def test_stopping_view_locks_controls():
    view = build_state_view(snapshot(state="stopping"))
    assert view.tone == "busy"
    assert view.pill_text == "Stopping"
    assert view.primary_label == "Stopping…"
    assert view.primary_action == "none"
    assert view.primary_style == "disabled"
    assert view.rotate_sensitive is False
    assert view.chrome_sensitive is False
    assert view.ring_mode == "idle"


def test_error_view_exposes_recovery_and_retry():
    view = build_state_view(snapshot(state="error", error="Tor connection lost: circuit failed"))
    assert view.tone == "error"
    assert view.pill_text == "Connection lost"
    assert view.ip_text == "Tor disconnected"
    assert view.location_text == "Tor connection lost: circuit failed"
    assert view.primary_label == "Retry Connection"
    assert view.primary_action == "start"
    assert view.primary_style == "start"
    assert view.ring_mode == "error"
    assert view.recovery_visible is True
    assert view.recovery_message == "Tor connection lost: circuit failed"


def test_error_view_has_fallback_message():
    view = build_state_view(snapshot(state="error", error=None))
    assert view.location_text == "Tor is not connected."
    assert view.recovery_message == "Tor is not connected."


def test_chrome_button_handles_missing_browser_busy_and_running():
    missing = build_state_view(
        snapshot(state="connected", current=ip(), chrome={"available": False, "running": False})
    )
    assert missing.chrome_sensitive is False
    assert missing.chrome_label == "Launch Chrome"
    assert "not found" in missing.chrome_tooltip

    busy = build_state_view(
        snapshot(state="connected", current=ip(), chrome_op_running=True, chrome={"available": True, "name": "Google Chrome", "running": False})
    )
    assert busy.chrome_sensitive is False
    assert busy.chrome_label == "Launching…"

    running = build_state_view(
        snapshot(state="connected", current=ip(), chrome={"available": True, "name": "Google Chrome", "running": True})
    )
    assert running.chrome_sensitive is True
    assert "already open" in running.chrome_tooltip


# ------------------------------------------------------------- list/section text
def test_chrome_summary_and_running_text():
    headline, detail, tone = chrome_summary(
        {"available": True, "name": "Google Chrome", "version": "158.0.8127.107"}
    )
    assert headline == "Google Chrome 158.0.8127.107"
    assert "SOCKS5 127.0.0.1:9050" in detail
    assert tone == "ok"
    assert chrome_running_text({"available": True, "running": True}) == ("Running", "ok")
    assert chrome_running_text({"available": True, "running": False}) == ("Not open", "idle")
    assert chrome_running_text({"available": False}) == ("Unavailable", "error")

    missing = chrome_summary({"available": False})
    assert missing[0] == "Chrome not found"
    assert missing[2] == "error"


def test_leak_summary_states():
    assert leak_summary(None, running=True)[0] == "Running leak check…"
    assert leak_summary(None, running=False)[0] == "Not checked yet"

    passed_same = leak_summary(
        {"passed": True, "chrome_ip": "185.220.100.251", "exit_matches_tor": True}, False
    )
    assert passed_same[0] == "No leaks detected"
    assert "matches the app's Tor exit" in passed_same[1]
    assert passed_same[2] == "ok"

    passed_other = leak_summary(
        {"passed": True, "chrome_ip": "87.118.122.30", "exit_matches_tor": False}, False
    )
    assert passed_other[0] == "No leaks detected"
    assert "87.118.122.30" in passed_other[1]
    assert "separate verified Tor circuit" in passed_other[1]

    failed = leak_summary(
        {"passed": False, "summary": "WebRTC exposed a public address", "chrome_ip": ""}, False
    )
    assert failed == ("Issues found", "WebRTC exposed a public address", "warn")


def test_leak_notes_formats_bullets():
    assert leak_notes(None) == ""
    notes = leak_notes({"notes": ["first", "  ", "second"]})
    assert notes == "• first\n• second"


def test_next_rotation_display_across_states():
    assert next_rotation_display(snapshot(), now=1000.0) == ("Paused", "Starts with protection")
    assert next_rotation_display(
        snapshot(state="connected", next_rotation_at=1029.2), now=1000.0
    ) == ("0:30", "Automatic NEWNYM")
    assert next_rotation_display(snapshot(state="rotating"), now=1000.0)[0] == "Now"
    assert next_rotation_display(snapshot(state="starting"), now=1000.0)[0] == "—"
    assert next_rotation_display(snapshot(state="stopping"), now=1000.0)[0] == "—"
    assert next_rotation_display(snapshot(state="error"), now=1000.0)[0] == "—"
    assert next_rotation_display(snapshot(state="connected", next_rotation_at=None), now=1000.0)[0] == "—"


def test_previous_summary():
    assert previous_summary(None, None) == ("—", "Your previous exit appears after the first rotation.")
    value, detail = previous_summary(ip(), 1000.0)
    assert value == "185.220.100.251"
    assert "Nuremberg, Germany" in detail
    assert "rotated at" in detail


def test_log_line_formatting():
    created = time.mktime((2026, 12, 28, 21, 58, 36, 0, 0, -1))
    assert log_line_parts(created, "info", "ntd.engine", "Hello") == ("21:58:36", "INFO", "engine", "Hello")
    plain = format_log_plain(created, "WARNING", "ntd", "Careful")
    assert plain == "21:58:36  WARNING  ntd: Careful"
    assert format_clock(None) == "—"


def test_vpn_connected_view_never_claims_tor_verification():
    view = build_state_view(snapshot(
        backend="vpn", state="connected",
        current=ip(is_tor=False, source="RiseupVPN tunnel exit · ipwho.is"),
    ))
    assert view.tone == "active"
    assert view.pill_text == "Protected through RiseupVPN"
    assert view.verified_text == "RiseupVPN verified"
    assert view.verified_tone == "ok"
    assert view.chrome_sensitive is True
    assert "RiseupVPN" in view.chrome_tooltip
    assert "through Tor" not in view.chrome_tooltip


@pytest.mark.parametrize("verified", [True, None])
def test_vpn_view_does_not_treat_tor_result_as_vpn_verified(verified):
    view = build_state_view(snapshot(
        backend="vpn", state="connected", current=ip(is_tor=verified),
    ))
    assert view.tone == "warn"
    assert view.verified_tone == "warn"
    assert view.pill_text == "Connected — not verified"


@pytest.mark.parametrize(
    ("state", "headline"),
    [
        ("stopped", "Not connected"),
        ("starting", "Starting RiseupVPN"),
        ("stopping", "Stopping…"),
        ("error", "RiseupVPN disconnected"),
    ],
)
def test_vpn_lifecycle_view_uses_provider_not_tor(state, headline):
    view = build_state_view(snapshot(backend="vpn", state=state))
    assert view.ip_text == headline
    assert "RiseupVPN" in view.location_text
    assert "Tor network" not in view.location_text
    assert "RiseupVPN" in view.chrome_tooltip
    if state == "starting":
        assert view.pill_text == "Connecting to RiseupVPN · 0%"
    if state == "error":
        assert view.recovery_visible is True


def test_vpn_rotation_view_describes_gateway_switch_not_circuit():
    view = build_state_view(snapshot(
        backend="vpn", state="rotating", current=ip(is_tor=False),
    ))
    assert view.pill_text == "Switching VPN gateway"
    assert "gateway" in view.verified_text.lower()
    assert "RiseupVPN" in view.source_text
    assert "circuit" not in view.source_text
    assert view.rotate_sensitive is False
    assert view.chrome_sensitive is False


def test_vpn_chrome_and_leak_summaries_describe_namespace():
    for available in (True, False):
        _, detail, _ = chrome_summary({"available": available}, backend="vpn")
        assert "RiseupVPN" in detail
        assert "9050" not in detail
    for running in (True, False):
        _, detail, _ = leak_summary(None, running, backend="vpn")
        assert "RiseupVPN" in detail
        assert "through Tor" not in detail
    headline, detail, tone = leak_summary(
        {"passed": True, "chrome_ip": "51.159.197.108",
         "is_tor": False, "exit_matches_tor": True},
        False, backend="vpn",
    )
    assert headline == "No leaks detected"
    assert "51.159.197.108" in detail
    assert "RiseupVPN" in detail
    assert tone == "ok"


def test_vpn_leak_summary_does_not_accept_mismatched_exit_as_tor_circuit():
    headline, detail, tone = leak_summary(
        {"passed": True, "chrome_ip": "51.159.197.108",
         "is_tor": False, "exit_matches_tor": False},
        False, backend="vpn",
    )
    assert tone == "warn"
    assert headline != "No leaks detected"
    assert "Tor circuit" not in detail


def test_vpn_rotation_caption_names_gateway_switch():
    assert next_rotation_display(
        snapshot(backend="vpn", state="connected", next_rotation_at=1029.2),
        now=1000.0,
    ) == ("0:30", "Automatic VPN gateway switch")
    assert "RiseupVPN" in next_rotation_display(
        snapshot(backend="vpn", state="starting"), now=1000.0,
    )[1]


def test_provider_disclosure_explains_opt_in_and_provider_visibility():
    from ntd_ip_rotator.ui.formatting import provider_disclosure_text

    disclosure = provider_disclosure_text()
    for fact in (
        "RiseupVPN", "connecting IP", "not Tor", "no onion routing",
        "app-owned Tor", "namespace", "fail-closed", "no automatic fallback",
        "Tor remains the default",
    ):
        assert fact in disclosure
