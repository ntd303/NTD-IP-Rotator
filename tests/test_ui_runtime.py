"""GTK boundary regressions; skipped on machines without a display/GTK."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

gi = pytest.importorskip("gi")
gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, GLib  # noqa: E402

from ntd_ip_rotator.logging_setup import LogBus  # noqa: E402
from ntd_ip_rotator.models import IpInfo  # noqa: E402
from ntd_ip_rotator.ui.logs import LogsPage  # noqa: E402
from ntd_ip_rotator.ui.overview import OverviewPage  # noqa: E402

Adw.init()
pytestmark = pytest.mark.skipif(
    Gdk.Display.get_default() is None, reason="GTK tests need a desktop display"
)


def drain():
    context = GLib.MainContext.default()
    for _ in range(5000):
        if not context.pending():
            break
        context.iteration(False)


def test_overview_ip_uses_large_address_style_and_is_copyable():
    page = OverviewPage(SimpleNamespace(), lambda *_: None)
    page.apply_snapshot({
        "state": "connected",
        "current": IpInfo(ip="192.0.2.123", is_tor=True),
        "interval_seconds": 30,
    })
    assert page._ip_label.has_css_class("ip-address")
    assert page._ip_label.get_selectable() is True
    page.apply_snapshot({"state": "stopped", "interval_seconds": 30})
    assert page._ip_label.has_css_class("ip-placeholder")
    assert not page._ip_label.has_css_class("ip-address")
    assert page._ip_label.get_selectable() is False


def test_live_logs_keep_only_the_latest_800_lines():
    bus = LogBus()
    page = LogsPage(bus, lambda *_: None)
    for index in range(805):
        bus.publish("INFO", "ntd.test", f"entry-{index:04d}", created=1000)
    drain()
    buffer = page._buffer
    text = buffer.get_text(buffer.get_start_iter(), buffer.get_end_iter(), False)
    assert len(text.splitlines()) == 800
    assert "entry-0000" not in text
    assert "entry-0005" in text
    assert "entry-0804" in text


def test_vpn_overview_labels_and_tick_do_not_reintroduce_tor():
    page = OverviewPage(SimpleNamespace(), lambda *_: None)
    page.apply_snapshot({
        "backend": "vpn", "state": "connected",
        "current": IpInfo(ip="51.159.197.108", is_tor=False),
        "interval_seconds": 30, "next_rotation_at": 1030.0, "now": 1000.0,
    })
    assert page._pill_label.get_text() == "Protected through RiseupVPN"
    assert "RiseupVPN" in page._rotate_btn.get_tooltip_text()
    assert "NEWNYM" not in page._requests_caption.get_text()
    assert "RiseupVPN" in page._footer_text.get_text()
    page.tick(now=1001.0)
    assert page._next_caption.get_text() == "Automatic VPN gateway switch"


def test_backend_combo_persists_opt_in_and_reverts_active_refusal(tmp_path):
    from test_engine_vpn import VpnEnv
    from ntd_ip_rotator.settings import SettingsStore
    from ntd_ip_rotator.ui.settings_dialog import SettingsDialog

    env = VpnEnv(tmp_path)
    toasts = []
    dialog = SettingsDialog(
        env.engine, env.paths, lambda message, kind: toasts.append((message, kind))
    )
    try:
        assert dialog._backend_combo.get_selected() == 0
        assert dialog._backend_combo.get_sensitive() is True
        dialog._backend_combo.set_selected(1)
        assert SettingsStore(env.paths.settings_file).load().backend == "vpn"
        assert "RiseupVPN" in dialog._proxy_row.get_subtitle()
        assert "not Tor" in dialog._disclosure_row.get_subtitle()
        env.start_vpn()
        dialog.apply_snapshot(env.engine.snapshot())
        assert dialog._backend_combo.get_sensitive() is False
        dialog._backend_combo.set_selected(0)
        assert dialog._backend_combo.get_selected() == 1
        assert SettingsStore(env.paths.settings_file).load().backend == "vpn"
        assert any("stopped" in message for message, _ in toasts)
    finally:
        dialog.close_dialog()
        env.cleanup()


def test_history_distinguishes_vpn_entry_even_with_tor_selected():
    from ntd_ip_rotator.models import HistoryEntry
    from ntd_ip_rotator.ui.history import HistoryPage

    page = HistoryPage(SimpleNamespace(), lambda *_: None)
    page.apply_snapshot({
        "backend": "tor",
        "history": [HistoryEntry(
            timestamp=1000, ip="51.159.197.108", backend="vpn", is_tor=False,
        )],
    })

    def labels(widget):
        getter = getattr(widget, "get_text", None)
        texts = [getter()] if getter else []
        child = widget.get_first_child()
        while child is not None:
            texts.extend(labels(child))
            child = child.get_next_sibling()
        return texts

    texts = labels(page)
    assert "VPN · not Tor" in texts
    assert "Verified Tor exits" not in texts
