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
