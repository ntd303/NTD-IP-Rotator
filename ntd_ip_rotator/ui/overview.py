"""Overview page: live exit IP, controls, interval, history-at-a-glance."""

from __future__ import annotations

import time
from typing import Any, Callable

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, GLib, Gtk, Pango  # noqa: E402

from ..settings import INTERVAL_PRESETS  # noqa: E402
from .formatting import (  # noqa: E402
    build_state_view,
    chrome_running_text,
    chrome_summary,
    countdown_fraction,
    counters_summary,
    default_custom_interval,
    format_countdown,
    format_interval_short,
    leak_notes,
    leak_summary,
    next_rotation_display,
    preset_index_for,
    previous_summary,
)
from .style import animations_enabled  # noqa: E402
from .widgets import CountdownRing, set_classes  # noqa: E402

PILL_CLASSES = {
    "status-pill",
    "tone-idle",
    "tone-active",
    "tone-starting",
    "tone-busy",
    "tone-warn",
    "tone-error",
}
IP_CLASSES = {"ip-address", "ip-headline", "ip-placeholder"}
PRIMARY_CLASSES = {"primary-action", "action-stop"}
CHIP_TONES = {"ok", "warn", "info", "error", "muted"}
ICON_TONES = {"icon-ok", "icon-warn", "icon-info", "icon-error", "icon-muted"}


def _label(text: str = "", *classes: str, xalign: float = 0.0, wrap: bool = False) -> Gtk.Label:
    label = Gtk.Label(label=text)
    label.set_xalign(xalign)
    for name in classes:
        label.add_css_class(name)
    if wrap:
        label.set_wrap(True)
        label.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
    return label


def _eyebrow(text: str) -> Gtk.Label:
    return _label(text.upper(), "eyebrow")


def _divider() -> Gtk.Box:
    line = Gtk.Box()
    line.add_css_class("divider")
    line.set_size_request(-1, 1)
    line.set_hexpand(True)
    return line


def _icon(name: str, pixel_size: int = 16, *classes: str) -> Gtk.Image:
    image = Gtk.Image.new_from_icon_name(name)
    image.set_pixel_size(pixel_size)
    for cls in classes:
        image.add_css_class(cls)
    return image


def _labeled_button(
    text: str, icon_name: str, classes: tuple[str, ...]
) -> tuple[Gtk.Button, Gtk.Label, Gtk.Image]:
    button = Gtk.Button()
    for cls in classes:
        button.add_css_class(cls)
    box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
    image = _icon(icon_name, 16, "action-icon")
    label = Gtk.Label(label=text)
    label.set_xalign(0.5)
    box.append(image)
    box.append(label)
    button.set_child(box)
    return button, label, image


class OverviewPage(Gtk.Box):
    """Main dashboard wired to :class:`~ntd_ip_rotator.engine.RotatorEngine`."""

    def __init__(
        self,
        engine: Any,
        show_toast: Callable[[str, str], None],
    ) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL)
        self.set_hexpand(True)
        self.set_vexpand(True)
        self.engine = engine
        self._toast_cb = show_toast
        self._snapshot: dict[str, Any] | None = None
        self._view = None
        self._narrow = False
        self._syncing_interval = False
        self._engine_interval: int | None = None
        self._custom_debounce_id: int | None = None
        self._primary_action = "start"
        self._cooldown_deadline: float | None = None
        self._diag_requested = False
        self._last_diag_stamp: float | None = None
        self._diag_dialog: Adw.Dialog | None = None
        self._animations = animations_enabled()

        self._build_ui()

    # ------------------------------------------------------------------ helpers
    def _toast(self, message: str, kind: str = "info") -> None:
        try:
            self._toast_cb(message, kind)
        except Exception:
            pass

    # ------------------------------------------------------------------ build
    def _build_ui(self) -> None:
        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroll.set_hexpand(True)
        scroll.set_vexpand(True)

        clamp = Adw.Clamp()
        clamp.set_maximum_size(1040)
        clamp.set_tightening_threshold(860)

        self._content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        self._content.set_margin_top(20)
        self._content.set_margin_bottom(26)
        self._content.set_margin_start(24)
        self._content.set_margin_end(24)

        self._content.append(self._build_hero())
        self._content.append(self._build_recovery())
        self._content.append(self._build_stats())
        self._content.append(self._build_bottom_row())
        self._content.append(self._build_footer())

        clamp.set_child(self._content)
        scroll.set_child(clamp)
        self.append(scroll)

    # ------------------------------------------------------------------ hero
    def _build_hero(self) -> Gtk.Widget:
        card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        card.add_css_class("glass-card")
        card.add_css_class("hero-card")

        self._hero_body = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=18)

        self._hero_left = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        self._hero_left.set_hexpand(True)

        # Status pill + cooldown chip.
        top_line = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self._pill = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self._pill.add_css_class("status-pill")
        self._pill.add_css_class("tone-idle")
        self._pill.set_valign(Gtk.Align.CENTER)
        self._pill.set_halign(Gtk.Align.START)
        self._pill_dot = Gtk.Box()
        self._pill_dot.add_css_class("status-dot")
        self._pill_dot.set_size_request(9, 9)
        self._pill_dot.set_valign(Gtk.Align.CENTER)
        self._pill_label = _label("Stopped", "status-text", xalign=0.0)
        self._pill.append(self._pill_dot)
        self._pill.append(self._pill_label)
        top_line.append(self._pill)

        self._cooldown_chip = Gtk.Label(label="")
        self._cooldown_chip.add_css_class("chip")
        self._cooldown_chip.add_css_class("warn")
        self._cooldown_chip.set_valign(Gtk.Align.CENTER)
        self._cooldown_chip.set_visible(False)
        top_line.append(self._cooldown_chip)
        self._hero_left.append(top_line)

        # Big IP address / state headline.
        self._ip_label = _label("Not connected", "ip-placeholder", wrap=True)
        self._ip_label.set_halign(Gtk.Align.FILL)
        self._ip_label.set_hexpand(True)
        self._ip_label.set_selectable(True)
        self._ip_label.set_focus_on_click(False)
        self._hero_left.append(self._ip_label)

        # Location.
        self._location_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=7)
        self._flag_label = _label("", "flag-label", xalign=0.0)
        self._flag_label.set_valign(Gtk.Align.CENTER)
        self._flag_label.set_visible(False)
        self._location_label = _label("", "location-text", wrap=True)
        self._location_label.set_hexpand(True)
        self._location_row.append(self._flag_label)
        self._location_row.append(self._location_label)
        self._hero_left.append(self._location_row)

        # Verification chip + source.
        self._meta_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=9)
        self._verified_chip = Gtk.Label(label="")
        self._verified_chip.add_css_class("chip")
        self._verified_chip.add_css_class("ok")
        self._verified_chip.set_valign(Gtk.Align.CENTER)
        self._verified_chip.set_visible(False)
        self._source_label = _label("", "source-text", wrap=True)
        self._source_label.set_hexpand(True)
        self._source_label.set_visible(False)
        self._meta_row.append(self._verified_chip)
        self._meta_row.append(self._source_label)
        self._hero_left.append(self._meta_row)

        # Bootstrap progress.
        self._bootstrap_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self._bootstrap_bar = Gtk.ProgressBar()
        self._bootstrap_bar.add_css_class("ntd-progress")
        self._bootstrap_bar.set_hexpand(True)
        self._bootstrap_label = _label("", "small-note", wrap=True)
        self._bootstrap_box.append(self._bootstrap_bar)
        self._bootstrap_box.append(self._bootstrap_label)
        self._bootstrap_box.set_visible(False)
        self._hero_left.append(self._bootstrap_box)

        # Actions.
        self._actions = Adw.WrapBox()
        self._actions.set_child_spacing(10)
        self._actions.set_line_spacing(10)
        self._actions.set_justify(Adw.JustifyMode.NONE)
        self._actions.set_halign(Gtk.Align.FILL)
        self._actions.set_hexpand(True)

        self._primary_btn, self._primary_label, self._primary_icon = _labeled_button(
            "Start Protection", "media-playback-start-symbolic", ("primary-action",)
        )
        self._primary_btn.set_tooltip_text("Start Tor and verify your exit IP")
        self._primary_btn.connect("clicked", self._on_primary_clicked)

        self._rotate_btn, self._rotate_label, self._rotate_icon = _labeled_button(
            "Change IP Now", "view-refresh-symbolic", ("glass-button",)
        )
        self._rotate_btn.set_tooltip_text(
            "Ask Tor for a fresh circuit and verify the new exit IP (Ctrl+R)"
        )
        self._rotate_btn.connect("clicked", self._on_rotate_clicked)

        self._chrome_btn, self._chrome_label, self._chrome_icon = _labeled_button(
            "Launch Chrome", "web-browser-symbolic", ("glass-button", "chrome-button")
        )
        self._chrome_btn.set_tooltip_text("Start protection first to launch Chrome through Tor")
        self._chrome_btn.connect("clicked", self._on_chrome_clicked)

        self._actions.append(self._primary_btn)
        self._actions.append(self._rotate_btn)
        self._actions.append(self._chrome_btn)
        self._hero_left.append(self._actions)

        # Countdown ring.
        self._ring = CountdownRing(154)

        self._hero_body.append(self._hero_left)
        self._hero_body.append(self._ring)
        card.append(self._hero_body)

        card.append(_divider())

        # Interval control.
        interval_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        interval_header = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        interval_header.append(_eyebrow("Rotation interval"))
        self._interval_hint = _label("", "small-note", xalign=1.0)
        self._interval_hint.set_hexpand(True)
        self._interval_hint.set_ellipsize(Pango.EllipsizeMode.END)
        interval_header.append(self._interval_hint)
        interval_box.append(interval_header)

        self._interval_wrap = Adw.WrapBox()
        self._interval_wrap.set_child_spacing(8)
        self._interval_wrap.set_line_spacing(8)
        self._interval_wrap.set_justify(Adw.JustifyMode.NONE)
        self._interval_wrap.set_hexpand(True)

        self._preset_buttons: list[Gtk.ToggleButton] = []
        for seconds in INTERVAL_PRESETS:
            label = format_interval_short(seconds)
            button = Gtk.ToggleButton(label=label)
            button.add_css_class("interval-pill")
            button.set_tooltip_text(
                f"Rotate the exit automatically every {format_interval_short(seconds)}"
            )
            button.connect("toggled", self._on_interval_toggled, seconds)
            self._preset_buttons.append(button)
            self._interval_wrap.append(button)

        self._custom_toggle = Gtk.ToggleButton(label="Custom")
        self._custom_toggle.add_css_class("interval-pill")
        self._custom_toggle.set_tooltip_text("Choose any interval from 10 seconds to 24 hours")
        self._custom_toggle.connect("toggled", self._on_interval_toggled, "custom")
        self._interval_wrap.append(self._custom_toggle)
        interval_box.append(self._interval_wrap)

        self._custom_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self._custom_spin = Gtk.SpinButton.new_with_range(10, 86_400, 5)
        self._custom_spin.set_digits(0)
        self._custom_spin.set_numeric(True)
        self._custom_spin.set_width_chars(6)
        self._custom_spin.set_value(default_custom_interval(30))
        self._custom_spin.add_css_class("interval-spin")
        self._custom_spin.set_tooltip_text("Seconds between automatic identity changes (10–86400)")
        self._custom_spin.connect("value-changed", self._on_custom_value_changed)
        self._custom_apply = Gtk.Button(label="Apply")
        self._custom_apply.add_css_class("ghost-button")
        self._custom_apply.set_tooltip_text("Apply this custom interval now")
        self._custom_apply.connect("clicked", self._on_custom_apply_clicked)
        self._custom_box.append(self._custom_spin)
        self._custom_box.append(_label("seconds", "small-note", xalign=0.0))
        self._custom_box.append(self._custom_apply)
        self._custom_box.set_visible(False)
        interval_box.append(self._custom_box)

        card.append(interval_box)
        return card

    # ------------------------------------------------------------------ recovery
    def _build_recovery(self) -> Gtk.Widget:
        card = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        card.add_css_class("recovery-card")
        card.set_visible(False)

        icon = _icon("dialog-warning-symbolic", 22, "icon-error")
        icon.set_valign(Gtk.Align.START)
        icon.set_margin_top(2)
        card.append(icon)

        text_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
        text_box.set_hexpand(True)
        text_box.append(_label("Connection problem", "recovery-title"))
        self._recovery_message = _label("", "muted", wrap=True)
        self._recovery_message.set_hexpand(True)
        text_box.append(self._recovery_message)
        self._recovery_hint = _label(
            "Retry above, or run diagnostics if Tor cannot reconnect.",
            "small-note", wrap=True,
        )
        text_box.append(self._recovery_hint)
        card.append(text_box)

        diag_btn = Gtk.Button(label="Run Diagnostics")
        diag_btn.add_css_class("glass-button")
        diag_btn.set_valign(Gtk.Align.CENTER)
        diag_btn.connect("clicked", self._on_diag_clicked)
        card.append(diag_btn)

        self._recovery_card = card
        return card

    # ------------------------------------------------------------------ stats
    def _make_stat_tile(
        self, label: str, accent: str | None = None
    ) -> tuple[Gtk.Box, Gtk.Label, Gtk.Label]:
        tile = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        tile.add_css_class("stat-tile")
        tile.set_hexpand(True)
        tile.append(_label(label, "stat-label"))
        value = _label("—", "stat-value", *([f"accent-{accent}"] if accent else []))
        tile.append(value)
        caption = _label("", "stat-caption", wrap=True)
        caption.set_hexpand(True)
        tile.append(caption)
        return tile, value, caption

    def _build_stats(self) -> Gtk.Widget:
        self._stats_grid = Gtk.Grid()
        self._stats_grid.set_column_spacing(12)
        self._stats_grid.set_row_spacing(12)
        self._stats_grid.set_column_homogeneous(True)
        self._stats_grid.set_hexpand(True)

        requests_tile, self._requests_value, self._requests_caption = self._make_stat_tile(
            "IDENTITY REQUESTS", "purple"
        )
        changes_tile, self._changes_value, self._changes_caption = self._make_stat_tile(
            "VERIFIED IP CHANGES", "emerald"
        )
        next_tile, self._next_value, self._next_caption = self._make_stat_tile("NEXT ROTATION")
        interval_tile, self._interval_value, self._interval_caption = self._make_stat_tile(
            "ROTATION INTERVAL"
        )
        self._requests_caption.set_text("NEWNYM requests accepted by Tor")
        self._changes_caption.set_text("Counted only when the exit IP changes")
        self._next_caption.set_text("Starts with protection")
        self._interval_caption.set_text("Between automatic rotations")

        self._stat_tiles = [requests_tile, changes_tile, next_tile, interval_tile]
        for index, tile in enumerate(self._stat_tiles):
            self._stats_grid.attach(tile, index, 0, 1, 1)
        return self._stats_grid

    # ------------------------------------------------------------------ bottom
    def _build_previous_card(self) -> Gtk.Widget:
        card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=9)
        card.add_css_class("glass-card")
        card.set_hexpand(True)
        card.set_vexpand(True)
        card.append(_eyebrow("Previous exit"))
        self._prev_ip = _label("—", "prev-ip")
        self._prev_ip.set_selectable(True)
        self._prev_detail = _label("", "muted", wrap=True)
        self._prev_detail.set_hexpand(True)
        card.append(self._prev_ip)
        card.append(self._prev_detail)
        card.append(_divider())
        self._counters_note = _label("", "small-note", wrap=True)
        self._counters_note.set_hexpand(True)
        card.append(self._counters_note)
        self._request_explanation = _label(
            "NEWNYM is rate-limited by Tor: an identity request is counted immediately, "
            "while a verified change is counted only after a different exit IP is confirmed.",
            "small-note", wrap=True,
        )
        card.append(self._request_explanation)
        return card

    def _build_chrome_card(self) -> Gtk.Widget:
        card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        card.add_css_class("glass-card")
        card.set_hexpand(True)
        card.set_vexpand(True)
        card.append(_eyebrow("Browser & leak check"))

        chrome_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=9)
        self._chrome_card_icon = _icon("web-browser-symbolic", 20, "icon-info")
        self._chrome_card_icon.set_valign(Gtk.Align.START)
        self._chrome_card_icon.set_margin_top(2)
        chrome_text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        chrome_text.set_hexpand(True)
        self._chrome_headline = _label("", "leak-headline", wrap=True)
        self._chrome_headline.set_hexpand(True)
        self._chrome_detail = _label("", "muted", wrap=True)
        self._chrome_detail.set_hexpand(True)
        chrome_text.append(self._chrome_headline)
        chrome_text.append(self._chrome_detail)
        self._chrome_running_chip = Gtk.Label(label="Not open")
        self._chrome_running_chip.add_css_class("chip")
        self._chrome_running_chip.set_valign(Gtk.Align.START)
        chrome_row.append(self._chrome_card_icon)
        chrome_row.append(chrome_text)
        chrome_row.append(self._chrome_running_chip)
        card.append(chrome_row)

        card.append(_divider())

        leak_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=9)
        self._leak_icon = _icon("emblem-system-symbolic", 20, "icon-muted")
        self._leak_icon.set_valign(Gtk.Align.START)
        self._leak_icon.set_margin_top(2)
        leak_text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        leak_text.set_hexpand(True)
        self._leak_headline = _label("Not checked yet", "leak-headline", wrap=True)
        self._leak_headline.set_hexpand(True)
        self._leak_detail = _label("", "muted", wrap=True)
        self._leak_detail.set_hexpand(True)
        leak_text.append(self._leak_headline)
        leak_text.append(self._leak_detail)
        leak_row.append(self._leak_icon)
        leak_row.append(leak_text)
        card.append(leak_row)

        self._leak_notes = _label("", "small-note", wrap=True)
        self._leak_notes.set_hexpand(True)
        self._leak_notes.set_visible(False)
        card.append(self._leak_notes)

        spacer = Gtk.Box()
        spacer.set_vexpand(True)
        card.append(spacer)

        actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self._leak_btn, self._leak_btn_label, _ = _labeled_button(
            "Run Leak Check", "security-high-symbolic", ("glass-button",)
        )
        self._leak_btn.set_tooltip_text(
            "Launch a temporary headless browser through Tor and check exit, DNS and WebRTC"
        )
        self._leak_btn.connect("clicked", self._on_leak_clicked)
        self._diag_btn, self._diag_btn_label, _ = _labeled_button(
            "Diagnostics", "emblem-system-symbolic", ("ghost-button",)
        )
        self._diag_btn.set_tooltip_text("Inspect Tor, ports, control connection and Chrome")
        self._diag_btn.connect("clicked", self._on_diag_clicked)
        actions.append(self._leak_btn)
        actions.append(self._diag_btn)
        card.append(actions)
        return card

    def _build_bottom_row(self) -> Gtk.Widget:
        self._bottom_grid = Gtk.Grid()
        self._bottom_grid.set_column_spacing(14)
        self._bottom_grid.set_row_spacing(14)
        self._bottom_grid.set_column_homogeneous(True)
        self._bottom_grid.set_hexpand(True)

        self._prev_card = self._build_previous_card()
        self._chrome_card = self._build_chrome_card()
        self._bottom_grid.attach(self._prev_card, 0, 0, 1, 1)
        self._bottom_grid.attach(self._chrome_card, 1, 0, 1, 1)
        return self._bottom_grid

    def _build_footer(self) -> Gtk.Widget:
        footer = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        footer.set_margin_top(2)
        icon = _icon("security-high-symbolic", 15, "icon-muted")
        icon.set_valign(Gtk.Align.START)
        icon.set_margin_top(1)
        self._footer_text = _label(
            "Traffic stays on this device. Tor runs in user mode and listens only on "
            "127.0.0.1; your system proxy, /etc/tor/torrc and normal Chrome profile are never modified.",
            "small-note",
            wrap=True,
        )
        self._footer_text.set_hexpand(True)
        footer.append(icon)
        footer.append(self._footer_text)
        return footer

    # ------------------------------------------------------------------ actions
    def _on_primary_clicked(self, _button: Gtk.Button) -> None:
        if self._primary_action == "start":
            self.engine.start()
        elif self._primary_action == "stop":
            self.engine.stop()

    def _on_rotate_clicked(self, _button: Gtk.Button) -> None:
        self.engine.request_rotation("manual")

    def _on_chrome_clicked(self, _button: Gtk.Button) -> None:
        self.engine.launch_chrome()

    def _on_leak_clicked(self, _button: Gtk.Button) -> None:
        self.engine.run_leak_check()

    def _on_diag_clicked(self, _button: Gtk.Button | None) -> None:
        self.run_diagnostics()

    def run_diagnostics(self) -> None:
        if self.engine.run_diagnostics():
            self._diag_requested = True
            self._toast("Running diagnostics…", "info")

    # ------------------------------------------------------------------ interval
    def _on_interval_toggled(self, button: Gtk.ToggleButton, key: Any) -> None:
        if self._syncing_interval:
            return
        if not button.get_active():
            others_active = any(b.get_active() for b in self._preset_buttons) or (
                self._custom_toggle.get_active()
            )
            if not others_active:
                self._syncing_interval = True
                button.set_active(True)
                self._syncing_interval = False
            return
        self._syncing_interval = True
        if key == "custom":
            for other in self._preset_buttons:
                if other.get_active():
                    other.set_active(False)
        else:
            for other in self._preset_buttons:
                if other is not button and other.get_active():
                    other.set_active(False)
            if self._custom_toggle.get_active():
                self._custom_toggle.set_active(False)
        self._syncing_interval = False

        if key == "custom":
            self._custom_box.set_visible(True)
            self._apply_custom_now()
        else:
            self._custom_box.set_visible(False)
            self._apply_interval(int(key))

    def _on_custom_value_changed(self, _spin: Gtk.SpinButton) -> None:
        if self._syncing_interval or not self._custom_toggle.get_active():
            return
        self._cancel_custom_debounce()
        self._custom_debounce_id = GLib.timeout_add(500, self._custom_debounce_fired)

    def _custom_debounce_fired(self) -> bool:
        self._custom_debounce_id = None
        self._apply_custom_now()
        return False

    def _cancel_custom_debounce(self) -> None:
        if self._custom_debounce_id is not None:
            GLib.source_remove(self._custom_debounce_id)
            self._custom_debounce_id = None

    def _on_custom_apply_clicked(self, _button: Gtk.Button) -> None:
        self._cancel_custom_debounce()
        self._apply_custom_now()

    def _apply_custom_now(self) -> None:
        if not self._custom_toggle.get_active():
            return
        value = int(round(self._custom_spin.get_value()))
        self._apply_interval(value)

    def _apply_interval(self, seconds: int) -> None:
        try:
            self.engine.apply_interval(seconds)
        except ValueError as exc:
            self._toast(str(exc), "error")
        except Exception as exc:  # pragma: no cover - defensive
            self._toast(f"Could not update the interval: {exc}", "error")

    def _sync_interval(self, seconds: int) -> None:
        self._syncing_interval = True
        try:
            index = preset_index_for(seconds)
            if index is not None:
                for i, button in enumerate(self._preset_buttons):
                    button.set_active(i == index)
                self._custom_toggle.set_active(False)
                self._custom_box.set_visible(False)
            else:
                for button in self._preset_buttons:
                    button.set_active(False)
                self._custom_toggle.set_active(True)
                self._custom_box.set_visible(True)
                if int(round(self._custom_spin.get_value())) != int(seconds):
                    self._custom_spin.set_value(float(seconds))
        finally:
            self._syncing_interval = False

    # ------------------------------------------------------------------ snapshot
    def apply_snapshot(self, snapshot: dict[str, Any]) -> None:
        if not snapshot:
            return
        self._snapshot = snapshot
        view = build_state_view(snapshot)
        self._view = view
        now = float(snapshot.get("now") or time.time())
        backend = snapshot.get("backend", "tor")
        via_vpn = backend == "vpn"
        self._primary_btn.set_tooltip_text(
            "Start RiseupVPN and verify your exit IP"
            if via_vpn else "Start Tor and verify your exit IP"
        )
        self._requests_caption.set_text(
            "Accepted identity requests / VPN gateway switches"
            if via_vpn else "NEWNYM requests accepted by Tor"
        )
        self._recovery_hint.set_text(
            "Retry above, or run diagnostics if RiseupVPN cannot reconnect."
            if via_vpn else "Retry above, or run diagnostics if Tor cannot reconnect."
        )
        self._request_explanation.set_text(
            "RiseupVPN gateways may share an exit. Only a different verified exit IP "
            "counts as a change. Switching gateway interrupts calls and closes the VPN browser."
            if via_vpn else
            "NEWNYM is rate-limited by Tor: an identity request is counted immediately, "
            "while a verified change is counted only after a different exit IP is confirmed."
        )
        self._footer_text.set_text(
            "RiseupVPN carries this browser's traffic and sees your connecting IP. "
            "It is not Tor. Chrome is isolated and fail-closed, with no automatic fallback. "
            "Host routes, DNS and your normal Chrome profile are unchanged."
            if via_vpn else
            "Traffic stays on this device. Tor runs in user mode and listens only on "
            "127.0.0.1; your system proxy, /etc/tor/torrc and normal Chrome profile are never modified."
        )

        # Status pill.
        set_classes(self._pill, {"status-pill", f"tone-{view.tone}"}, PILL_CLASSES)
        self._pill_label.set_text(view.pill_text)
        dot_classes = {"status-dot"}
        if view.pill_pulse and self._animations:
            dot_classes.add("pulse")
        set_classes(self._pill_dot, dot_classes, {"status-dot", "pulse"})

        # IP / location / verification.
        ip_class = {
            "address": "ip-address",
            "headline": "ip-headline",
            "placeholder": "ip-placeholder",
        }.get(view.ip_kind, "ip-placeholder")
        set_classes(self._ip_label, {ip_class}, IP_CLASSES)
        self._ip_label.set_text(view.ip_text)
        self._ip_label.set_selectable(view.ip_kind == "address")
        self._flag_label.set_text(view.flag)
        self._flag_label.set_visible(bool(view.flag))
        self._location_label.set_text(view.location_text)
        self._verified_chip.set_text(view.verified_text)
        self._verified_chip.set_visible(bool(view.verified_text))
        if view.verified_text:
            set_classes(
                self._verified_chip,
                {"chip", view.verified_tone if view.verified_tone in CHIP_TONES else "muted"},
                {"chip"} | CHIP_TONES,
            )
        self._source_label.set_text(view.source_text)
        self._source_label.set_visible(bool(view.source_text))

        # Bootstrap.
        self._bootstrap_box.set_visible(view.bootstrap_visible)
        if view.bootstrap_visible:
            self._bootstrap_bar.set_fraction(view.bootstrap_fraction)
            self._bootstrap_label.set_text(view.bootstrap_text)

        # Recovery card.
        self._recovery_card.set_visible(view.recovery_visible)
        if view.recovery_visible:
            self._recovery_message.set_text(view.recovery_message)

        # Primary / rotate / chrome buttons.
        self._primary_action = view.primary_action
        self._primary_label.set_text(view.primary_label)
        self._primary_icon.set_from_icon_name(view.primary_icon)
        set_classes(
            self._primary_btn,
            {"primary-action", "action-stop"} if view.primary_style == "stop" else {"primary-action"},
            PRIMARY_CLASSES,
        )
        self._primary_btn.set_sensitive(view.primary_action != "none")

        state = view.state
        self._rotate_btn.set_sensitive(bool(view.rotate_sensitive))
        self._rotate_label.set_text("Changing…" if state == "rotating" else "Change IP Now")
        if view.rotate_sensitive:
            self._rotate_btn.set_tooltip_text(
                "Switch RiseupVPN gateway and verify a different exit IP (Ctrl+R); "
                "interrupts active calls and closes the VPN browser"
                if via_vpn else
                "Ask Tor for a fresh circuit and verify the new exit IP (Ctrl+R)"
            )
        elif state == "connected":
            self._rotate_btn.set_tooltip_text(
                "A RiseupVPN gateway switch is already in progress."
                if via_vpn else "A rotation is already in progress or Tor is still cooling down."
            )
        else:
            self._rotate_btn.set_tooltip_text("Start protection before changing the exit IP.")

        self._chrome_btn.set_sensitive(bool(view.chrome_sensitive))
        self._chrome_label.set_text(view.chrome_label)
        self._chrome_btn.set_tooltip_text(view.chrome_tooltip)

        # Stats.
        self._requests_value.set_text(str(int(snapshot.get("identity_requests") or 0)))
        self._changes_value.set_text(str(int(snapshot.get("successful_changes") or 0)))
        next_value, next_caption = next_rotation_display(snapshot, now)
        self._next_value.set_text(next_value)
        self._next_caption.set_text(next_caption)
        interval = int(snapshot.get("interval_seconds") or 30)
        self._interval_value.set_text(format_interval_short(interval))
        self._interval_caption.set_text("Between automatic rotations")

        # Interval control sync (only when the engine's value changed).
        if self._engine_interval != interval:
            self._engine_interval = interval
            self._sync_interval(interval)

        # Cooldown.
        cooldown = float(snapshot.get("cooldown_remaining") or 0.0)
        if cooldown > 0.05:
            self._cooldown_deadline = now + cooldown
        else:
            self._cooldown_deadline = None
        self._update_cooldown_chip(time.time())

        # Previous exit.
        previous = snapshot.get("previous")
        prev_value, prev_detail = previous_summary(previous, snapshot.get("last_rotation_at"))
        self._prev_ip.set_text(prev_value)
        self._prev_detail.set_text(prev_detail)
        self._counters_note.set_text(
            counters_summary(
                int(snapshot.get("identity_requests") or 0),
                int(snapshot.get("successful_changes") or 0),
                backend=backend,
            )
        )

        # Chrome & leak check.
        self._apply_chrome(snapshot, state)

        # Ring + dynamic texts.
        self._apply_ring(view, snapshot, now)
        self._update_interval_hint(state, interval, snapshot, now)

        # Diagnostics completion.
        if self._diag_requested:
            diag = snapshot.get("diagnostics")
            running = bool(snapshot.get("diagnostics_running"))
            if not running and isinstance(diag, dict) and diag.get("report"):
                stamp = diag.get("generated_at")
                if stamp != self._last_diag_stamp:
                    self._last_diag_stamp = stamp
                    self._diag_requested = False
                    self._show_diagnostics(
                        str(diag.get("report") or ""),
                        float(stamp) if isinstance(stamp, (int, float)) else time.time(),
                    )

    # ------------------------------------------------------------------ chrome/leak
    def _apply_chrome(self, snapshot: dict[str, Any], state: str) -> None:
        chrome = snapshot.get("chrome") if isinstance(snapshot.get("chrome"), dict) else {}
        backend = snapshot.get("backend", "tor")
        headline, detail, tone = chrome_summary(chrome, backend=backend)
        self._chrome_headline.set_text(headline)
        self._chrome_detail.set_text(detail)
        icon_tone = "icon-error" if tone == "error" else "icon-info"
        set_classes(self._chrome_card_icon, {icon_tone}, ICON_TONES)

        running_text, running_tone = chrome_running_text(chrome)
        self._chrome_running_chip.set_text(running_text)
        set_classes(
            self._chrome_running_chip,
            {"chip", running_tone if running_tone in CHIP_TONES else "muted"},
            {"chip"} | CHIP_TONES,
        )

        leak = snapshot.get("leak_check") if isinstance(snapshot.get("leak_check"), dict) else None
        checking = bool(snapshot.get("leak_check_running"))
        leak_headline, leak_detail, leak_tone = leak_summary(leak, checking, backend=backend)
        self._leak_headline.set_text(leak_headline)
        self._leak_detail.set_text(leak_detail)
        icon_map = {
            "ok": "emblem-ok-symbolic",
            "warn": "dialog-warning-symbolic",
            "error": "dialog-error-symbolic",
            "info": "emblem-synchronizing-symbolic",
            "muted": "emblem-system-symbolic",
        }
        self._leak_icon.set_from_icon_name(icon_map.get(leak_tone, "emblem-system-symbolic"))
        icon_class = f"icon-{leak_tone if leak_tone in {'ok', 'warn', 'info', 'error', 'muted'} else 'muted'}"
        set_classes(self._leak_icon, {icon_class}, ICON_TONES)

        notes = leak_notes(leak if not checking else None)
        self._leak_notes.set_text(notes)
        self._leak_notes.set_visible(bool(notes))

        chrome_available = bool(chrome.get("available"))
        self._leak_btn.set_sensitive(state == "connected" and chrome_available and not checking)
        self._leak_btn_label.set_text("Checking leaks…" if checking else "Run Leak Check")
        if not chrome_available:
            self._leak_btn.set_tooltip_text("Google Chrome or Chromium was not found on this system.")
        elif state != "connected":
            self._leak_btn.set_tooltip_text("Start protection before running a leak check.")
        else:
            self._leak_btn.set_tooltip_text(
                "Launch a temporary headless browser through RiseupVPN and check exit, DNS and WebRTC"
                if backend == "vpn" else
                "Launch a temporary headless browser through Tor and check exit, DNS and WebRTC"
            )
        self._diag_btn.set_tooltip_text(
            "Inspect RiseupVPN, namespace isolation and Chrome"
            if backend == "vpn" else "Inspect Tor, ports, control connection and Chrome"
        )
        diag_running = bool(snapshot.get("diagnostics_running"))
        self._diag_btn.set_sensitive(not diag_running)
        self._diag_btn_label.set_text("Running…" if diag_running else "Diagnostics")

    # ------------------------------------------------------------------ ring/tick
    def _apply_ring(
        self, view: Any, snapshot: dict[str, Any], now: float
    ) -> None:
        state = view.state
        if state == "connected" and snapshot.get("current") is not None:
            interval = int(snapshot.get("interval_seconds") or 30)
            target = snapshot.get("next_rotation_at")
            remaining = max(0.0, float(target) - now) if target is not None else float(interval)
            fraction = countdown_fraction(remaining, interval)
            self._ring.set_ring(
                "countdown", fraction, format_countdown(remaining), "Until next change", view.tone
            )
            self._next_value.set_text(format_countdown(remaining))
            self._next_caption.set_text(next_rotation_display(snapshot, now)[1])
        elif state == "rotating" and snapshot.get("current") is not None:
            self._ring.set_ring("spin", 1.0, "Now", "Changing exit", "busy")
        elif state == "starting":
            progress = int((snapshot.get("bootstrap") or {}).get("progress") or 0)
            self._ring.set_ring(
                "progress",
                max(0.0, min(1.0, progress / 100.0)),
                f"{progress}%",
                "Connecting",
                "starting",
            )
        elif state == "stopping":
            self._ring.set_ring("idle", 0.0, "--", "Stopping", "busy")
        elif state == "error":
            self._ring.set_ring("error", 1.0, "!", "Offline", "error")
        else:
            self._ring.set_ring("idle", 0.0, "--", "Paused", "idle")

    def _update_interval_hint(
        self, state: str, interval: int, snapshot: dict[str, Any], now: float
    ) -> None:
        if state == "connected":
            target = snapshot.get("next_rotation_at")
            if target is not None:
                remaining = max(0.0, float(target) - now)
                text = f"Next automatic change in {format_countdown(remaining)}"
            else:
                text = f"Every {format_interval_short(interval)} between automatic changes"
        elif state == "rotating":
            text = "Rescheduling after this rotation"
        elif state == "starting":
            text = f"Will rotate every {format_interval_short(interval)} once connected"
        elif state == "stopping":
            text = "Rotation schedule paused"
        elif state == "error":
            text = (
                "Rotation paused until RiseupVPN reconnects"
                if snapshot.get("backend") == "vpn" else "Rotation paused until Tor reconnects"
            )
        else:
            text = f"{format_interval_short(interval)} between automatic changes"
        self._interval_hint.set_text(text)

    def _cooldown_active(self, now: float) -> bool:
        return self._cooldown_deadline is not None and self._cooldown_deadline - now > 0.25

    def _update_cooldown_chip(self, now: float) -> None:
        if self._cooldown_deadline is None:
            self._cooldown_chip.set_visible(False)
            return
        remaining = self._cooldown_deadline - now
        if remaining <= 0.25:
            self._cooldown_deadline = None
            self._cooldown_chip.set_visible(False)
            return
        self._cooldown_chip.set_text(f"NEWNYM cooldown {format_countdown(remaining)}")
        self._cooldown_chip.set_visible(True)

    def tick(self, now: float | None = None) -> None:
        """Refresh countdown-dependent widgets without waiting for engine events."""
        snap = self._snapshot
        view = self._view
        if snap is None or view is None:
            return
        current_now = time.time() if now is None else float(now)
        self._update_cooldown_chip(current_now)
        if view.state == "connected" and snap.get("current") is not None:
            interval = int(snap.get("interval_seconds") or 30)
            target = snap.get("next_rotation_at")
            remaining = (
                max(0.0, float(target) - current_now) if target is not None else float(interval)
            )
            fraction = countdown_fraction(remaining, interval)
            self._ring.set_ring(
                "countdown",
                fraction,
                format_countdown(remaining),
                "Until next change",
                view.tone,
            )
            self._next_value.set_text(format_countdown(remaining))
            self._next_caption.set_text(next_rotation_display(snap, current_now)[1])
            self._update_interval_hint("connected", interval, snap, current_now)

    # ------------------------------------------------------------------ diagnostics
    def _copy_clipboard(self, text: str) -> bool:
        display = Gdk.Display.get_default()
        if display is None:
            return False
        try:
            display.get_clipboard().set(text)
            return True
        except Exception:
            return False

    def _show_diagnostics(self, report: str, generated_at: float) -> None:
        dialog = Adw.Dialog()
        dialog.set_title("System diagnostics")
        dialog.set_content_width(720)
        dialog.set_content_height(580)
        self._diag_dialog = dialog

        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        box.set_margin_top(16)
        box.set_margin_bottom(16)
        box.set_margin_start(18)
        box.set_margin_end(18)

        stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(generated_at))
        caption = _label(
            f"Generated {stamp}. Nothing leaves this device unless you copy the report.",
            "small-note",
            wrap=True,
        )
        caption.set_hexpand(True)
        box.append(caption)

        frame = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        frame.add_css_class("inset-card")
        frame.set_vexpand(True)
        frame.set_hexpand(True)
        frame.set_margin_top(0)

        view = Gtk.TextView()
        view.add_css_class("diag-view")
        view.set_editable(False)
        view.set_cursor_visible(False)
        view.set_can_focus(False)
        view.set_monospace(True)
        view.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        view.set_left_margin(10)
        view.set_right_margin(10)
        view.set_top_margin(10)
        view.set_bottom_margin(10)
        buffer = view.get_buffer()
        buffer.set_text(report)
        buffer.place_cursor(buffer.get_start_iter())

        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroll.set_min_content_height(380)
        scroll.set_vexpand(True)
        scroll.set_hexpand(True)
        scroll.set_child(view)
        frame.append(scroll)
        box.append(frame)

        footer = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        footer.set_halign(Gtk.Align.END)
        copy_btn, copy_label, _ = _labeled_button(
            "Copy report", "edit-copy-symbolic", ("glass-button",)
        )

        def on_copy(_button: Gtk.Button) -> None:
            if self._copy_clipboard(report):
                copy_label.set_text("Copied")
                self._toast("Diagnostics report copied.", "success")
            else:
                self._toast("Could not access the clipboard.", "error")

        copy_btn.connect("clicked", on_copy)
        close_btn = Gtk.Button(label="Close")
        close_btn.add_css_class("primary-action")
        close_btn.connect("clicked", lambda _b: dialog.close())
        footer.append(copy_btn)
        footer.append(close_btn)
        box.append(footer)

        dialog.set_child(box)

        def _reset_scroll() -> bool:
            try:
                adj = scroll.get_vadjustment()
                adj.set_value(adj.get_lower())
            except Exception:
                pass
            return False

        GLib.idle_add(_reset_scroll)
        root = self.get_root()
        try:
            if root is not None:
                dialog.present(root)
            else:
                dialog.present(None)
        except Exception:
            pass
        GLib.timeout_add(80, _reset_scroll)

    # ------------------------------------------------------------------ narrow
    def set_narrow(self, narrow: bool) -> None:
        if narrow == self._narrow:
            return
        self._narrow = narrow
        if narrow:
            self.add_css_class("narrow")
            self._content.set_margin_top(14)
            self._content.set_margin_start(14)
            self._content.set_margin_end(14)
            self._content.set_margin_bottom(20)
        else:
            self.remove_css_class("narrow")
            self._content.set_margin_top(20)
            self._content.set_margin_start(24)
            self._content.set_margin_end(24)
            self._content.set_margin_bottom(26)

        # Reorder hero body: ring on top when narrow, on the right when wide.
        for child in (self._hero_left, self._ring):
            self._hero_body.remove(child)
        self._hero_body.set_orientation(
            Gtk.Orientation.VERTICAL if narrow else Gtk.Orientation.HORIZONTAL
        )
        self._hero_body.set_spacing(10 if narrow else 18)
        if narrow:
            self._hero_body.append(self._ring)
            self._hero_body.append(self._hero_left)
        else:
            self._hero_body.append(self._hero_left)
            self._hero_body.append(self._ring)
        self._ring.set_size(124 if narrow else 154)

        # Stats: 4 across on wide, 2×2 on narrow.
        for tile in self._stat_tiles:
            self._stats_grid.remove(tile)
        stat_cols = 2 if narrow else 4
        for index, tile in enumerate(self._stat_tiles):
            self._stats_grid.attach(tile, index % stat_cols, index // stat_cols, 1, 1)

        # Bottom cards: side by side on wide, stacked on narrow.
        for card in (self._prev_card, self._chrome_card):
            self._bottom_grid.remove(card)
        self._bottom_grid.attach(self._prev_card, 0, 0, 1, 1)
        if narrow:
            self._bottom_grid.attach(self._chrome_card, 0, 1, 1, 1)
        else:
            self._bottom_grid.attach(self._chrome_card, 1, 0, 1, 1)
