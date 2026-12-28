"""Live logs page backed by the application LogBus."""

from __future__ import annotations

from typing import Callable

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, GLib, Gtk, Pango  # noqa: E402

from ..logging_setup import LogBus, LogLine  # noqa: E402
from .formatting import log_line_parts  # noqa: E402

MAX_VISIBLE_LINES = 800

LEVEL_COLORS = {
    "DEBUG": "#9ca3af",
    "INFO": "#c4b5fd",
    "WARNING": "#fbbf24",
    "ERROR": "#fb7185",
    "CRITICAL": "#f43f5e",
}


class LogsPage(Gtk.Box):
    """Monospace, colour-coded live log view with copy and clear actions."""

    def __init__(
        self,
        log_bus: LogBus,
        show_toast: Callable[[str, str], None],
    ) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL)
        self.set_hexpand(True)
        self.set_vexpand(True)
        self.log_bus = log_bus
        self._toast_cb = show_toast
        self._narrow = False
        self._build_ui()
        self._load_initial()
        self.log_bus.add_listener(self._on_log_line)

    def _toast(self, message: str, kind: str = "info") -> None:
        try:
            self._toast_cb(message, kind)
        except Exception:
            pass

    # ------------------------------------------------------------------ build
    def _build_ui(self) -> None:
        clamp = Adw.Clamp()
        clamp.set_maximum_size(1040)
        clamp.set_tightening_threshold(860)
        clamp.set_hexpand(True)
        clamp.set_vexpand(True)

        self._content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        self._content.set_hexpand(True)
        self._content.set_vexpand(True)
        self._content.set_margin_top(20)
        self._content.set_margin_bottom(26)
        self._content.set_margin_start(24)
        self._content.set_margin_end(24)

        header = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        title_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
        title_box.set_hexpand(True)
        title_box.append(Gtk.Label(label="ACTIVITY", xalign=0.0, css_classes=["eyebrow"]))
        title_box.append(Gtk.Label(label="Live logs", xalign=0.0, css_classes=["page-title"]))
        subtitle = Gtk.Label(
            label="Rotator engine, Tor control and Chrome helper activity as it happens.",
            xalign=0.0,
            css_classes=["page-subtitle"],
        )
        subtitle.set_wrap(True)
        title_box.append(subtitle)
        header.append(title_box)

        actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        actions.set_valign(Gtk.Align.CENTER)

        live = Gtk.Label(label="● Live")
        live.add_css_class("chip")
        live.add_css_class("ok")
        live.set_valign(Gtk.Align.CENTER)
        live.set_tooltip_text("New log lines appear here as they are written")
        actions.append(live)

        self._copy_btn = Gtk.Button()
        self._copy_btn.add_css_class("ghost-button")
        self._copy_btn.set_tooltip_text("Copy the visible log lines to the clipboard")
        copy_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        copy_icon = Gtk.Image.new_from_icon_name("edit-copy-symbolic")
        copy_icon.set_pixel_size(14)
        copy_box.append(copy_icon)
        copy_box.append(Gtk.Label(label="Copy"))
        self._copy_btn.set_child(copy_box)
        self._copy_btn.connect("clicked", self._on_copy_clicked)
        actions.append(self._copy_btn)

        self._clear_btn = Gtk.Button()
        self._clear_btn.add_css_class("ghost-button")
        self._clear_btn.add_css_class("danger")
        self._clear_btn.set_tooltip_text("Clear the visible log view")
        clear_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        clear_icon = Gtk.Image.new_from_icon_name("edit-clear-all-symbolic")
        clear_icon.set_pixel_size(14)
        clear_box.append(clear_icon)
        clear_box.append(Gtk.Label(label="Clear"))
        self._clear_btn.set_child(clear_box)
        self._clear_btn.connect("clicked", self._on_clear_clicked)
        actions.append(self._clear_btn)

        header.append(actions)
        self._content.append(header)

        self._card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        self._card.add_css_class("glass-card")
        self._card.add_css_class("log-card")
        self._card.set_hexpand(True)
        self._card.set_vexpand(True)

        self._view = Gtk.TextView()
        self._view.add_css_class("log-view")
        self._view.set_editable(False)
        self._view.set_cursor_visible(False)
        self._view.set_monospace(True)
        self._view.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        self._view.set_left_margin(10)
        self._view.set_right_margin(10)
        self._view.set_top_margin(8)
        self._view.set_bottom_margin(8)
        self._view.set_pixels_above_lines(2)
        self._view.set_pixels_below_lines(2)
        self._view.set_focus_on_click(False)

        self._buffer = self._view.get_buffer()
        self._buffer.create_tag("time", foreground="#7f7998")
        self._buffer.create_tag("logger", foreground="#93a0c4")
        self._buffer.create_tag("message", foreground="#ebe8fa")
        for level, color in LEVEL_COLORS.items():
            self._buffer.create_tag(f"level-{level}", foreground=color, weight=Pango.Weight.BOLD)
        self._end_mark = self._buffer.create_mark(
            "log-end", self._buffer.get_end_iter(), False
        )

        self._scroll = Gtk.ScrolledWindow()
        self._scroll.add_css_class("log-scroll")
        self._scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        self._scroll.set_hexpand(True)
        self._scroll.set_vexpand(True)
        self._scroll.set_min_content_height(360)
        self._scroll.set_child(self._view)
        self._card.append(self._scroll)

        self._content.append(self._card)
        clamp.set_child(self._content)
        self.append(clamp)

    # ------------------------------------------------------------------ logging
    def _load_initial(self) -> None:
        try:
            lines = self.log_bus.snapshot()
        except Exception:
            lines = []
        for line in lines[-MAX_VISIBLE_LINES:]:
            self._insert_line(line)
        GLib.idle_add(self._scroll_to_end_force)

    def _on_log_line(self, line: LogLine) -> None:
        # Called from worker threads: hand off to the GTK main loop.
        GLib.idle_add(self._append_from_idle, line)

    def _append_from_idle(self, line: LogLine) -> bool:
        self._append_line(line)
        return False

    def _append_line(self, line: LogLine) -> None:
        at_bottom = self._is_at_bottom()
        self._insert_line(line)
        if at_bottom:
            GLib.idle_add(self._scroll_to_end_force)

    def _insert_line(self, line: LogLine) -> None:
        try:
            clock, level, short, message = log_line_parts(
                line.created, line.level, line.name, line.message
            )
        except Exception:
            return
        level = str(level or "INFO").upper()
        tag = f"level-{level}" if level in LEVEL_COLORS else "level-INFO"
        try:
            buf = self._buffer
            buf.insert_with_tags_by_name(buf.get_end_iter(), f"{clock}  ", "time")
            buf.insert_with_tags_by_name(buf.get_end_iter(), f"{level:<7}", tag)
            buf.insert_with_tags_by_name(buf.get_end_iter(), f"  {short}: ", "logger")
            buf.insert_with_tags_by_name(buf.get_end_iter(), f"{message}\n", "message")
            self._trim_buffer()
        except Exception:
            pass

    def _trim_buffer(self) -> None:
        buf = self._buffer
        # A buffer with N newline-terminated lines reports N+1 lines.
        if buf.get_line_count() > MAX_VISIBLE_LINES + 1:
            remove_lines = buf.get_line_count() - (MAX_VISIBLE_LINES + 1)
            start = buf.get_start_iter()
            found, end = buf.get_iter_at_line(remove_lines)
            if found:
                buf.delete(start, end)

    def _is_at_bottom(self) -> bool:
        try:
            adj = self._scroll.get_vadjustment()
            upper = adj.get_upper()
            if upper <= adj.get_page_size():
                return True
            return adj.get_value() >= upper - adj.get_page_size() - 28
        except Exception:
            return True

    def _scroll_to_end_force(self) -> bool:
        self._scroll_to_end()
        return False

    def _scroll_to_end(self) -> None:
        try:
            self._view.scroll_to_mark(self._end_mark, 0.0, False, 0.0, 0.0)
        except Exception:
            pass

    # ------------------------------------------------------------------ actions
    def _on_copy_clicked(self, _button: Gtk.Button) -> None:
        try:
            text = self._buffer.get_text(
                self._buffer.get_start_iter(), self._buffer.get_end_iter(), False
            )
        except Exception:
            text = ""
        if not text.strip():
            self._toast("There are no logs to copy yet.", "info")
            return
        display = Gdk.Display.get_default()
        if display is None:
            self._toast("Clipboard is unavailable.", "error")
            return
        try:
            display.get_clipboard().set(text)
            self._toast("Logs copied to the clipboard.", "success")
        except Exception as exc:
            self._toast(f"Could not copy logs: {exc}", "error")

    def _on_clear_clicked(self, _button: Gtk.Button) -> None:
        try:
            self._buffer.set_text("")
            self.log_bus.clear()
            self._toast("Log view cleared.", "info")
        except Exception:
            pass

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
            self._content.set_margin_bottom(18)
        else:
            self.remove_css_class("narrow")
            self._content.set_margin_top(20)
            self._content.set_margin_start(24)
            self._content.set_margin_end(24)
            self._content.set_margin_bottom(26)
