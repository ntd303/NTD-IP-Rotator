"""Main application window for NTD IP Rotator."""

from __future__ import annotations

import logging
import threading
import time
from pathlib import Path
from typing import Any

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gio, GLib, Gtk  # noqa: E402

from .. import APP_ID, APP_NAME, APP_SUMMARY, __version__  # noqa: E402
from .history import HistoryPage  # noqa: E402
from .logs import LogsPage  # noqa: E402
from .overview import OverviewPage  # noqa: E402
from .settings_dialog import SettingsDialog  # noqa: E402

LOG = logging.getLogger("ntd.ui.window")

BREAKPOINT_CONDITION = "max-width: 760px"
TICK_MS = 250
CHROME_REFRESH_TICKS = 12  # every ~3 seconds


class MainWindow(Adw.ApplicationWindow):
    """Header bar + Overview/History/Logs stack wrapped in a toast overlay."""

    def __init__(
        self,
        application: Adw.Application,
        engine: Any,
        log_bus: Any,
        paths: Any,
    ) -> None:
        super().__init__(application=application)
        self.app = application
        self.engine = engine
        self.log_bus = log_bus
        self.paths = paths

        self._alive = True
        self._narrow = False
        self._settings_dialog: SettingsDialog | None = None
        self._about_dialog: Adw.AboutDialog | None = None
        self._allow_close = False
        self.snapshot: dict[str, Any] | None = None
        self._pending_lock = threading.Lock()
        self._pending_snapshot: dict[str, Any] | None = None
        self._snapshot_scheduled = False
        self._tick_count = 0
        self._tick_id: int | None = None

        self.set_title(APP_NAME)
        self.set_default_size(1120, 700)
        self.set_size_request(600, 500)

        self._build_ui()
        self.engine.add_listener(self._on_engine_event)

        self.connect("close-request", self._on_close_request)
        self.connect("destroy", self._on_destroy)

        # Initial state and timers.
        self._apply_snapshot(self.engine.snapshot())
        self._tick_id = GLib.timeout_add(TICK_MS, self._on_tick)

    # ------------------------------------------------------------------ build
    def _build_ui(self) -> None:
        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        root.add_css_class("app-backdrop")
        root.set_hexpand(True)
        root.set_vexpand(True)

        self._toast_overlay = Adw.ToastOverlay()
        self._toast_overlay.set_hexpand(True)
        self._toast_overlay.set_vexpand(True)

        self._toolbar = Adw.ToolbarView()
        self._toolbar.set_top_bar_style(Adw.ToolbarStyle.FLAT)
        self._toolbar.set_bottom_bar_style(Adw.ToolbarStyle.FLAT)
        self._toolbar.set_hexpand(True)
        self._toolbar.set_vexpand(True)

        header = Adw.HeaderBar()
        header.add_css_class("ntd-header")

        self._brand = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self._brand.set_valign(Gtk.Align.CENTER)
        brand_icon = Gtk.Image.new_from_icon_name(APP_ID)
        brand_icon.set_pixel_size(22)
        brand_label = Gtk.Label(label=APP_NAME)
        brand_label.add_css_class("brand-title")
        self._brand.append(brand_icon)
        self._brand.append(brand_label)
        header.pack_start(self._brand)

        # Stack for the title widget: page switcher when wide, title when narrow.
        self._title_stack = Gtk.Stack()
        self._title_stack.set_hhomogeneous(False)
        self._title_stack.set_vhomogeneous(False)
        self._title_stack.set_interpolate_size(False)

        self._view_switcher = Adw.ViewSwitcher()
        self._view_switcher.set_policy(Adw.ViewSwitcherPolicy.WIDE)
        self._narrow_title = Gtk.Label(label=APP_NAME)
        self._narrow_title.add_css_class("brand-title")
        self._narrow_title.set_visible(False)
        self._title_stack.add_named(self._view_switcher, "switcher")
        self._title_stack.add_named(self._narrow_title, "title")
        header.set_title_widget(self._title_stack)

        menu = Gio.Menu()
        section1 = Gio.Menu()
        section1.append("Run diagnostics", "app.run-diagnostics")
        section1.append("About NTD IP Rotator", "app.about")
        menu.append_section(None, section1)
        section2 = Gio.Menu()
        section2.append("Quit", "app.quit")
        menu.append_section(None, section2)
        menu_btn = Gtk.MenuButton()
        menu_btn.set_icon_name("open-menu-symbolic")
        menu_btn.set_tooltip_text("Main menu")
        menu_btn.set_menu_model(menu)
        menu_btn.add_css_class("header-btn")
        menu_btn.set_valign(Gtk.Align.CENTER)
        header.pack_end(menu_btn)

        settings_btn = Gtk.Button()
        settings_btn.set_icon_name("preferences-system-symbolic")
        settings_btn.set_tooltip_text("Settings (Ctrl+,)")
        settings_btn.set_action_name("app.settings")
        settings_btn.add_css_class("header-btn")
        settings_btn.set_valign(Gtk.Align.CENTER)
        header.pack_end(settings_btn)

        self._toolbar.add_top_bar(header)

        # Pages.
        self._stack = Adw.ViewStack()
        self._stack.set_hexpand(True)
        self._stack.set_vexpand(True)

        self.overview = OverviewPage(self.engine, self.show_toast)
        self.history = HistoryPage(self.engine, self.show_toast)
        self.logs = LogsPage(self.log_bus, self.show_toast)

        self._stack.add_titled_with_icon(
            self.overview, "overview", "Overview", "network-transmit-receive-symbolic"
        )
        self._stack.add_titled_with_icon(
            self.history, "history", "History", "view-list-symbolic"
        )
        self._stack.add_titled_with_icon(
            self.logs, "logs", "Logs", "emblem-system-symbolic"
        )
        self._view_switcher.set_stack(self._stack)
        self._toolbar.set_content(self._stack)

        self._bottom_bar = Adw.ViewSwitcherBar()
        self._bottom_bar.set_stack(self._stack)
        self._bottom_bar.set_reveal(False)
        self._toolbar.add_bottom_bar(self._bottom_bar)

        self._toast_overlay.set_child(self._toolbar)
        root.append(self._toast_overlay)
        self.set_content(root)

        self._install_breakpoint()

    def _install_breakpoint(self) -> None:
        try:
            condition = Adw.BreakpointCondition.parse(BREAKPOINT_CONDITION)
            if condition is None:
                return
            breakpoint = Adw.Breakpoint.new(condition)
            breakpoint.add_setter(self._bottom_bar, "reveal", True)
            breakpoint.connect("apply", self._on_breakpoint_apply)
            breakpoint.connect("unapply", self._on_breakpoint_unapply)
            self.add_breakpoint(breakpoint)
            self._breakpoint = breakpoint
        except Exception:
            LOG.exception("Could not install responsive breakpoint")
            self._breakpoint = None

    # ------------------------------------------------------------------ responsive
    def _on_breakpoint_apply(self, *_args: Any) -> None:
        self._set_narrow(True)

    def _on_breakpoint_unapply(self, *_args: Any) -> None:
        self._set_narrow(False)

    def _set_narrow(self, narrow: bool) -> None:
        if narrow == self._narrow:
            return
        self._narrow = narrow
        self._view_switcher.set_visible(not narrow)
        self._narrow_title.set_visible(narrow)
        self._brand.set_visible(not narrow)
        self._bottom_bar.set_reveal(narrow)
        try:
            self._title_stack.set_visible_child_name("title" if narrow else "switcher")
        except Exception:
            pass
        self.overview.set_narrow(narrow)
        self.history.set_narrow(narrow)
        self.logs.set_narrow(narrow)

    @property
    def is_narrow(self) -> bool:
        return self._narrow

    # ------------------------------------------------------------------ events
    def _on_engine_event(self, event: str, payload: Any) -> None:
        """Listener called from worker threads; marshal onto the GTK main loop."""
        if not self._alive:
            return
        if event == "update":
            if isinstance(payload, dict):
                self._schedule_snapshot(payload)
        elif event == "toast":
            if isinstance(payload, dict):
                message = str(payload.get("message") or "")
                kind = str(payload.get("kind") or "info")
                GLib.idle_add(self._toast_idle, message, kind)
        elif event == "notify":
            if isinstance(payload, dict):
                title = str(payload.get("title") or APP_NAME)
                body = str(payload.get("body") or "")
                GLib.idle_add(self._notify_idle, title, body)

    def _schedule_snapshot(self, snapshot: dict[str, Any]) -> None:
        with self._pending_lock:
            self._pending_snapshot = snapshot
            if self._snapshot_scheduled:
                return
            self._snapshot_scheduled = True
        GLib.idle_add(self._drain_snapshot)

    def _drain_snapshot(self) -> bool:
        with self._pending_lock:
            payload = self._pending_snapshot
            self._pending_snapshot = None
            self._snapshot_scheduled = False
        if payload is not None and self._alive:
            self._apply_snapshot(payload)
        return False

    def _notify_idle(self, title: str, body: str) -> bool:
        if not self._alive:
            return False
        snapshot = self.snapshot or {}
        settings = snapshot.get("settings") if isinstance(snapshot.get("settings"), dict) else {}
        if not bool(settings.get("notifications", True)):
            return False
        try:
            visible = bool(self.get_visible())
            focused = visible and bool(self.is_active())
        except Exception:
            focused = False
        if focused:
            # The in-app toast is enough while the user is looking at the window.
            return False
        try:
            self.app.send_desktop_notification(title, body)
        except Exception:
            LOG.exception("Could not send desktop notification")
        return False

    def _toast_idle(self, message: str, kind: str) -> bool:
        if self._alive:
            self._show_toast_now(message, kind)
        return False

    def _show_toast_now(self, message: str, kind: str = "info") -> None:
        if not message:
            return
        toast = Adw.Toast.new(message)
        toast.set_timeout(6 if kind in ("error", "warning") else 4)
        if kind in ("error", "warning"):
            toast.set_priority(Adw.ToastPriority.HIGH)
        elif kind == "success":
            toast.set_priority(Adw.ToastPriority.NORMAL)
        self._toast_overlay.add_toast(toast)

    def show_toast(self, message: str, kind: str = "info") -> None:
        """Thread-safe toast entry point used by pages and helpers."""
        GLib.idle_add(self._toast_idle, str(message), str(kind or "info"))

    # ------------------------------------------------------------------ state
    def _apply_snapshot(self, snapshot: dict[str, Any]) -> None:
        if not self._alive:
            return
        self.snapshot = snapshot
        self.overview.apply_snapshot(snapshot)
        self.history.apply_snapshot(snapshot)
        if self._settings_dialog is not None:
            self._settings_dialog.apply_snapshot(snapshot)

        state = str(snapshot.get("state") or "stopped")
        pill = {
            "connected": "Protected",
            "starting": "Connecting",
            "rotating": "Rotating",
            "stopping": "Stopping",
            "error": "Error",
        }.get(state, "Stopped")
        self.set_title(f"{APP_NAME} — {pill}")

        # Keep the process alive in the background while protection is active.
        active = state in ("starting", "connected", "rotating")
        try:
            self.app.on_engine_snapshot(snapshot, active=active)
        except Exception:
            LOG.exception("Engine snapshot hook failed")

    def _on_tick(self) -> bool:
        if not self._alive:
            self._tick_id = None
            return False
        now = time.time()
        try:
            self.overview.tick(now)
        except Exception:
            LOG.exception("Overview tick failed")
        self._tick_count += 1
        if self._tick_count % CHROME_REFRESH_TICKS == 0:
            try:
                self.engine.refresh_chrome_status()
            except Exception:
                LOG.exception("Chrome status refresh failed")
        return True

    # ------------------------------------------------------------------ closing
    def _on_close_request(self, *_args: Any) -> bool:
        if self._allow_close:
            return False
        try:
            return bool(self.app.handle_window_close(self))
        except Exception:
            LOG.exception("Close handling failed")
            return False

    def allow_close(self) -> None:
        self._allow_close = True

    def _on_destroy(self, *_args: Any) -> None:
        self.cleanup()

    def cleanup(self) -> None:
        if not self._alive:
            return
        self._alive = False
        if self._tick_id is not None:
            try:
                GLib.source_remove(self._tick_id)
            except Exception:
                pass
            self._tick_id = None
        try:
            self.engine.remove_listener(self._on_engine_event)
        except Exception:
            pass
        if self._settings_dialog is not None:
            try:
                self._settings_dialog.close_dialog()
            except Exception:
                pass

    # ------------------------------------------------------------------ UI actions
    def show_page(self, name: str) -> None:
        try:
            self._stack.set_visible_child_name(name)
        except Exception:
            pass

    def current_page(self) -> str:
        try:
            return str(self._stack.get_visible_child_name() or "overview")
        except Exception:
            return "overview"

    def open_settings(self) -> None:
        if self._settings_dialog is not None:
            try:
                self._settings_dialog.present(self)
                return
            except Exception:
                self._settings_dialog = None
        dialog = SettingsDialog(self.engine, self.paths, self.show_toast)
        self._settings_dialog = dialog
        try:
            dialog.connect("closed", self._on_settings_closed)
        except Exception:
            pass
        dialog.present(self)

    def _on_settings_closed(self, *_args: Any) -> None:
        if self._settings_dialog is not None:
            try:
                self._settings_dialog.close_dialog()
            except Exception:
                pass
        self._settings_dialog = None

    def run_diagnostics(self) -> None:
        self.show_page("overview")
        self.overview.run_diagnostics()

    def show_about(self) -> None:
        try:
            dialog = Adw.AboutDialog(
                application_name=APP_NAME,
                application_icon=APP_ID,
                developer_name="NTD",
                version=__version__,
                comments=APP_SUMMARY,
            )
            self._about_dialog = dialog
            dialog.present(self)
        except Exception:
            LOG.exception("Could not show the About dialog")
