"""Gtk.Application subclass: lifecycle, single instance, background hold, actions."""

from __future__ import annotations

import logging
import time
from pathlib import Path
from typing import Any

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, GLib, Gtk  # noqa: E402

from . import APP_ID, APP_NAME  # noqa: E402
from .engine import RotatorEngine  # noqa: E402
from .paths import AppPaths  # noqa: E402
from .ui.style import install_styles  # noqa: E402
from .ui.window import MainWindow  # noqa: E402

LOG = logging.getLogger("ntd.app")


class RotatorApplication(Adw.Application):
    """Single-instance GTK application owning the engine and main window."""

    def __init__(self, paths: AppPaths, log_bus: Any) -> None:
        super().__init__(
            application_id=APP_ID,
            flags=Gio.ApplicationFlags.DEFAULT_FLAGS,
        )
        self.paths = paths
        self.log_bus = log_bus
        self._engine: RotatorEngine | None = None
        self._window: MainWindow | None = None
        self._holding = False
        self._quitting = False
        self._shutdown_done = False
        self._hidden_notified = False
        self._actions_ready = False
        self._assets_icons = Path(__file__).resolve().parent / "resources" / "icons"

    # ------------------------------------------------------------------ startup
    def do_startup(self) -> None:
        Adw.Application.do_startup(self)
        Adw.StyleManager.get_default().set_color_scheme(Adw.ColorScheme.FORCE_DARK)
        try:
            install_styles()
        except Exception:
            LOG.exception("Could not install application styles")

        Gtk.Window.set_default_icon_name(APP_ID)
        display = Gdk.Display.get_default()
        if display is not None:
            theme = Gtk.IconTheme.get_for_display(display)
            if self._assets_icons.is_dir():
                try:
                    theme.add_search_path(str(self._assets_icons))
                except Exception:
                    LOG.warning("Could not add application icon search path")

        self._register_actions()

    def _register_actions(self) -> None:
        if self._actions_ready:
            return
        actions = {
            "change-ip": self._action_change_ip,
            "launch-chrome": self._action_launch_chrome,
            "settings": self._action_settings,
            "show-overview": lambda: self._action_show_page("overview"),
            "show-history": lambda: self._action_show_page("history"),
            "show-logs": lambda: self._action_show_page("logs"),
            "run-diagnostics": self._action_run_diagnostics,
            "about": self._action_about,
            "quit": self._action_quit,
        }
        for name, callback in actions.items():
            action = Gio.SimpleAction.new(name, None)
            action.connect("activate", lambda _a, _p, cb=callback: cb())
            self.add_action(action)

        accels = {
            "app.change-ip": ["<Control>r"],
            "app.launch-chrome": ["<Control>l"],
            "app.settings": ["<Control>comma"],
            "app.show-overview": ["<Control>1"],
            "app.show-history": ["<Control>2"],
            "app.show-logs": ["<Control>3"],
            "app.quit": ["<Control>q"],
        }
        for action_name, keys in accels.items():
            try:
                self.set_accels_for_action(action_name, keys)
            except Exception:
                LOG.warning("Could not register accelerator for %s", action_name)
        self._actions_ready = True

    # ------------------------------------------------------------------ activate
    def do_activate(self) -> None:
        if self._quitting:
            return
        if self._window is None:
            self._engine = RotatorEngine(self.paths)
            self._window = MainWindow(
                application=self,
                engine=self._engine,
                log_bus=self.log_bus,
                paths=self.paths,
            )
        self._hidden_notified = False
        self._window.present()
        try:
            self._window.get_surface()  # noqa: B018 - ensure realized on Wayland
        except Exception:
            pass

    # ------------------------------------------------------------------ background
    def on_engine_snapshot(self, snapshot: dict[str, Any], active: bool) -> None:
        """Keep the process alive while protection runs; recover or quit when hidden."""
        if self._quitting:
            return
        if active:
            if not self._holding:
                self.hold()
                self._holding = True
            return
        if self._holding:
            self._holding = False
            self.release()
        window = self._window
        if window is None or not self._hidden_notified:
            return
        try:
            if window.get_visible():
                return
        except Exception:
            return
        state = str(snapshot.get("state") or "stopped")
        if state == "error":
            # A failure while hidden must be visible: bring the window back
            # (with its recovery tools) instead of silently quitting.
            self._hidden_notified = False
            window.present()
            settings = snapshot.get("settings") if isinstance(snapshot.get("settings"), dict) else {}
            if bool(settings.get("notifications", True)):
                error = str(snapshot.get("error") or "Tor connection failed.")
                self.send_desktop_notification(
                    "NTD IP Rotator needs attention",
                    f"Protection stopped: {error}",
                )
            return
        if state == "stopped":
            LOG.info("Protection is no longer active; closing background instance.")
            self.request_quit()

    def handle_window_close(self, window: MainWindow) -> bool:
        """Return True to keep the window (hidden in background), False to close."""
        if self._quitting:
            return False
        snapshot = window.snapshot or {}
        state = str(snapshot.get("state") or "stopped")
        settings = snapshot.get("settings") if isinstance(snapshot.get("settings"), dict) else {}
        active = state in ("starting", "connected", "rotating")
        background = bool(settings.get("background_on_close", True))
        if active and background:
            window.set_visible(False)
            if not self._hidden_notified:
                self._hidden_notified = True
                LOG.info("Window hidden; rotation continues in the background.")
                if bool(settings.get("notifications", True)):
                    self.send_desktop_notification(
                        f"{APP_NAME} is still running",
                        "Automatic rotation continues in the background. Reopen the app "
                        "from the dock or app menu to manage protection.",
                    )
            return True

        # Really close: release the hold, let the window close, then quit cleanly.
        self._quitting = True
        self._release_hold()
        window.allow_close()
        GLib.idle_add(self._finish_quit_idle)
        return False

    def _finish_quit_idle(self) -> bool:
        self.quit()
        return False

    def _release_hold(self) -> None:
        if self._holding:
            self._holding = False
            try:
                self.release()
            except Exception:
                pass

    def request_quit(self) -> None:
        """Quit from a menu action, shortcut or signal."""
        if self._quitting:
            return
        self._quitting = True
        self._release_hold()
        window = self._window
        if window is not None:
            try:
                window.allow_close()
                window.close()
            except Exception:
                LOG.exception("Could not close the main window")
        GLib.idle_add(self._finish_quit_idle)

    # ------------------------------------------------------------------ actions
    def _action_change_ip(self) -> None:
        if self._engine is not None:
            self._engine.request_rotation("manual")

    def _action_launch_chrome(self) -> None:
        if self._engine is not None:
            self._engine.launch_chrome()

    def _action_settings(self) -> None:
        if self._window is not None:
            self._window.open_settings()

    def _action_show_page(self, name: str) -> None:
        if self._window is not None:
            self._window.present()
            self._window.show_page(name)

    def _action_run_diagnostics(self) -> None:
        if self._window is not None:
            self._window.present()
            self._window.run_diagnostics()

    def _action_about(self) -> None:
        if self._window is not None:
            self._window.show_about()

    def _action_quit(self) -> None:
        self.request_quit()

    # ------------------------------------------------------------------ notify
    def send_desktop_notification(self, title: str, body: str) -> None:
        if self._quitting:
            return
        try:
            notification = Gio.Notification.new(title)
            notification.set_body(body)
            try:
                notification.set_icon(Gio.ThemedIcon.new(APP_ID))
            except Exception:
                pass
            self.send_notification(f"ntd-{time.time_ns()}", notification)
        except Exception:
            LOG.warning("Desktop notification could not be sent", exc_info=True)

    # ------------------------------------------------------------------ shutdown
    def do_shutdown(self) -> None:
        if self._shutdown_done:
            return
        self._shutdown_done = True
        self._quitting = True
        window = self._window
        if window is not None:
            try:
                window.cleanup()
            except Exception:
                LOG.exception("Window cleanup failed")
        engine = self._engine
        if engine is not None:
            try:
                engine.shutdown()
            except Exception:
                LOG.exception("Engine shutdown failed")
        self._release_hold()
        try:
            Adw.Application.do_shutdown(self)
        except Exception:
            pass
