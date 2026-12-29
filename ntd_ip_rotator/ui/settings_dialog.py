"""Settings dialog (Adw.PreferencesDialog)."""

from __future__ import annotations

from typing import Any, Callable

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, GLib, Gtk  # noqa: E402

from .. import __version__  # noqa: E402
from ..settings import (  # noqa: E402
    INTERVAL_PRESETS,
    MAX_INTERVAL,
    MIN_INTERVAL,
    AppSettings,
)
from .formatting import preset_index_for, provider_disclosure_text  # noqa: E402

CUSTOM_INDEX = len(INTERVAL_PRESETS)

COMBO_LABELS = [
    "Every 10 seconds",
    "Every 30 seconds (default)",
    "Every minute",
    "Every 2 minutes",
    "Every 5 minutes",
    "Custom interval…",
]


def _info_row(title: str, subtitle: str, icon_name: str | None = None) -> Adw.ActionRow:
    row = Adw.ActionRow()
    row.set_title(title)
    row.set_subtitle(subtitle)
    row.set_activatable(False)
    if icon_name:
        try:
            image = Gtk.Image.new_from_icon_name(icon_name)
            image.set_pixel_size(16)
            image.set_valign(Gtk.Align.CENTER)
            row.add_prefix(image)
        except Exception:
            pass
    return row


class SettingsDialog(Adw.PreferencesDialog):
    """Live-applying application preferences."""

    def __init__(
        self,
        engine: Any,
        paths: Any,
        show_toast: Callable[[str, str], None],
    ) -> None:
        super().__init__()
        self.engine = engine
        self.paths = paths
        self._toast_cb = show_toast
        self._syncing = False
        self._spin_debounce_id: int | None = None
        self._built = False

        self.set_title("Settings")
        try:
            self.set_content_width(640)
            self.set_content_height(640)
        except Exception:
            pass

        snapshot = engine.snapshot()
        settings = AppSettings.from_dict(snapshot.get("settings") or {})
        self._initial_interval = int(snapshot.get("interval_seconds") or settings.interval_seconds)
        self._spin_row: Adw.SpinRow | None = None
        self._combo: Adw.ComboRow | None = None

        self._build_rotation_page(self._initial_interval)
        self._build_browser_page(settings, snapshot)
        self._build_application_page(settings)
        self._built = True
        self.apply_snapshot(snapshot)
        try:
            self.connect("closed", lambda *_: self.close_dialog())
        except Exception:
            pass

    # ------------------------------------------------------------------ helpers
    def _toast(self, message: str, kind: str = "info") -> None:
        try:
            self._toast_cb(message, kind)
        except Exception:
            pass

    def _build_rotation_page(self, interval: int) -> None:
        page = Adw.PreferencesPage()
        page.set_title("Rotation")
        _set_icon(page, "view-refresh-symbolic")

        network = Adw.PreferencesGroup()
        network.set_title("Network backend")
        self._backend_combo = Adw.ComboRow()
        self._backend_combo.set_title("Protection backend")
        self._backend_combo.set_subtitle("Change only while protection is stopped.")
        self._backend_combo.set_model(Gtk.StringList.new([
            "Tor (default)", "RiseupVPN (explicit opt-in)",
        ]))
        self._backend_combo.connect("notify::selected", self._on_backend_changed)
        network.add(self._backend_combo)
        self._disclosure_row = _info_row(
            "RiseupVPN provider and privacy", provider_disclosure_text(),
            "dialog-information-symbolic",
        )
        network.add(self._disclosure_row)
        page.add(network)

        group = Adw.PreferencesGroup()
        group.set_title("Automatic rotation")

        combo = Adw.ComboRow()
        combo.set_title("Rotation interval")
        combo.set_subtitle("How often Tor is asked for a fresh circuit while protection is running.")
        combo.set_model(Gtk.StringList.new(COMBO_LABELS))
        preset_idx = preset_index_for(interval)
        combo.set_selected(preset_idx if preset_idx is not None else CUSTOM_INDEX)
        combo.connect("notify::selected", self._on_combo_changed)
        self._combo = combo
        group.add(combo)

        spin = Adw.SpinRow.new(
            Gtk.Adjustment(
                value=float(interval if preset_idx is None else 45),
                lower=float(MIN_INTERVAL),
                upper=float(MAX_INTERVAL),
                step_increment=5,
                page_increment=30,
                page_size=0,
            ),
            5,
            0,
        )
        spin.set_title("Custom interval")
        spin.set_subtitle(
            f"Seconds between identity changes ({MIN_INTERVAL}–{MAX_INTERVAL}). "
            "Changes apply immediately and reschedule the next rotation."
        )
        spin.set_sensitive(preset_idx is None)
        spin.connect("notify::value", self._on_spin_value_changed)
        self._spin_row = spin
        group.add(spin)

        self._counter_row = _info_row(
            "Requests vs. verified changes",
            "Tor may reuse the same exit after NEWNYM. An identity request is counted "
            "as soon as Tor accepts it; a verified change is counted only after a different "
            "public exit IP is confirmed. Changing the interval reschedules the next rotation.",
        )
        group.add(self._counter_row)
        page.add(group)
        self.add(page)

    def _build_browser_page(self, settings: AppSettings, snapshot: dict[str, Any]) -> None:
        page = Adw.PreferencesPage()
        page.set_title("Chrome")
        _set_icon(page, "web-browser-symbolic")

        chrome_group = Adw.PreferencesGroup()
        chrome_group.set_title("Isolated Chrome session")

        self._url_row = Adw.EntryRow()
        self._url_row.set_title("Chrome start page")
        self._url_row.set_text(settings.launch_url)
        self._url_row.set_show_apply_button(True)
        self._url_row.connect("apply", self._on_url_apply)
        try:
            self._url_row.set_tooltip_text("Must start with http:// or https://")
        except Exception:
            pass
        chrome_group.add(self._url_row)

        chrome = snapshot.get("chrome") if isinstance(snapshot.get("chrome"), dict) else {}
        detected = str(chrome.get("name") or "Google Chrome")
        version = str(chrome.get("version") or "").strip()
        if chrome.get("available"):
            found = f"Detected: {detected} {version}".strip()
        else:
            found = "Not detected — install Google Chrome or Chromium to enable the launch button."
        chrome_group.add(
            _info_row("Detected browser", found, "web-browser-symbolic")
        )
        self._proxy_row = _info_row(
            "SOCKS5 proxy",
            "127.0.0.1:9050 · remote DNS resolved through Tor · QUIC, background "
            "networking and non-proxied UDP disabled · WebRTC restricted to the proxy.",
            "network-transmit-receive-symbolic",
        )
        chrome_group.add(self._proxy_row)
        chrome_group.add(
            _info_row(
                "Isolated profile",
                f"{self.paths.chrome_profile_dir} — your normal Chrome profile is never read "
                "or modified, and system proxy settings are untouched.",
                "security-high-symbolic",
            )
        )
        self._sessions_row = _info_row(
            "Existing browser sessions",
            "Stopping protection does not close the isolated Chrome window. Pages already "
            "open may keep old sockets or fail until Chrome is restarted for a fresh circuit.",
            "dialog-information-symbolic",
        )
        chrome_group.add(self._sessions_row)
        page.add(chrome_group)
        self.add(page)

    def _build_application_page(self, settings: AppSettings) -> None:
        page = Adw.PreferencesPage()
        page.set_title("Application")
        _set_icon(page, "emblem-system-symbolic")

        behaviour = Adw.PreferencesGroup()
        behaviour.set_title("Behaviour")

        self._notifications_row = Adw.SwitchRow()
        self._notifications_row.set_title("Desktop notifications")
        self._notifications_row.set_subtitle(
            "Notify when Tor fails or when protection starts in the background."
        )
        self._notifications_row.set_active(settings.notifications)
        self._notifications_row.connect(
            "notify::active", self._on_switch_changed, "notifications"
        )
        behaviour.add(self._notifications_row)

        self._background_row = Adw.SwitchRow()
        self._background_row.set_title("Keep rotating in the background")
        self._background_row.set_subtitle(
            "When protection is active, closing the window hides it and rotation continues. "
            "Reopen from the app menu or dock; quit from the menu to stop Tor."
        )
        self._background_row.set_active(settings.background_on_close)
        self._background_row.connect(
            "notify::active", self._on_switch_changed, "background_on_close"
        )
        behaviour.add(self._background_row)
        page.add(behaviour)

        storage = Adw.PreferencesGroup()
        storage.set_title("User-local storage")
        storage.add(_info_row("Configuration", str(self.paths.config_dir), None))
        storage.add(_info_row("Data and history", str(self.paths.data_dir), None))
        storage.add(_info_row("Logs", str(self.paths.logs_dir), None))
        self._network_storage_row = _info_row(
            "Tor (user mode)",
            "SOCKS 127.0.0.1:9050 · Control 127.0.0.1:9051 · cookie authentication",
        )
        storage.add(self._network_storage_row)
        storage.add(
            _info_row(
                "Uninstall behaviour",
                "Uninstalling keeps your settings and history unless you run uninstall.sh "
                "with --purge. System Tor files are never modified.",
                None,
            )
        )
        page.add(storage)

        about = Adw.PreferencesGroup()
        about.set_title("About")
        about.add(
            _info_row(
                "NTD IP Rotator",
                f"Version {__version__} · GTK4 + Libadwaita · no Electron, no paid APIs, no external proxies.",
                None,
            )
        )
        page.add(about)
        self.add(page)

    def _on_backend_changed(self, combo: Adw.ComboRow, _pspec: Any) -> None:
        if self._syncing or not self._built:
            return
        selected = int(combo.get_selected())
        if selected not in (0, 1):
            return
        backend = "vpn" if selected == 1 else "tor"
        try:
            self.engine.set_backend(backend)
        except Exception as exc:
            self._toast(str(exc), "error")
        self.apply_snapshot(self.engine.snapshot())

    def apply_snapshot(self, snapshot: dict[str, Any]) -> None:
        """Keep backend controls and disclosures aligned with the active session."""
        via_vpn = (snapshot.get("backend")
                   or (snapshot.get("settings") or {}).get("backend")) == "vpn"
        self._syncing = True
        try:
            self._backend_combo.set_selected(1 if via_vpn else 0)
            self._backend_combo.set_sensitive(
                snapshot.get("state", "stopped") in ("stopped", "error")
            )
        finally:
            self._syncing = False
        self._combo.set_subtitle(
            "How often RiseupVPN switches gateway; each switch interrupts active connections."
            if via_vpn else
            "How often Tor is asked for a fresh circuit while protection is running."
        )
        self._counter_row.set_subtitle(
            "A VPN request is counted when a gateway switch succeeds. A verified change "
            "requires a different public exit IP; gateways can share an exit. Counters "
            "include both backends. Gateway changes interrupt calls and existing connections."
            if via_vpn else
            "Tor may reuse the same exit after NEWNYM. An identity request is counted "
            "as soon as Tor accepts it; a verified change is counted only after a different "
            "public exit IP is confirmed. Changing the interval reschedules the next rotation."
        )
        self._proxy_row.set_title("VPN browser routing" if via_vpn else "SOCKS5 proxy")
        self._proxy_row.set_subtitle(
            "RiseupVPN network namespace · VPN DNS · no Tor proxy flags · WebRTC "
            "UDP stays inside the VPN tunnel · fail-closed; host routing is unchanged."
            if via_vpn else
            "127.0.0.1:9050 · remote DNS resolved through Tor · QUIC, background "
            "networking and non-proxied UDP disabled · WebRTC restricted to the proxy."
        )
        self._sessions_row.set_subtitle(
            "Switching RiseupVPN gateway or stopping protection closes the worker's "
            "Chrome session. Relaunch Chrome after connecting; no direct fallback is used."
            if via_vpn else
            "Stopping protection does not close the isolated Chrome window. Pages already "
            "open may keep old sockets or fail until Chrome is restarted for a fresh circuit."
        )
        self._network_storage_row.set_title(
            "RiseupVPN (isolated namespace)" if via_vpn else "Tor (user mode)"
        )
        self._network_storage_row.set_subtitle(
            f"Private provider configuration: {self.paths.vpn_dir}; "
            "OpenVPN and Chrome run without changing host routes or DNS."
            if via_vpn else
            "SOCKS 127.0.0.1:9050 · Control 127.0.0.1:9051 · cookie authentication"
        )
        self._notifications_row.set_subtitle(
            "Notify when RiseupVPN fails or when protection starts in the background."
            if via_vpn else
            "Notify when Tor fails or when protection starts in the background."
        )
        self._background_row.set_subtitle(
            "When protection is active, closing the window hides it and rotation continues. "
            "Reopen from the app menu or dock; quit from the menu to stop RiseupVPN."
            if via_vpn else
            "When protection is active, closing the window hides it and rotation continues. "
            "Reopen from the app menu or dock; quit from the menu to stop Tor."
        )

    # ------------------------------------------------------------------ rotation
    def _cancel_spin_debounce(self) -> None:
        if self._spin_debounce_id is not None:
            GLib.source_remove(self._spin_debounce_id)
            self._spin_debounce_id = None

    def _on_combo_changed(self, combo: Adw.ComboRow, _pspec: Any) -> None:
        if self._syncing or not self._built:
            return
        idx = int(combo.get_selected())
        if idx < 0:
            return
        if idx < len(INTERVAL_PRESETS):
            self._cancel_spin_debounce()
            if self._spin_row is not None:
                self._spin_row.set_sensitive(False)
            self._apply_interval(INTERVAL_PRESETS[idx])
            return

        # Custom interval selected.
        if self._spin_row is None:
            return
        current = int(self.engine.snapshot().get("interval_seconds") or 30)
        self._spin_row.set_sensitive(True)
        if preset_index_for(current) is not None:
            self._syncing = True
            try:
                self._spin_row.set_value(45.0)
            finally:
                self._syncing = False
        self._apply_interval(int(round(self._spin_row.get_value())))

    def _on_spin_value_changed(self, spin: Adw.SpinRow, _pspec: Any) -> None:
        if self._syncing or not self._built or self._combo is None:
            return
        if int(self._combo.get_selected()) != CUSTOM_INDEX:
            return
        self._cancel_spin_debounce()
        self._spin_debounce_id = GLib.timeout_add(500, self._spin_debounce_fired)

    def _spin_debounce_fired(self) -> bool:
        self._spin_debounce_id = None
        if self._spin_row is not None and self._spin_row.get_sensitive():
            self._apply_interval(int(round(self._spin_row.get_value())))
        return False

    def _apply_interval(self, seconds: int) -> None:
        try:
            self.engine.apply_interval(int(seconds))
        except Exception as exc:
            self._toast(str(exc), "error")
            self._revert_interval_controls()

    def _revert_interval_controls(self) -> None:
        seconds = int(self.engine.snapshot().get("interval_seconds") or 30)
        self._syncing = True
        try:
            idx = preset_index_for(seconds)
            if self._combo is not None:
                self._combo.set_selected(idx if idx is not None else CUSTOM_INDEX)
            if self._spin_row is not None:
                if idx is None:
                    self._spin_row.set_sensitive(True)
                    self._spin_row.set_value(float(seconds))
                else:
                    self._spin_row.set_sensitive(False)
        finally:
            self._syncing = False

    # ------------------------------------------------------------------ browser
    def _on_url_apply(self, row: Adw.EntryRow) -> None:
        url = row.get_text()
        try:
            self.engine.update_setting("launch_url", url)
        except Exception as exc:
            row.add_css_class("error")
            self._toast(str(exc), "error")
            return
        row.remove_css_class("error")
        row.set_text(url.strip())
        self._toast("Chrome start page saved.", "success")

    # ------------------------------------------------------------------ switches
    def _on_switch_changed(self, row: Adw.SwitchRow, _pspec: Any, key: str) -> None:
        if self._syncing or not self._built:
            return
        desired = bool(row.get_active())
        try:
            self.engine.update_setting(key, desired)
        except Exception as exc:
            self._syncing = True
            try:
                row.set_active(not desired)
            finally:
                self._syncing = False
            self._toast(str(exc), "error")
            return
        if key == "notifications":
            self._toast(
                "Desktop notifications enabled." if desired else "Desktop notifications disabled.",
                "info",
            )
        elif key == "background_on_close":
            self._toast(
                "Closing the window will keep rotation running in the background."
                if desired
                else "Closing the window will stop protection.",
                "info",
            )

    # ------------------------------------------------------------------ cleanup
    def close_dialog(self) -> None:
        """Cancel pending debounce timers before the dialog closes."""
        self._cancel_spin_debounce()


def _set_icon(page: Adw.PreferencesPage, icon_name: str) -> None:
    setter = getattr(page, "set_icon_name", None)
    if setter is not None:
        try:
            setter(icon_name)
        except Exception:
            pass
