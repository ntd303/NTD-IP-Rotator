"""Exit history page."""

from __future__ import annotations

import time
from typing import Any, Callable

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gtk, Pango  # noqa: E402

from ..models import HistoryEntry  # noqa: E402
from .formatting import (  # noqa: E402
    format_history_when,
    history_row_kind,
    history_signature,
    trigger_label,
)

TRIGGER_BADGE = {"initial": "purple", "manual": "emerald", "auto": ""}


def _make_badge(text: str, variant: str) -> Gtk.Label:
    label = Gtk.Label(label=text)
    label.add_css_class("badge")
    if variant:
        label.add_css_class(variant)
    label.set_valign(Gtk.Align.CENTER)
    return label


class HistoryPage(Gtk.Box):
    """Chronological list of verified public exits with clear-history action."""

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
        self._signature: tuple[Any, ...] | None = None
        self._history_len = 0
        self._narrow = False
        self._build_ui()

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

        header = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        title_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
        title_box.set_hexpand(True)
        title_box.append(Gtk.Label(label="EXIT HISTORY", xalign=0.0, css_classes=["eyebrow"]))
        self._heading = Gtk.Label(
            label="Verified Tor exits", xalign=0.0, css_classes=["page-title"]
        )
        title_box.append(self._heading)
        subtitle = Gtk.Label(
            label="Every verified public exit recorded by the rotator, newest first.",
            xalign=0.0,
            css_classes=["page-subtitle"],
        )
        subtitle.set_wrap(True)
        title_box.append(subtitle)
        header.append(title_box)

        self._clear_btn = Gtk.Button()
        self._clear_btn.add_css_class("ghost-button")
        self._clear_btn.add_css_class("danger")
        self._clear_btn.set_valign(Gtk.Align.CENTER)
        self._clear_btn.set_tooltip_text("Clear the exit history and reset rotation counters")
        clear_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=7)
        clear_icon = Gtk.Image.new_from_icon_name("user-trash-symbolic")
        clear_icon.set_pixel_size(15)
        clear_box.append(clear_icon)
        clear_box.append(Gtk.Label(label="Clear History"))
        self._clear_btn.set_child(clear_box)
        self._clear_btn.connect("clicked", self._on_clear_clicked)
        self._clear_btn.set_sensitive(False)
        header.append(self._clear_btn)
        self._content.append(header)

        self._card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        self._card.add_css_class("glass-card")

        self._empty = Adw.StatusPage()
        self._empty.set_icon_name("view-list-symbolic")
        self._empty.set_title("No exits recorded yet")
        self._empty.set_description(
            "Start protection and your first verified Tor exit will appear here. "
            "Each rotation then records whether Tor actually changed the exit IP."
        )
        self._empty.set_vexpand(True)

        self._list = Gtk.ListBox()
        self._list.add_css_class("history-list")
        self._list.set_selection_mode(Gtk.SelectionMode.NONE)
        self._list.set_activate_on_single_click(False)
        self._list.set_valign(Gtk.Align.START)
        self._list.set_visible(False)

        self._card.append(self._empty)
        self._card.append(self._list)
        self._content.append(self._card)

        clamp.set_child(self._content)
        scroll.set_child(clamp)
        self.append(scroll)

    # ------------------------------------------------------------------ rows
    def _build_row(self, entry: HistoryEntry) -> Gtk.ListBoxRow:
        row = Gtk.ListBoxRow()
        row.set_activatable(False)
        row.set_selectable(False)

        item = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=11)
        item.add_css_class("history-item")
        item.set_margin_bottom(8)

        dot = Gtk.Box()
        dot.add_css_class("row-dot")
        dot.add_css_class(history_row_kind(entry))
        dot.set_size_request(9, 9)
        dot.set_valign(Gtk.Align.CENTER)
        dot.set_margin_top(2)
        item.append(dot)

        main = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
        main.set_hexpand(True)
        main.set_valign(Gtk.Align.CENTER)

        ip_label = Gtk.Label(label=entry.ip, xalign=0.0)
        ip_label.add_css_class("history-ip")
        ip_label.set_selectable(True)
        ip_label.set_focus_on_click(False)
        main.append(ip_label)

        meta_parts = []
        flag = entry.flag_emoji
        if flag:
            meta_parts.append(flag)
        meta_parts.append(entry.location_label)
        if entry.changed and entry.previous_ip:
            meta_parts.append(f"from {entry.previous_ip}")
        elif entry.trigger != "initial" and not entry.changed:
            meta_parts.append("exit unchanged")
        meta_label = Gtk.Label(label="  ·  ".join(meta_parts), xalign=0.0)
        meta_label.add_css_class("history-meta")
        meta_label.set_wrap(True)
        meta_label.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
        main.append(meta_label)
        item.append(main)

        right = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=5)
        right.set_valign(Gtk.Align.CENTER)
        right.set_halign(Gtk.Align.END)

        badges = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=5)
        badges.set_halign(Gtk.Align.END)
        variant = TRIGGER_BADGE.get(entry.trigger, "")
        badges.append(_make_badge(trigger_label(entry), variant))
        if entry.trigger != "initial" and not entry.changed:
            badges.append(_make_badge("IP unchanged", "amber"))
        if entry.backend == "vpn":
            badges.append(_make_badge("VPN · not Tor", ""))
        elif entry.is_tor is False:
            badges.append(_make_badge("Not Tor", "rose"))
        right.append(badges)

        when = entry.timestamp
        clock, day = format_history_when(when)
        time_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        time_row.set_halign(Gtk.Align.END)
        time_label = Gtk.Label(label=clock)
        time_label.add_css_class("history-time")
        day_label = Gtk.Label(label=day)
        day_label.add_css_class("small-note")
        time_row.append(time_label)
        time_row.append(day_label)
        right.append(time_row)
        item.append(right)

        row.set_child(item)
        return row

    # ------------------------------------------------------------------ snapshot
    def apply_snapshot(self, snapshot: dict[str, Any]) -> None:
        history: list[HistoryEntry] = list(snapshot.get("history") or [])
        via_vpn = snapshot.get("backend") == "vpn"
        has_vpn = via_vpn or any(entry.backend == "vpn" for entry in history)
        self._heading.set_text("Verified exit IPs" if has_vpn else "Verified Tor exits")
        self._empty.set_description(
            "Start RiseupVPN protection and your first verified VPN exit will appear here. "
            "Gateway switches record whether the public exit IP actually changed."
            if via_vpn else
            "Start protection and your first verified Tor exit will appear here. "
            "Each rotation then records whether Tor actually changed the exit IP."
        )
        try:
            signature = history_signature(history)
        except Exception:
            signature = tuple(range(len(history)))

        self._clear_btn.set_sensitive(bool(history))
        if signature == self._signature:
            return
        self._signature = signature

        child = self._list.get_first_child()
        while child is not None:
            next_child = child.get_next_sibling()
            self._list.remove(child)
            child = next_child

        if not history:
            self._empty.set_visible(True)
            self._list.set_visible(False)
            return

        for entry in history:
            self._list.append(self._build_row(entry))
        self._empty.set_visible(False)
        self._list.set_visible(True)

    # ------------------------------------------------------------------ clear
    def _on_clear_clicked(self, _button: Gtk.Button) -> None:
        dialog = Adw.AlertDialog()
        dialog.set_heading("Clear exit history?")
        dialog.set_body(
            "This removes all recorded exits and resets the identity-request and "
            "verified-change counters. The current exit IP is not changed. This cannot be undone."
        )
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("clear", "Clear History")
        dialog.set_response_appearance("clear", Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")
        dialog.connect("response", self._on_clear_response)
        root = self.get_root()
        try:
            dialog.present(root)
        except Exception:
            pass

    def _on_clear_response(self, _dialog: Adw.AlertDialog, response: str) -> None:
        if response != "clear":
            return
        try:
            self.engine.clear_history()
            self._toast("History and rotation counters cleared.", "success")
        except Exception as exc:
            self._toast(f"Could not clear history: {exc}", "error")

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
