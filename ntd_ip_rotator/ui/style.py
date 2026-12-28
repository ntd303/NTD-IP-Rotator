"""Load the bundled GTK stylesheet."""

from __future__ import annotations

import logging
from importlib import resources

from gi.repository import Gdk, Gtk

LOG = logging.getLogger("ntd.ui.style")

_CSS_CACHE: str | None = None
_PROVIDER: Gtk.CssProvider | None = None


def load_css_text() -> str:
    global _CSS_CACHE
    if _CSS_CACHE is None:
        _CSS_CACHE = resources.files("ntd_ip_rotator.ui").joinpath("style.css").read_text(
            encoding="utf-8"
        )
    return _CSS_CACHE


def install_styles() -> Gtk.CssProvider | None:
    """Attach the app stylesheet once to the default display."""
    global _PROVIDER
    if _PROVIDER is not None:
        return _PROVIDER
    display = Gdk.Display.get_default()
    if display is None:
        LOG.warning("No default display; stylesheet not installed")
        return None
    provider = Gtk.CssProvider()
    provider.connect("parsing-error", _on_css_error)
    try:
        provider.load_from_string(load_css_text())
    except Exception:  # pragma: no cover - display/GTK-version specific
        LOG.exception("Could not parse the application stylesheet")
        return None
    Gtk.StyleContext.add_provider_for_display(
        display, provider, Gtk.STYLE_PROVIDER_PRIORITY_USER
    )
    _PROVIDER = provider
    return provider


def _on_css_error(_provider, section, error) -> None:
    try:
        where = section.get_start_location()
        LOG.warning(
            "Stylesheet parse error at line %s: %s",
            where.lines + 1 if where else "?",
            error.message,
        )
    except Exception:
        LOG.warning("Stylesheet parse error: %s", getattr(error, "message", error))


def animations_enabled() -> bool:
    settings = Gtk.Settings.get_default()
    if settings is None:
        return False
    try:
        return bool(settings.get_property("gtk-enable-animations"))
    except Exception:
        return True
