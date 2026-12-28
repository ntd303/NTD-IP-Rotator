"""Command-line entry point for NTD IP Rotator."""

from __future__ import annotations

import argparse
import os
import signal
import sys
from typing import Sequence

from . import APP_ID, APP_NAME, APP_SUMMARY, __version__


def _ensure_not_root() -> bool:
    try:
        euid = os.geteuid()
    except Exception:
        return True
    if euid == 0:
        sys.stderr.write(
            "NTD IP Rotator must not be run as root.\n"
            "It runs Tor in user mode on loopback ports 9050/9051 and never modifies "
            "system configuration. Start it as your normal desktop user instead.\n"
        )
        return False
    return True


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ntd-ip-rotator",
        description=APP_SUMMARY,
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{APP_NAME} {__version__}",
    )
    parser.parse_args(list(argv) if argv is not None else None)

    if not _ensure_not_root():
        return 2

    try:
        import gi

        gi.require_version("Gtk", "4.0")
        gi.require_version("Adw", "1")
        from gi.repository import GLib, GLibUnix
    except Exception as exc:  # pragma: no cover - depends on host packages
        sys.stderr.write(
            "NTD IP Rotator needs GTK 4 and Libadwaita (python3-gi, gir1.2-gtk-4.0, "
            f"gir1.2-adw-1). Import failed: {exc}\n"
        )
        return 1

    from .app import RotatorApplication
    from .logging_setup import setup_logging
    from .paths import AppPaths

    paths = AppPaths.default()
    try:
        paths.ensure()
    except OSError as exc:
        sys.stderr.write(f"Could not create application directories: {exc}\n")
        return 1

    log_bus = setup_logging(paths.app_log)
    logger = __import__("logging").getLogger("ntd.main")
    GLib.set_prgname(APP_ID)
    GLib.set_application_name(APP_NAME)

    try:
        app = RotatorApplication(paths, log_bus)
    except Exception as exc:
        sys.stderr.write(f"Could not start the GTK application: {exc}\n")
        return 1

    def _on_signal(*_args) -> bool:
        logger.info("Termination signal received; shutting down.")
        try:
            app.request_quit()
        except Exception:
            pass
        return GLib.SOURCE_REMOVE

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            GLibUnix.signal_add(GLib.PRIORITY_DEFAULT, int(sig), _on_signal)
        except Exception:
            pass

    try:
        status = app.run([sys.argv[0]])
    except Exception as exc:  # pragma: no cover - display/GTK startup failure
        logger.exception("Application exited with an error")
        sys.stderr.write(f"NTD IP Rotator failed to start: {exc}\n")
        return 1
    return int(status) if status is not None else 0


if __name__ == "__main__":
    raise SystemExit(main())
