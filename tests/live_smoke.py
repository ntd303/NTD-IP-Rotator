"""Opt-in real desktop/Tor/Chrome check; never collected by ordinary pytest.

Run only after quitting the normal app. Uses temporary XDG data and real ports
9050/9051. Cleans up only processes and files created by this test.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import signal
import sys
import tempfile
import time
import traceback

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--installed-root", type=Path, required=True)
parser.add_argument("--confirm-network", action="store_true", required=True)
args = parser.parse_args()
sys.path.insert(0, str(args.installed_root))

base = Path(tempfile.mkdtemp(prefix="ntd-desktop-check-"))
for variable, suffix in (
    ("XDG_CONFIG_HOME", "config"),
    ("XDG_DATA_HOME", "data"),
    ("XDG_CACHE_HOME", "cache"),
):
    os.environ[variable] = str(base / suffix)

import gi
gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, GLib, Gtk
from ntd_ip_rotator import APP_ID
from ntd_ip_rotator.app import RotatorApplication
from ntd_ip_rotator.logging_setup import setup_logging
from ntd_ip_rotator.paths import AppPaths
from ntd_ip_rotator.chrome_manager import _read_cmdline, verify_runtime_flags

GLib.set_prgname(APP_ID)
paths = AppPaths.default()
paths.ensure()
app = RotatorApplication(paths, setup_logging(paths.app_log))
stage = "open"
deadline = time.monotonic() + 150
connected_at = 0.0
automatic_start = 0
manual_start = 0
chrome_pid = None
checks = []
failed = False


def record(name, **data):
    entry = {"check": name, **data}
    checks.append(entry)
    print(json.dumps(entry), flush=True)
    (base / "results.json").write_text(json.dumps(checks, indent=2) + "\n")


def next_stage(name, timeout=90):
    global stage, deadline
    stage = name
    deadline = time.monotonic() + timeout


def capture(window, name):
    # Snapshot only our own GTK window; does not need a compositor screenshot.
    try:
        paintable = Gtk.WidgetPaintable.new(window)
        snapshot = Gtk.Snapshot.new()
        paintable.snapshot(snapshot, window.get_width(), window.get_height())
        node = snapshot.to_node()
        if node is not None:
            renderer = window.get_renderer()
            texture = renderer.render_texture(node, None)
            texture.save_to_png(str(base / name))
    except Exception as exc:
        record("screenshot-unavailable", detail=str(exc))


def terminate_test_browser():
    global chrome_pid
    if chrome_pid is not None:
        try:
            cmdline = _read_cmdline(chrome_pid)
            if f"--user-data-dir={paths.chrome_profile_dir}" in cmdline:
                os.kill(chrome_pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        chrome_pid = None


def step():
    global failed, connected_at, automatic_start, manual_start, chrome_pid
    try:
        window = app._window
        engine = app._engine
        if window is None or engine is None:
            return True
        snap = engine.snapshot()
        if time.monotonic() > deadline:
            raise AssertionError(f"Timed out in {stage}: state={snap['state']}, error={snap['error']}")
        if stage == "open":
            assert snap["state"] == "stopped"
            record("native-window", display=type(Gdk.Display.get_default()).__name__,
                   application_id=app.get_application_id())
            assert not app.get_is_remote()
            capture(window, "stopped.png")
            engine.apply_interval(60)
            window.overview._primary_btn.emit("clicked")
            next_stage("connected", 150)
        elif stage == "connected":
            if snap["state"] == "error":
                raise AssertionError(snap["error"])
            if snap["state"] != "connected":
                return True
            assert snap["current"].is_tor is True
            assert window.overview._ip_label.has_css_class("ip-address")
            record("bootstrap-and-verified-exit", ip=snap["current"].ip,
                   location=snap["current"].location_label)
            connected_at = time.monotonic()
            capture(window, "connected.png")
            window.overview._leak_btn.emit("clicked")
            next_stage("leak", 120)
        elif stage == "leak":
            if snap["leak_check_running"] or snap["leak_check"] is None:
                return True
            leak = snap["leak_check"]
            record("chrome-leak-check", **leak)
            assert leak["passed"], leak
            engine.run_diagnostics()
            next_stage("health", 90)
        elif stage == "health":
            if snap["state"] == "error":
                raise AssertionError(snap["error"])
            if time.monotonic() - connected_at < 47:
                return True
            assert engine.tor.health().healthy
            assert snap["diagnostics"] is not None
            assert not snap["diagnostics_running"]
            record("idle-health-over-three-check-periods",
                   elapsed=round(time.monotonic() - connected_at, 1),
                   healthy=engine.tor.health().healthy)
            automatic_start = snap["identity_requests"]
            engine.apply_interval(10)
            next_stage("automatic", 100)
        elif stage == "automatic":
            if snap["state"] == "error":
                raise AssertionError(snap["error"])
            if snap["state"] != "connected" or snap["identity_requests"] <= automatic_start:
                return True
            assert snap["history"][0].trigger == "auto"
            assert snap["previous"] is not None
            record("automatic-rotation", requests=snap["identity_requests"],
                   verified_changes=snap["successful_changes"], ip=snap["current"].ip)
            engine.apply_interval(60)
            manual_start = snap["identity_requests"]
            next_stage("manual-ready", 30)
        elif stage == "manual-ready":
            if snap["cooldown_remaining"] > 0:
                return True
            window.overview._rotate_btn.emit("clicked")
            next_stage("manual", 100)
        elif stage == "manual":
            if snap["state"] == "error":
                raise AssertionError(snap["error"])
            if snap["state"] != "connected" or snap["identity_requests"] <= manual_start:
                return True
            assert snap["history"][0].trigger == "manual"
            record("manual-rotation", requests=snap["identity_requests"],
                   verified_changes=snap["successful_changes"], ip=snap["current"].ip)
            window.overview._chrome_btn.emit("clicked")
            next_stage("chrome", 45)
        elif stage == "chrome":
            if snap["chrome_op_running"] or not snap["chrome"]["running"]:
                return True
            chrome_pid = engine.chrome._process.pid
            cmdline = _read_cmdline(chrome_pid)
            assert all(verify_runtime_flags(cmdline, str(paths.chrome_profile_dir)).values())
            assert not any(a.startswith("--remote-debugging") for a in cmdline)
            # Chrome rewrites its argv/environment memory, so /proc/environ
            # does not reliably retain XDG keys. Inspect the actual crash store.
            config = paths.chrome_profile_dir / "os-config"
            browser_dir = "google-chrome" if engine.chrome.browser.kind == "chrome" else "chromium"
            crash_store = config / browser_dir / "Crash Reports"
            if not crash_store.is_dir():
                return True
            record("isolated-visible-chrome", pid=chrome_pid,
                   config=str(config), debugging_port=False,
                   crash_database_isolated=True)
            window.close()
            next_stage("background", 10)
        elif stage == "background":
            assert not window.get_visible()
            assert app._holding and engine.tor.is_running
            record("close-keeps-rotation-alive", held=app._holding)
            app.activate()
            next_stage("reopen", 10)
        elif stage == "reopen":
            if not window.get_visible():
                return True
            assert engine.tor.is_running
            record("reopen-existing-instance", visible=True)
            # Exercise real unexpected Tor termination while the UI is hidden.
            window.close()
            proc = engine.tor._process
            assert proc is not None
            proc.kill()
            next_stage("failure", 45)
        elif stage == "failure":
            if snap["state"] != "error":
                return True
            assert window.get_visible()
            assert window.overview._recovery_card.get_visible()
            record("hidden-tor-failure-surfaces-recovery", error=snap["error"])
            window.overview._primary_btn.emit("clicked")
            next_stage("recovered", 150)
        elif stage == "recovered":
            if snap["state"] == "error":
                raise AssertionError(snap["error"])
            if snap["state"] != "connected":
                return True
            assert snap["current"].is_tor is True
            record("retry-reconnects", ip=snap["current"].ip)
            engine.apply_interval(30)
            terminate_test_browser()
            window.overview._primary_btn.emit("clicked")
            next_stage("stopped", 25)
        elif stage == "stopped":
            if snap["state"] != "stopped":
                return True
            assert snap["current"] is None and not snap["tor_running"]
            record("stop-clears-current-and-owned-tor", state=snap["state"])
            record("PASS", evidence_directory=str(base))
            app.request_quit()
            return False
    except BaseException as exc:
        failed = True
        record("FAIL", stage=stage, detail=str(exc), traceback=traceback.format_exc())
        terminate_test_browser()
        app.request_quit()
        return False
    return True


GLib.timeout_add(250, step)
try:
    app.run(["ntd-live-check"])
finally:
    terminate_test_browser()
    if app._engine:
        app._engine.shutdown()
    # Retain the report/screenshots, not temporary browser profiles/cookies.
    import shutil
    for variable in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
        directory = Path(os.environ[variable])
        if directory.is_relative_to(base) and directory.is_dir():
            if variable == "XDG_DATA_HOME" and paths.app_log.exists():
                shutil.copyfile(paths.app_log, base / "rotator.log")
            shutil.rmtree(directory)

raise SystemExit(1 if failed or not any(c["check"] == "PASS" for c in checks) else 0)
