"""Rotation engine state machine and safety behavior."""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import replace

import pytest

from ntd_ip_rotator.chrome_manager import BrowserInfo, LeakCheckResult
from ntd_ip_rotator.diagnostics import DiagnosticCheck
from ntd_ip_rotator.engine import RotatorEngine
from ntd_ip_rotator.ip_service import IpCheckError
from ntd_ip_rotator.models import IpInfo
from ntd_ip_rotator.paths import AppPaths
from ntd_ip_rotator.settings import HistoryStore, PersistentStateStore, SettingsStore
from ntd_ip_rotator.tor_manager import BootstrapStatus, TorCancelled, TorError, TorHealth


class FakeClock:
    def __init__(self, now=1_700_000_000.0):
        self.now = float(now)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class FakeTor:
    def __init__(self):
        self.running = False
        self.start_calls = 0
        self.stop_calls = 0
        self.newnym_calls = 0
        self.health_calls = 0
        self.start_error = None
        self.signal_error = None
        self.health_result = TorHealth(alive=True, control_ok=True, bootstrapped=True,
                                       circuit_established=True, progress=100, detail="")
        self.binary = "/usr/sbin/tor"
        self.torrc = "/tmp/fake/torrc"
        self.pid = 4242

    @property
    def is_running(self):
        return self.running

    def start(self, progress_cb=None, cancel_event=None, timeout=90.0):
        self.start_calls += 1
        if cancel_event is not None and cancel_event.is_set():
            raise TorCancelled("cancelled before start")
        if progress_cb:
            progress_cb(BootstrapStatus(45, "requesting_descriptors", "Asking for relay descriptors", False))
        if cancel_event is not None and cancel_event.is_set():
            raise TorCancelled("cancelled during bootstrap")
        if self.start_error:
            raise TorError(self.start_error)
        if progress_cb:
            progress_cb(BootstrapStatus(100, "done", "Done", True))
        self.running = True

    def stop(self):
        self.stop_calls += 1
        self.running = False

    def signal_newnym(self):
        if self.signal_error:
            raise TorError(self.signal_error)
        self.newnym_calls += 1

    def health(self):
        self.health_calls += 1
        return self.health_result

    def build_diagnostics(self):
        return [DiagnosticCheck("Tor binary", "ok", f"{self.binary} 0.4.9.12")]


class ScriptedIpChecker:
    def __init__(self, default):
        self.default = default
        self.queue = deque()
        self.calls = 0
        self._lock = threading.Lock()

    def push(self, *items):
        with self._lock:
            self.queue.extend(items)

    def fetch(self):
        with self._lock:
            self.calls += 1
            item = self.queue.popleft() if self.queue else self.default
        if isinstance(item, Exception):
            raise item
        return replace(item)


class FakeChrome:
    def __init__(self):
        self.browser = BrowserInfo("/usr/bin/google-chrome", "Google Chrome", "158.0.0.0", "chrome")
        self.running = False
        self.launch_calls = []
        self.leak_calls = []
        self.launch_error = None
        self.leak_error = None
        self.leak_result = LeakCheckResult(
            timestamp=0.0, passed=True, summary="No leaks detected",
            chrome_ip="185.220.101.5", is_tor=True, exit_matches_tor=True,
            webrtc_candidates=["candidate:1 1 udp 1 9f1c.local 1 typ host"],
            webrtc_leaks=[], dns_policy_ok=True, runtime_flags_ok=True,
            udp53_sockets=0, notes=["Probe used temporary headless Chrome"],
        )

    def is_running(self):
        return self.running

    def launch(self, url=None):
        self.launch_calls.append(url)
        if self.launch_error:
            raise RuntimeError(self.launch_error)
        self.running = True
        return {"running": True, "reused": False, "pid": 5555}

    def run_leak_check(self, tor_exit_ip=None):
        self.leak_calls.append(tor_exit_ip)
        if self.leak_error:
            raise RuntimeError(self.leak_error)
        return replace(self.leak_result, chrome_ip=tor_exit_ip or self.leak_result.chrome_ip)

    def status(self):
        return {
            "available": self.browser is not None,
            "name": self.browser.name if self.browser else "",
            "version": self.browser.version if self.browser else "",
            "path": self.browser.path if self.browser else "",
            "running": self.running,
            "pid_count": 1 if self.running else 0,
        }

    def build_diagnostics(self):
        return [DiagnosticCheck("Chrome", "ok", "/usr/bin/google-chrome 158.0.0.0")]


def ip_info(ip="185.220.101.5", city="Berlin", country="Germany", code="DE"):
    return IpInfo(ip=ip, is_tor=True, country_code=code, country=country,
                  region=city, city=city, org="Tor Exit", source="check.torproject.org")


def wait_until(predicate, timeout=4.0, message="condition not reached"):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.01)
    raise AssertionError(message)


class Env:
    def __init__(self, tmp_path, **engine_kwargs):
        self.tmp_path = tmp_path
        self.paths = AppPaths.from_roots(tmp_path / "cfg", tmp_path / "data")
        self.paths.ensure()
        self.clock = FakeClock()
        self.tor = FakeTor()
        self.ips = ScriptedIpChecker(ip_info())
        self.chrome = FakeChrome()
        self.events = []
        self._events_lock = threading.Lock()
        kwargs = dict(
            start_scheduler=False,
            clock=self.clock,
            sleep_func=self.clock.advance,
            rotation_delay=0.0,
            unchanged_retry_delays=(),
            fetch_error_retries=1,
            fetch_error_delay=0.0,
            cooldown_seconds=10.0,
            health_interval=9999.0,
            scheduler_tick=0.02,
        )
        kwargs.update(engine_kwargs)
        self.engine = self._new_engine(**kwargs)

    def _new_engine(self, **kwargs):
        engine = RotatorEngine(self.paths, self.tor, self.ips, self.chrome, **kwargs)
        engine.add_listener(self._record)
        return engine

    def _record(self, event, payload):
        with self._events_lock:
            self.events.append((event, payload))

    def event_names(self):
        with self._events_lock:
            return [name for name, _ in self.events]

    def payloads(self, event):
        with self._events_lock:
            return [payload for name, payload in self.events if name == event]

    def reconnect(self, **kwargs):
        self.engine.shutdown()
        self.engine = self._new_engine(**kwargs)
        return self.engine

    def start(self):
        assert self.engine.start() is True
        wait_until(lambda: self.engine.snapshot()["state"] == "connected")

    def cleanup(self):
        self.engine.shutdown()


@pytest.fixture()
def env(tmp_path):
    e = Env(tmp_path)
    try:
        yield e
    finally:
        e.cleanup()


def test_start_connects_verifies_ip_and_creates_baseline(env):
    env.start()
    snap = env.engine.snapshot()
    assert snap["state"] == "connected"
    assert snap["current"].ip == "185.220.101.5"
    assert snap["current"].is_tor is True
    assert snap["previous"] is None
    assert snap["identity_requests"] == 0
    assert snap["successful_changes"] == 0
    assert snap["next_rotation_at"] == pytest.approx(env.clock.now + 30.0)
    assert snap["interval_seconds"] == 30
    assert len(snap["history"]) == 1
    assert snap["history"][0].trigger == "initial"
    assert snap["history"][0].changed is False
    assert env.tor.start_calls == 1
    assert env.tor.is_running is True
    assert "update" in env.event_names()
    saved = PersistentStateStore(env.paths.state_file).load()
    assert saved.last_known.ip == "185.220.101.5"


def test_start_is_rejected_while_already_active(env):
    env.start()
    assert env.engine.start() is False
    assert env.tor.start_calls == 1


def test_old_health_failure_cannot_stop_a_replacement_session(env, monkeypatch):
    env.start()
    entered, release = threading.Event(), threading.Event()
    def delayed_health():
        entered.set()
        release.wait(5)
        return TorHealth(False, False, False, False, 0, "old process exited")
    monkeypatch.setattr(env.tor, "health", delayed_health)
    thread = threading.Thread(target=env.engine._perform_health_check)
    thread.start()
    try:
        assert entered.wait(2)
        env.engine.stop()
        wait_until(lambda: env.engine.state() == "stopped")
        env.ips.default = ip_info("192.42.116.66")
        env.start()
        release.set()
        thread.join(3)
        assert not thread.is_alive()
        snap = env.engine.snapshot()
        assert snap["state"] == "connected"
        assert snap["current"].ip == "192.42.116.66"
        assert env.tor.running is True
    finally:
        release.set()
        thread.join(5)


def test_shutdown_cancels_probe_and_discards_late_result(env, monkeypatch):
    entered, release, cancelled = threading.Event(), threading.Event(), threading.Event()
    def delayed_probe(tor_exit_ip=None):
        entered.set()
        release.wait(5)
        return env.chrome.leak_result
    def cancel():
        cancelled.set()
        release.set()
    monkeypatch.setattr(env.chrome, "run_leak_check", delayed_probe)
    monkeypatch.setattr(env.chrome, "cancel_leak_checks", cancel, raising=False)
    env.start()
    assert env.engine.run_leak_check()
    assert entered.wait(2)
    try:
        env.engine.shutdown()
        release.set()
        wait_until(lambda: not env.engine.snapshot()["leak_check_running"])
        assert cancelled.is_set()
        assert env.engine.snapshot()["leak_check"] is None
        assert PersistentStateStore(env.paths.state_file).load().leak_check is None
    finally:
        release.set()


def test_manual_rotation_changes_ip_and_counts_identity_and_change(env):
    env.start()
    env.clock.advance(5)
    env.ips.push(ip_info("185.220.101.77", "Amsterdam", "Netherlands", "NL"))
    assert env.engine.request_rotation("manual") is True
    wait_until(lambda: env.engine.snapshot()["state"] == "connected"
               and env.engine.snapshot()["identity_requests"] == 1)
    snap = env.engine.snapshot()
    assert snap["current"].ip == "185.220.101.77"
    assert snap["previous"].ip == "185.220.101.5"
    assert snap["successful_changes"] == 1
    assert snap["identity_requests"] == 1
    assert env.tor.newnym_calls == 1
    assert snap["last_rotation_at"] == pytest.approx(env.clock.now)
    assert snap["next_rotation_at"] == pytest.approx(env.clock.now + 30.0)
    assert len(snap["history"]) == 2
    newest = snap["history"][0]
    assert newest.changed is True
    assert newest.trigger == "manual"
    assert newest.ip == "185.220.101.77"
    assert newest.previous_ip == "185.220.101.5"
    assert newest.location == "Amsterdam, Netherlands"
    store = PersistentStateStore(env.paths.state_file).load()
    assert store.identity_requests == 1
    assert store.successful_changes == 1
    assert store.previous.ip == "185.220.101.5"
    assert len(HistoryStore(env.paths.history_file).load()) == 2
    notifications = env.payloads("notify")
    assert notifications and "185.220.101.77" in notifications[-1]["body"]


def test_unchanged_ip_counts_identity_but_not_successful_change(env):
    env.start()
    env.clock.advance(11)
    env.ips.push(ip_info("185.220.101.5"), ip_info("185.220.101.5"), ip_info("185.220.101.5"))
    assert env.engine.request_rotation("manual") is True
    wait_until(lambda: env.engine.snapshot()["state"] == "connected"
               and env.engine.snapshot()["identity_requests"] == 1)
    snap = env.engine.snapshot()
    assert snap["identity_requests"] == 1
    assert snap["successful_changes"] == 0
    assert snap["current"].ip == "185.220.101.5"
    assert snap["previous"].ip == "185.220.101.5"
    newest = snap["history"][0]
    assert newest.changed is False
    assert newest.identity_requested is True
    assert env.tor.newnym_calls == 1
    assert env.ips.calls >= 3  # initial + unchanged verification attempts
    assert env.payloads("notify") == []
    assert any("unchanged" in p["message"].lower() for p in env.payloads("toast"))


def test_retry_after_unchanged_exit_uses_same_identity_request(env, tmp_path):
    paths = AppPaths.from_roots(tmp_path / "cfg2", tmp_path / "data2")
    env.cleanup()
    paths.ensure()
    clock = FakeClock()
    tor = FakeTor()
    first = ip_info("185.220.101.5")
    second = ip_info("185.220.101.88", "Paris", "France", "FR")
    ips = ScriptedIpChecker(first)
    ips.queue.extend([first, second])
    chrome = FakeChrome()
    engine = RotatorEngine(paths, tor, ips, chrome, start_scheduler=False, clock=clock,
                           sleep_func=clock.advance, rotation_delay=0,
                           unchanged_retry_delays=(2.5, 2.5), fetch_error_delay=0)
    try:
        engine.start()
        wait_until(lambda: engine.snapshot()["state"] == "connected")
        clock.advance(11)
        engine.request_rotation("manual")
        wait_until(lambda: engine.snapshot()["state"] == "connected"
                   and engine.snapshot()["identity_requests"] == 1)
        snap = engine.snapshot()
        assert snap["successful_changes"] == 1
        assert snap["current"].ip == "185.220.101.88"
        assert tor.newnym_calls == 1
        assert clock.now == pytest.approx(1_700_000_000.0 + 11 + 2.5)
    finally:
        engine.shutdown()


def test_newnym_cooldown_blocks_early_manual_request(env):
    env.start()
    env.clock.advance(11)
    env.ips.push(ip_info("185.220.101.77"))
    assert env.engine.request_rotation("manual") is True
    wait_until(lambda: env.engine.snapshot()["state"] == "connected"
               and env.engine.snapshot()["identity_requests"] == 1)
    assert env.tor.newnym_calls == 1

    env.clock.advance(4)
    env.ips.push(ip_info("185.220.101.78"))
    before = len(env.events)
    assert env.engine.request_rotation("manual") is False
    time.sleep(0.05)
    assert env.tor.newnym_calls == 1
    assert env.engine.snapshot()["identity_requests"] == 1
    assert env.engine.snapshot()["state"] == "connected"
    new_toasts = [p for n, p in env.events[before:] if n == "toast"]
    assert new_toasts and "wait" in new_toasts[-1]["message"].lower()

    env.clock.advance(7)
    assert env.engine.request_rotation("manual") is True
    wait_until(lambda: env.engine.snapshot()["state"] == "connected"
               and env.engine.snapshot()["identity_requests"] == 2)
    assert env.tor.newnym_calls == 2


def test_auto_rotation_fires_at_deadline_and_reschedules(env):
    env.start()
    start_at = env.clock.now
    env.clock.advance(29.9)
    env.ips.push(ip_info("185.220.101.99"))
    env.engine._scheduler_iteration()
    time.sleep(0.05)
    assert env.tor.newnym_calls == 0
    assert env.engine.snapshot()["state"] == "connected"

    env.clock.advance(0.2)
    env.engine._scheduler_iteration()
    wait_until(lambda: env.engine.snapshot()["state"] == "connected"
               and env.engine.snapshot()["identity_requests"] == 1)
    snap = env.engine.snapshot()
    assert env.tor.newnym_calls == 1
    assert snap["current"].ip == "185.220.101.99"
    assert snap["history"][0].trigger == "auto"
    assert snap["next_rotation_at"] == pytest.approx(start_at + 30.1 + 30.0)


def test_background_scheduler_thread_runs_without_ui(tmp_path):
    env = Env(tmp_path, start_scheduler=True, scheduler_tick=0.01)
    try:
        env.start()
        env.ips.push(ip_info("185.220.101.123"))
        env.engine._next_rotation_at = env.clock.now - 1.0
        wait_until(lambda: env.tor.newnym_calls == 1, timeout=2.0)
        wait_until(lambda: env.engine.snapshot()["state"] == "connected"
                   and env.engine.snapshot()["current"].ip == "185.220.101.123")
    finally:
        env.cleanup()


def test_apply_interval_persists_and_reschedules(env):
    env.start()
    env.clock.advance(3)
    env.engine.apply_interval(60)
    snap = env.engine.snapshot()
    assert snap["interval_seconds"] == 60
    assert snap["next_rotation_at"] == pytest.approx(env.clock.now + 60.0)
    assert SettingsStore(env.paths.settings_file).load().interval_seconds == 60

    with pytest.raises(ValueError):
        env.engine.apply_interval(9)
    with pytest.raises(ValueError):
        env.engine.apply_interval("soon")
    assert env.engine.snapshot()["interval_seconds"] == 60


def test_apply_interval_while_stopped_does_not_schedule(env):
    env.engine.apply_interval(120)
    snap = env.engine.snapshot()
    assert snap["interval_seconds"] == 120
    assert snap["next_rotation_at"] is None


def test_stop_clears_live_state_and_chrome_launch_is_refused(env):
    env.start()
    env.engine.stop()
    wait_until(lambda: env.engine.snapshot()["state"] == "stopped")
    snap = env.engine.snapshot()
    assert snap["current"] is None
    assert snap["next_rotation_at"] is None
    assert env.tor.is_running is False

    assert env.engine.launch_chrome() is False
    time.sleep(0.05)
    assert env.chrome.launch_calls == []
    assert any("start protection" in p["message"].lower() for p in env.payloads("toast"))
    assert env.engine.request_rotation("manual") is False
    assert env.engine.run_leak_check() is False
    assert env.chrome.leak_calls == []


def test_start_failure_reports_error_and_can_recover(env):
    env.tor.start_error = "SOCKS port 127.0.0.1:9050 is already in use"
    assert env.engine.start() is True
    wait_until(lambda: env.engine.snapshot()["state"] == "error")
    snap = env.engine.snapshot()
    assert "already in use" in snap["error"]
    assert snap["current"] is None
    assert snap["next_rotation_at"] is None
    assert env.tor.is_running is False

    env.tor.start_error = None
    assert env.engine.restart() is True
    wait_until(lambda: env.engine.snapshot()["state"] == "connected")
    snap = env.engine.snapshot()
    assert snap["error"] is None
    assert snap["current"].ip == "185.220.101.5"


def test_stop_from_error_returns_to_stopped(env):
    env.tor.start_error = "Tor exited during bootstrap"
    env.engine.start()
    wait_until(lambda: env.engine.snapshot()["state"] == "error")
    assert env.engine.stop() is True
    wait_until(lambda: env.engine.snapshot()["state"] == "stopped")
    assert env.engine.snapshot()["error"] is None


def test_health_failure_detected_and_recoverable_via_restart(tmp_path):
    env = Env(tmp_path, health_interval=0.0)
    try:
        env.start()
        env.tor.health_result = TorHealth(alive=False, control_ok=False, bootstrapped=False,
                                          circuit_established=False, progress=0,
                                          detail="Tor process exited unexpectedly")
        env.engine._scheduler_iteration()
        wait_until(lambda: env.engine.snapshot()["state"] == "error")
        snap = env.engine.snapshot()
        assert "Tor process exited unexpectedly" in snap["error"]
        assert env.tor.is_running is False
        assert snap["next_rotation_at"] is None

        env.tor.health_result = TorHealth(alive=True, control_ok=True, bootstrapped=True,
                                          circuit_established=True, progress=100, detail="")
        assert env.engine.restart() is True
        wait_until(lambda: env.engine.snapshot()["state"] == "connected")
    finally:
        env.cleanup()


def test_lost_circuit_requires_three_unhealthy_checks(tmp_path):
    env = Env(tmp_path, health_interval=0.0)
    try:
        env.start()
        env.tor.health_result = TorHealth(alive=True, control_ok=True, bootstrapped=True,
                                          circuit_established=False, progress=100,
                                          detail="No active circuits")
        for expected in (1, 2, 3):
            before = env.tor.health_calls
            env.engine._scheduler_iteration()
            wait_until(lambda: env.tor.health_calls > before)
            wait_until(lambda: env.engine.snapshot()["state"] in ("connected", "error"))
            if expected < 3:
                wait_until(lambda: env.tor.health_calls >= before + 1)
                assert env.engine.snapshot()["state"] == "connected"
            else:
                wait_until(lambda: env.engine.snapshot()["state"] == "error", message="third failure not detected")
        assert "circuit" in env.engine.snapshot()["error"].lower() or "connection" in env.engine.snapshot()["error"].lower()
    finally:
        env.cleanup()


def test_rotation_fetch_failure_keeps_identity_count_and_enters_error(env):
    env.start()
    env.clock.advance(11)
    env.ips.push(IpCheckError("provider timeout"), IpCheckError("provider timeout"))
    assert env.engine.request_rotation("manual") is True
    wait_until(lambda: env.engine.snapshot()["state"] == "error")
    snap = env.engine.snapshot()
    assert snap["identity_requests"] == 1
    assert snap["successful_changes"] == 0
    assert "Rotation failed" in snap["error"]
    assert env.tor.is_running is False
    assert PersistentStateStore(env.paths.state_file).load().identity_requests == 1
    assert any("Rotation failed" in p["message"] for p in env.payloads("toast"))


def test_newnym_signal_failure_does_not_increment_identity_count(env):
    env.start()
    env.clock.advance(11)
    env.tor.signal_error = "Control port closed"
    env.engine.request_rotation("manual")
    wait_until(lambda: env.engine.snapshot()["state"] == "error")
    snap = env.engine.snapshot()
    assert snap["identity_requests"] == 0
    assert "Control port closed" in snap["error"]
    assert snap["history"] and len(snap["history"]) == 1


def test_chrome_launch_leak_check_and_rotation_warning(env):
    env.start()
    assert env.engine.launch_chrome() is True
    wait_until(lambda: len(env.chrome.launch_calls) == 1
               and env.engine.snapshot()["chrome_op_running"] is False)
    snap = env.engine.snapshot()
    assert env.chrome.launch_calls == [env.engine.settings.launch_url]
    assert snap["chrome"]["running"] is True
    assert any("chrome" in p["message"].lower() for p in env.payloads("toast"))

    assert env.engine.run_leak_check() is True
    wait_until(lambda: env.engine.snapshot()["leak_check"] is not None
               and env.engine.snapshot()["leak_check_running"] is False)
    snap = env.engine.snapshot()
    assert env.chrome.leak_calls == ["185.220.101.5"]
    assert snap["leak_check"]["passed"] is True
    assert snap["leak_check"]["chrome_ip"] == "185.220.101.5"
    saved = PersistentStateStore(env.paths.state_file).load()
    assert saved.leak_check["passed"] is True

    before = len(env.events)
    env.clock.advance(11)
    env.ips.push(ip_info("185.220.101.66", "Vienna", "Austria", "AT"))
    env.engine.request_rotation("manual")
    wait_until(lambda: env.engine.snapshot()["state"] == "connected"
               and env.engine.snapshot()["identity_requests"] == 1)
    new_toasts = [p["message"] for n, p in env.events[before:] if n == "toast"]
    assert any("chrome" in m.lower() and ("reload" in m.lower() or "tab" in m.lower()) for m in new_toasts)


def test_chrome_failures_surface_as_errors_not_crashes(env):
    env.start()
    env.chrome.launch_error = "browser crashed"
    env.engine.launch_chrome()
    wait_until(lambda: env.engine.snapshot()["chrome_op_running"] is False
               and any("browser crashed" in p["message"] for p in env.payloads("toast")))
    assert env.engine.snapshot()["state"] == "connected"

    env.chrome.leak_error = "probe failed"
    env.engine.run_leak_check()
    wait_until(lambda: env.engine.snapshot()["leak_check_running"] is False
               and any("probe failed" in p["message"] for p in env.payloads("toast")))
    assert env.engine.snapshot()["state"] == "connected"


def test_diagnostics_report_contains_runtime_and_chrome_checks(env):
    env.start()
    assert env.engine.run_diagnostics() is True
    wait_until(lambda: env.engine.snapshot()["diagnostics"] is not None)
    diag = env.engine.snapshot()["diagnostics"]
    names = [c["name"] for c in diag["checks"]]
    assert "Tor binary" in names
    assert "Chrome" in names
    assert any("Exit IP" in n for n in names)
    assert any("Control" in n for n in names)
    assert "NTD IP Rotator Diagnostics" in diag["report"]
    assert "185.220.101.5" in diag["report"]


def test_clear_history_resets_counters_but_keeps_live_connection(env):
    env.start()
    env.clock.advance(11)
    env.ips.push(ip_info("185.220.101.77"))
    env.engine.request_rotation("manual")
    wait_until(lambda: env.engine.snapshot()["identity_requests"] == 1
               and env.engine.snapshot()["state"] == "connected")
    env.engine.clear_history()
    snap = env.engine.snapshot()
    assert snap["history"] == []
    assert snap["identity_requests"] == 0
    assert snap["successful_changes"] == 0
    assert snap["previous"] is None
    assert snap["current"].ip == "185.220.101.77"
    assert HistoryStore(env.paths.history_file).load() == []
    saved = PersistentStateStore(env.paths.state_file).load()
    assert saved.identity_requests == 0
    assert saved.successful_changes == 0
    assert saved.previous is None


def test_settings_survive_reload_and_previous_ip_is_restored(tmp_path):
    env = Env(tmp_path)
    env.start()
    env.clock.advance(11)
    env.ips.push(ip_info("185.220.101.77"))
    env.engine.request_rotation("manual")
    wait_until(lambda: env.engine.snapshot()["successful_changes"] == 1
               and env.engine.snapshot()["state"] == "connected")
    env.engine.apply_interval(60)
    env.engine.shutdown()

    fresh = Env(tmp_path)
    try:
        snap = fresh.engine.snapshot()
        assert snap["state"] == "stopped"
        assert snap["interval_seconds"] == 60
        assert snap["identity_requests"] == 1
        assert snap["successful_changes"] == 1
        assert snap["previous"].ip == "185.220.101.5"
        assert len(snap["history"]) == 2
        assert fresh.engine.settings.interval_seconds == 60
    finally:
        fresh.cleanup()


def test_update_setting_persists_behavior_flags(env):
    env.engine.update_setting("notifications", False)
    env.engine.update_setting("background_on_close", False)
    saved = SettingsStore(env.paths.settings_file).load()
    assert saved.notifications is False
    assert saved.background_on_close is False
    assert env.engine.snapshot()["settings"]["background_on_close"] is False
    with pytest.raises(ValueError):
        env.engine.update_setting("notifications", "nope")
    with pytest.raises(KeyError):
        env.engine.update_setting("unknown_key", True)


def test_stop_during_start_cancels_and_never_connects(tmp_path):
    class GatedTor(FakeTor):
        def __init__(self):
            super().__init__()
            self.started = threading.Event()
            self.release = threading.Event()

        def start(self, progress_cb=None, cancel_event=None, timeout=90.0):
            self.start_calls += 1
            if progress_cb:
                progress_cb(BootstrapStatus(10, "starting", "Starting", False))
            self.started.set()
            self.release.wait(2.0)
            if cancel_event is not None and cancel_event.is_set():
                raise TorCancelled("cancelled")
            super().start(progress_cb, cancel_event, timeout)

    paths = AppPaths.from_roots(tmp_path / "cfg", tmp_path / "data")
    paths.ensure()
    clock = FakeClock()
    tor = GatedTor()
    engine = RotatorEngine(paths, tor, ScriptedIpChecker(ip_info()), FakeChrome(),
                           start_scheduler=False, clock=clock, sleep_func=clock.advance,
                           rotation_delay=0, unchanged_retry_delays=(), fetch_error_delay=0)
    try:
        assert engine.start() is True
        assert tor.started.wait(1.0)
        assert engine.stop() is True
        assert engine.snapshot()["state"] == "stopping"
        tor.release.set()
        wait_until(lambda: engine.snapshot()["state"] == "stopped")
        assert engine.snapshot()["current"] is None
        assert env_snapshot_state(engine) == "stopped"
    finally:
        tor.release.set()
        engine.shutdown()


def env_snapshot_state(engine):
    return engine.snapshot()["state"]
