"""Explicit RiseupVPN backend behavior in the rotation engine."""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import replace

import pytest

from ntd_ip_rotator.chrome_manager import BrowserInfo, LeakCheckResult
from ntd_ip_rotator.diagnostics import DiagnosticCheck
from ntd_ip_rotator.engine import RotatorEngine
from ntd_ip_rotator.models import IpInfo
from ntd_ip_rotator.paths import AppPaths
from ntd_ip_rotator.settings import HistoryStore, SettingsStore
from ntd_ip_rotator.tor_manager import BootstrapStatus, TorCancelled, TorError, TorHealth
from ntd_ip_rotator.vpn_manager import VpnError, VpnExitChecker, VpnHealth, VpnManager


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
        self.start_error = None
        self.signal_error = None
        self.health_result = TorHealth(
            alive=True,
            control_ok=True,
            bootstrapped=True,
            circuit_established=True,
            progress=100,
            detail="",
        )

    @property
    def is_running(self):
        return self.running

    def start(self, progress_cb=None, cancel_event=None, timeout=90.0):
        self.start_calls += 1
        if cancel_event is not None and cancel_event.is_set():
            raise TorCancelled("cancelled")
        if progress_cb:
            progress_cb(
                BootstrapStatus(100, "done", "Done", True)
            )
        if self.start_error:
            raise TorError(self.start_error)
        self.running = True

    def stop(self):
        self.stop_calls += 1
        self.running = False

    def signal_newnym(self):
        self.newnym_calls += 1
        if self.signal_error:
            raise TorError(self.signal_error)

    def health(self):
        return self.health_result

    def build_diagnostics(self):
        return [DiagnosticCheck("Tor binary", "ok", "Tor 0.4.9.12")]


class FakeVpn:
    def __init__(self):
        self.running = False
        self.start_calls = 0
        self.stop_calls = 0
        self.switch_calls = 0
        self.health_calls = 0
        self.start_error = None
        self.switch_error = None
        self.health_result = VpnHealth(True, True, "RiseupVPN tunnel ready")
        self.gateway_index = 0
        self.gateways = ("Amsterdam", "Paris", "Zurich")
        self.gate_start = None
        self.start_entered = threading.Event()
        self.start_release = threading.Event()
        self.gate_switch = False
        self.switch_entered = threading.Event()
        self.switch_release = threading.Event()
        self.gate_stop = False
        self.stop_entered = threading.Event()
        self.stop_release = threading.Event()

    @property
    def is_running(self):
        return self.running

    @property
    def gateway(self):
        if not self.running:
            return None
        return self.gateways[self.gateway_index % len(self.gateways)]

    def start(self, progress_cb=None, cancel_event=None, timeout=90.0):
        self.start_calls += 1
        if self.gate_start is not None:
            self.start_entered.set()
            if not self.gate_start.wait(3.0):
                raise VpnError("test start gate timed out")
        if cancel_event is not None and cancel_event.is_set():
            raise VpnError("RiseupVPN start was cancelled.")
        if progress_cb:
            progress_cb(
                BootstrapStatus(55, "gateway", "Starting isolated RiseupVPN tunnel", False)
            )
        if self.start_error:
            raise VpnError(self.start_error)
        self.running = True
        return True

    def stop(self):
        self.stop_calls += 1
        if self.gate_stop:
            self.stop_entered.set()
            if not self.stop_release.wait(3.0):
                pass
        self.running = False

    def switch_gateway(self, cancel_event=None):
        if self.gate_switch:
            self.switch_entered.set()
            if not self.switch_release.wait(3.0):
                pass
        self.switch_calls += 1
        if self.switch_error:
            raise VpnError(self.switch_error)
        if not self.running:
            raise VpnError("RiseupVPN is not running.")
        self.gateway_index = (self.gateway_index + 1) % len(self.gateways)
        return self.gateway

    def signal_newnym(self):
        raise AssertionError("VPN backend must not use Tor NEWNYM")

    def health(self):
        self.health_calls += 1
        return self.health_result

    def status(self):
        return {
            "provider": "RiseupVPN",
            "running": bool(self.running),
            "gateway": self.gateway or "",
            "location": self.gateway or "",
            "configured": True,
        }

    def build_diagnostics(self):
        return [
            DiagnosticCheck(
                "RiseupVPN provider",
                "ok",
                "RiseupVPN configured; provider sees the connecting client IP",
            ),
            DiagnosticCheck(
                "VPN privacy disclosure",
                "info",
                "RiseupVPN is not Tor and provides no onion routing; fail-closed",
            ),
        ]


class ScriptedTorChecker:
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


class ScriptedVpnChecker:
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


class FakeChromeVpn:
    def __init__(self):
        self.browser = BrowserInfo(
            "/usr/bin/google-chrome", "Google Chrome", "158.0.0.0", "chrome"
        )
        self.running = False
        self.launch_calls = []
        self.leak_calls = []
        self.cancel_calls = 0
        self.launch_error = None
        self.leak_error = None
        self.leak_result = LeakCheckResult(
            timestamp=0.0,
            passed=True,
            summary="No leaks detected",
            chrome_ip="51.159.197.108",
            is_tor=False,
            exit_matches_tor=True,
            webrtc_candidates=["candidate:1 1 udp 1 9f1c.local 1 typ host"],
            webrtc_leaks=[],
            dns_policy_ok=True,
            runtime_flags_ok=True,
            udp53_sockets=0,
            notes=["Probe used a temporary headless Chrome profile inside RiseupVPN"],
            measurements_complete=True,
        )

    def is_running(self):
        return self.running

    def launch(self, url=None, via_vpn=False):
        self.launch_calls.append({"url": url, "via_vpn": via_vpn})
        if self.launch_error:
            raise RuntimeError(self.launch_error)
        self.running = True
        return {"running": True, "reused": False, "pid": 5555}

    def run_leak_check(
        self, tor_exit_ip=None, via_vpn=False, expected_exit_ip=None
    ):
        self.leak_calls.append(
            {
                "tor_exit_ip": tor_exit_ip,
                "via_vpn": via_vpn,
                "expected_exit_ip": expected_exit_ip,
            }
        )
        if self.leak_error:
            raise RuntimeError(self.leak_error)
        observed = expected_exit_ip or tor_exit_ip or self.leak_result.chrome_ip
        return replace(
            self.leak_result,
            chrome_ip=observed,
            is_tor=False if via_vpn else True,
        )

    def cancel_leak_checks(self):
        self.cancel_calls += 1

    def status(self):
        return {
            "available": True,
            "name": self.browser.name,
            "version": self.browser.version,
            "path": self.browser.path,
            "running": self.running,
            "pid_count": 1 if self.running else 0,
        }

    def build_diagnostics(self):
        return [DiagnosticCheck("Chrome", "ok", "/usr/bin/google-chrome 158.0.0.0")]


def tor_info(ip="185.220.101.5", city="Berlin", country="Germany", code="DE"):
    return IpInfo(
        ip=ip,
        is_tor=True,
        country_code=code,
        country=country,
        region=city,
        city=city,
        org="Tor Exit",
        source="check.torproject.org",
    )


def vpn_info(
    ip="51.159.197.108", city="Paris", country="France", code="FR"
):
    return IpInfo(
        ip=ip,
        is_tor=False,
        country_code=code,
        country=country,
        region=city,
        city=city,
        org="Riseup Networks",
        source="RiseupVPN tunnel exit · ipwho.is",
    )


def wait_until(predicate, timeout=5.0, message="condition not reached"):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.01)
    raise AssertionError(message)


class VpnEnv:
    def __init__(self, tmp_path, **engine_kwargs):
        self.paths = AppPaths.from_roots(tmp_path / "cfg", tmp_path / "data")
        self.paths.ensure()
        self.clock = FakeClock()
        self.tor = FakeTor()
        self.vpn = FakeVpn()
        self.tor_ipex = ScriptedTorChecker(tor_info())
        self.vpn_ipex = ScriptedVpnChecker(vpn_info())
        self.chrome = FakeChromeVpn()
        self.events = []
        self._events_lock = threading.Lock()
        kwargs = dict(
            start_scheduler=False,
            clock=self.clock,
            sleep_func=self.clock.advance,
            rotation_delay=0.0,
            unchanged_retry_delays=(2.0, 3.0),
            fetch_error_retries=1,
            fetch_error_delay=0.0,
            cooldown_seconds=10.0,
            health_interval=9999.0,
            scheduler_tick=0.02,
        )
        kwargs.update(engine_kwargs)
        self.engine = RotatorEngine(
            self.paths,
            self.tor,
            self.tor_ipex,
            self.chrome,
            vpn=self.vpn,
            vpn_ipex=self.vpn_ipex,
            **kwargs,
        )
        self.engine.add_listener(self._record)

    def _record(self, event, payload):
        with self._events_lock:
            self.events.append((event, payload))

    def payloads(self, event):
        with self._events_lock:
            return [payload for name, payload in self.events if name == event]

    def start_vpn(self):
        assert self.engine.set_backend("vpn") == "vpn"
        assert self.engine.start() is True
        wait_until(lambda: self.engine.snapshot()["state"] == "connected")

    def cleanup(self):
        self.engine.shutdown()


@pytest.fixture()
def env(tmp_path):
    e = VpnEnv(tmp_path)
    try:
        yield e
    finally:
        e.cleanup()


def test_default_engine_constructs_vpn_backend_and_keeps_tor_default(tmp_path):
    paths = AppPaths.from_roots(tmp_path / "cfg", tmp_path / "data")
    paths.ensure()
    tor = FakeTor()
    chrome = FakeChromeVpn()
    engine = RotatorEngine(
        paths,
        tor,
        ScriptedTorChecker(tor_info()),
        chrome,
        start_scheduler=False,
    )
    try:
        snap = engine.snapshot()
        assert snap["backend"] == "tor"
        assert snap["settings"]["backend"] == "tor"
        assert snap["vpn"] == {
            "provider": "RiseupVPN",
            "running": False,
            "gateway": "",
            "location": "",
            "configured": False,
        }
        assert isinstance(engine.vpn, VpnManager)
        assert isinstance(engine.vpn_ipex, VpnExitChecker)
        assert engine.vpn_ipex.manager is engine.vpn
        assert snap["cooldown_remaining"] == 0.0
    finally:
        engine.shutdown()


def test_set_backend_persists_and_clears_transient_state(tmp_path):
    env = VpnEnv(tmp_path)
    try:
        assert env.engine.set_backend("vpn") == "vpn"
        assert SettingsStore(env.paths.settings_file).load().backend == "vpn"
        snap = env.engine.snapshot()
        assert snap["backend"] == "vpn"
        assert snap["settings"]["backend"] == "vpn"
        assert env.engine.set_backend("tor") == "tor"
        assert SettingsStore(env.paths.settings_file).load().backend == "tor"
        with pytest.raises(ValueError):
            env.engine.set_backend("socks")
        assert SettingsStore(env.paths.settings_file).load().backend == "tor"
    finally:
        env.cleanup()


def test_set_backend_refused_while_connected(tmp_path):
    env = VpnEnv(tmp_path)
    try:
        env.start_vpn()
        with pytest.raises(RuntimeError, match="stopped"):
            env.engine.set_backend("tor")
        assert env.engine.snapshot()["state"] == "connected"
        assert env.engine.snapshot()["backend"] == "vpn"
        assert SettingsStore(env.paths.settings_file).load().backend == "vpn"
        assert env.vpn.is_running is True
    finally:
        env.cleanup()


def test_set_backend_refused_while_starting(tmp_path):
    env = VpnEnv(tmp_path)
    env.vpn.gate_start = threading.Event()
    try:
        assert env.engine.set_backend("vpn") == "vpn"
        assert env.engine.start() is True
        assert env.vpn.start_entered.wait(2.0)
        with pytest.raises(RuntimeError, match="stopped"):
            env.engine.set_backend("tor")
        assert env.engine.snapshot()["state"] == "starting"
        assert SettingsStore(env.paths.settings_file).load().backend == "vpn"
        env.vpn.gate_start.set()
        wait_until(lambda: env.engine.snapshot()["state"] == "connected")
    finally:
        env.vpn.gate_start.set()
        env.cleanup()


def test_set_backend_refused_while_rotating(tmp_path):
    env = VpnEnv(tmp_path)
    try:
        env.start_vpn()
        env.vpn.gate_switch = True
        env.vpn_ipex.push(vpn_info("5.6.7.8", "Amsterdam", "Netherlands", "NL"))
        assert env.engine.request_rotation("manual") is True
        assert env.vpn.switch_entered.wait(2.0)
        with pytest.raises(RuntimeError, match="stopped"):
            env.engine.set_backend("tor")
        assert env.engine.snapshot()["state"] == "rotating"
        assert SettingsStore(env.paths.settings_file).load().backend == "vpn"
        env.vpn.switch_release.set()
        wait_until(
            lambda: env.engine.snapshot()["state"] == "connected"
            and env.engine.snapshot()["identity_requests"] == 1
        )
    finally:
        env.vpn.switch_release.set()
        env.cleanup()


def test_set_backend_refused_while_stopping(tmp_path):
    env = VpnEnv(tmp_path)
    try:
        env.start_vpn()
        env.vpn.gate_stop = True
        assert env.engine.stop() is True
        assert env.vpn.stop_entered.wait(2.0)
        with pytest.raises(RuntimeError, match="stopped"):
            env.engine.set_backend("tor")
        assert env.engine.snapshot()["state"] == "stopping"
        assert SettingsStore(env.paths.settings_file).load().backend == "vpn"
        env.vpn.stop_release.set()
        wait_until(lambda: env.engine.snapshot()["state"] == "stopped")
    finally:
        env.vpn.stop_release.set()
        env.cleanup()


def test_set_backend_from_error_stops_both_managers_and_clears_transient(tmp_path):
    env = VpnEnv(tmp_path)
    try:
        assert env.engine.set_backend("vpn") == "vpn"
        env.vpn.start_error = "gateway unreachable"
        assert env.engine.start() is True
        wait_until(lambda: env.engine.snapshot()["state"] == "error")
        env.engine._leak_check = {"passed": True, "summary": "old"}
        env.engine._diagnostics = {
            "checks": [],
            "report": "old",
            "generated_at": 0.0,
        }
        tor_before = env.tor.stop_calls
        vpn_before = env.vpn.stop_calls
        assert env.engine.set_backend("tor") == "tor"
        assert env.tor.stop_calls > tor_before
        assert env.vpn.stop_calls > vpn_before
        snap = env.engine.snapshot()
        assert snap["state"] == "stopped"
        assert snap["backend"] == "tor"
        assert snap["error"] is None
        assert snap["current"] is None
        assert snap["leak_check"] is None
        assert snap["diagnostics"] is None
        assert SettingsStore(env.paths.settings_file).load().backend == "tor"
    finally:
        env.cleanup()


def test_vpn_start_succeeds_through_vpn_without_starting_tor_session(env):
    env.start_vpn()
    snap = env.engine.snapshot()
    assert snap["state"] == "connected"
    assert snap["backend"] == "vpn"
    assert snap["current"].ip == "51.159.197.108"
    assert snap["current"].is_tor is False
    assert snap["bootstrap"]["summary"] == "Connected through RiseupVPN"
    assert snap["cooldown_remaining"] == 0.0
    assert snap["vpn"]["running"] is True
    assert snap["vpn"]["gateway"] == "Amsterdam"
    assert env.tor.start_calls == 0
    assert env.tor.is_running is False
    assert env.vpn.start_calls == 1
    assert env.vpn.is_running is True
    assert env.vpn_ipex.calls == 1
    assert env.tor_ipex.calls == 0
    assert len(snap["history"]) == 1
    entry = snap["history"][0]
    assert entry.backend == "vpn"
    assert entry.is_tor is False
    assert entry.ip == "51.159.197.108"
    saved_history = HistoryStore(env.paths.history_file).load()
    assert saved_history[0].backend == "vpn"
    toasts = [payload["message"] for payload in env.payloads("toast")]
    assert any(
        "Connected through RiseupVPN" in message and "51.159.197.108" in message
        for message in toasts
    )
    assert not any("Connected through Tor" in message for message in toasts)


def test_vpn_start_failure_is_explicit_and_never_falls_back_to_tor(tmp_path):
    env = VpnEnv(tmp_path)
    try:
        assert env.engine.set_backend("vpn") == "vpn"
        env.vpn.start_error = "gateway handshake failed"
        assert env.engine.start() is True
        wait_until(lambda: env.engine.snapshot()["state"] == "error")
        snap = env.engine.snapshot()
        assert "RiseupVPN" in snap["error"]
        assert "gateway handshake failed" in snap["error"]
        assert snap["current"] is None
        assert snap["history"] == []
        assert env.tor.start_calls == 0
        assert env.tor.is_running is False
        assert env.vpn.is_running is False
        assert env.vpn.stop_calls >= 1
        toasts = [payload["message"] for payload in env.payloads("toast")]
        assert any("RiseupVPN" in message for message in toasts)
        assert not any("Tor" in message for message in toasts)
    finally:
        env.cleanup()


def test_vpn_exit_check_failure_stops_tunnel_and_never_falls_back(tmp_path):
    env = VpnEnv(tmp_path)
    try:
        assert env.engine.set_backend("vpn") == "vpn"
        env.vpn_ipex.default = VpnError("exit check timed out")
        assert env.engine.start() is True
        wait_until(lambda: env.engine.snapshot()["state"] == "error")
        snap = env.engine.snapshot()
        assert "exit check timed out" in snap["error"]
        assert snap["current"] is None
        assert env.vpn.is_running is False
        assert env.vpn.stop_calls >= 1
        assert env.tor.start_calls == 0
        assert env.tor.is_running is False
        assert env.vpn_ipex.calls >= 1
        assert snap["history"] == []
    finally:
        env.cleanup()


def test_vpn_rotation_switches_gateway_and_counts_verified_change(env):
    env.start_vpn()
    env.chrome.running = True
    env.vpn_ipex.push(vpn_info("5.6.7.8", "Amsterdam", "Netherlands", "NL"))
    assert env.engine.request_rotation("manual") is True
    wait_until(
        lambda: env.engine.snapshot()["state"] == "connected"
        and env.engine.snapshot()["identity_requests"] == 1
    )
    snap = env.engine.snapshot()
    assert env.vpn.switch_calls == 1
    assert env.tor.newnym_calls == 0
    assert env.tor.start_calls == 0
    assert snap["successful_changes"] == 1
    assert snap["identity_requests"] == 1
    assert snap["current"].ip == "5.6.7.8"
    assert snap["previous"].ip == "51.159.197.108"
    assert snap["cooldown_remaining"] == 0.0
    newest = snap["history"][0]
    assert newest.backend == "vpn"
    assert newest.changed is True
    assert newest.trigger == "manual"
    assert newest.is_tor is False
    assert any(
        "RiseupVPN" in payload["title"] for payload in env.payloads("notify")
    )
    toasts = [payload["message"] for payload in env.payloads("toast")]
    assert any("Exit IP changed" in message for message in toasts)
    assert any(
        "Chrome" in message and "RiseupVPN" in message for message in toasts
    )
    assert any(
        "RiseupVPN" in message and "test" not in message
        for message in toasts
    )
    # A VPN rotation never arms Tor's NEWNYM cooldown, even immediately after.
    env.vpn_ipex.push(vpn_info("9.9.9.9", "Zurich", "Switzerland", "CH"))
    assert env.engine.request_rotation("manual") is True
    wait_until(
        lambda: env.engine.snapshot()["state"] == "connected"
        and env.engine.snapshot()["identity_requests"] == 2
    )
    assert env.vpn.switch_calls == 2
    assert env.engine.snapshot()["cooldown_remaining"] == 0.0


def test_vpn_rotation_retries_another_gateway_on_unchanged_exit(env):
    env.start_vpn()
    old = env.engine.snapshot()["current"].ip
    env.vpn_ipex.push(
        vpn_info(old),
        vpn_info(old),
        vpn_info("5.6.7.8", "Amsterdam", "Netherlands", "NL"),
    )
    start_at = env.clock.now
    assert env.engine.request_rotation("manual") is True
    wait_until(
        lambda: env.engine.snapshot()["state"] == "connected"
        and env.engine.snapshot()["identity_requests"] == 3
    )
    snap = env.engine.snapshot()
    assert env.vpn.switch_calls == 3
    assert snap["identity_requests"] == 3
    assert snap["successful_changes"] == 1
    assert snap["current"].ip == "5.6.7.8"
    assert snap["previous"].ip == old
    assert snap["cooldown_remaining"] == 0.0
    assert env.clock.now == pytest.approx(start_at + 5.0)
    assert snap["history"][0].changed is True
    assert snap["history"][0].backend == "vpn"
    assert snap["history"][0].identity_requested is True
    assert env.tor.newnym_calls == 0


def test_vpn_rotation_all_unchanged_warns_and_does_not_count_success(env):
    env.start_vpn()
    old = env.engine.snapshot()["current"].ip
    env.vpn_ipex.push(
        vpn_info(old),
        vpn_info(old),
        vpn_info(old),
    )
    assert env.engine.request_rotation("manual") is True
    wait_until(
        lambda: env.engine.snapshot()["state"] == "connected"
        and env.engine.snapshot()["identity_requests"] == 3
    )
    snap = env.engine.snapshot()
    assert env.vpn.switch_calls == 3
    assert snap["successful_changes"] == 0
    assert snap["current"].ip == old
    assert snap["previous"].ip == old
    newest = snap["history"][0]
    assert newest.changed is False
    assert newest.backend == "vpn"
    assert newest.identity_requested is True
    assert env.payloads("notify") == []
    toasts = [payload["message"] for payload in env.payloads("toast")]
    assert any(
        "unchanged" in message.lower()
        and ("gateway" in message.lower() or "riseupvpn" in message.lower())
        for message in toasts
    )
    assert any(
        payload["kind"] == "warning"
        and "unchanged" in payload["message"].lower()
        for payload in env.payloads("toast")
    )
    assert snap["cooldown_remaining"] == 0.0


def test_vpn_rotation_switch_failure_fails_closed_without_tor_fallback(env):
    env.start_vpn()
    env.vpn.switch_error = "provider tunnel failed"
    assert env.engine.request_rotation("manual") is True
    wait_until(lambda: env.engine.snapshot()["state"] == "error")
    snap = env.engine.snapshot()
    assert "RiseupVPN" in snap["error"]
    assert "provider tunnel failed" in snap["error"]
    assert snap["successful_changes"] == 0
    assert snap["identity_requests"] == 0
    assert snap["current"] is None
    assert snap["next_rotation_at"] is None
    assert env.vpn.is_running is False
    assert env.vpn.stop_calls >= 1
    assert env.tor.start_calls == 0
    assert env.tor.is_running is False
    assert len(snap["history"]) == 1
    toasts = [payload["message"] for payload in env.payloads("toast")]
    assert any("RiseupVPN" in message for message in toasts)


def test_vpn_health_failure_stops_immediately_without_three_strikes(tmp_path):
    env = VpnEnv(tmp_path, health_interval=0.0)
    try:
        env.start_vpn()
        env.vpn.health_result = VpnHealth(False, False, "Tunnel closed")
        env.engine._scheduler_iteration()
        wait_until(lambda: env.engine.snapshot()["state"] == "error")
        snap = env.engine.snapshot()
        assert env.vpn.health_calls == 1
        assert "RiseupVPN" in snap["error"]
        assert "Tunnel closed" in snap["error"]
        assert env.vpn.is_running is False
        assert env.vpn.stop_calls >= 1
        assert env.tor.start_calls == 0
        assert snap["current"] is None
        assert snap["next_rotation_at"] is None
    finally:
        env.cleanup()


def test_vpn_chrome_launch_and_leak_check_messages_use_vpn_language(env):
    env.start_vpn()
    assert env.engine.launch_chrome() is True
    wait_until(
        lambda: len(env.chrome.launch_calls) == 1
        and env.engine.snapshot()["chrome_op_running"] is False
    )
    assert env.chrome.launch_calls == [
        {"url": env.engine.settings.launch_url, "via_vpn": True}
    ]
    launch_toasts = [payload["message"] for payload in env.payloads("toast")]
    assert any(
        "RiseupVPN" in message and "51.159.197.108" in message
        for message in launch_toasts
    )
    assert not any("through Tor" in message for message in launch_toasts)

    assert env.engine.run_leak_check() is True
    wait_until(
        lambda: len(env.chrome.leak_calls) == 1
        and env.engine.snapshot()["leak_check_running"] is False
        and env.engine.snapshot()["leak_check"] is not None
    )
    assert env.chrome.leak_calls == [
        {
            "tor_exit_ip": None,
            "via_vpn": True,
            "expected_exit_ip": "51.159.197.108",
        }
    ]
    snap = env.engine.snapshot()
    assert snap["leak_check"]["passed"] is True
    assert snap["leak_check"]["is_tor"] is False
    assert snap["leak_check"]["chrome_ip"] == "51.159.197.108"
    leak_toasts = [payload["message"] for payload in env.payloads("toast")]
    assert any(
        "RiseupVPN" in message
        and "51.159.197.108" in message
        and "Leak check passed" in message
        for message in leak_toasts
    )
    assert not any(
        "Leak check passed" in message and "Tor" in message
        for message in leak_toasts
    )


def test_vpn_chrome_refusal_warning_is_vpn_specific(tmp_path):
    env = VpnEnv(tmp_path)
    try:
        assert env.engine.set_backend("vpn") == "vpn"
        assert env.engine.launch_chrome() is False
        toasts = [payload["message"] for payload in env.payloads("toast")]
        assert any(
            "RiseupVPN" in message or "VPN" in message for message in toasts
        )
        assert env.chrome.launch_calls == []
    finally:
        env.cleanup()


def test_vpn_diagnostics_disclose_vpn_and_do_not_claim_tor_verified(env):
    env.start_vpn()
    assert env.engine.run_diagnostics() is True
    wait_until(
        lambda: env.engine.snapshot()["diagnostics"] is not None
        and env.engine.snapshot()["diagnostics_running"] is False
    )
    diag = env.engine.snapshot()["diagnostics"]
    names = [check["name"] for check in diag["checks"]]
    assert "RiseupVPN provider" in names
    assert "Tor binary" not in names
    joined = "\n".join(
        [check["detail"] for check in diag["checks"]] + [diag["report"]]
    )
    assert "RiseupVPN" in joined
    assert "not Tor" in joined
    assert "Tor verified" not in joined
    assert "9051" not in joined
    exit_check = next(c for c in diag["checks"] if c["name"] == "Exit IP")
    assert "RiseupVPN tunnel exit" in exit_check["detail"]
    assert "51.159.197.108" in exit_check["detail"]
    control = next(c for c in diag["checks"] if c["name"] == "Control connection")
    assert "RiseupVPN" in control["detail"] or "namespace" in control["detail"]
    counters = next(c for c in diag["checks"] if c["name"] == "Rotation counters")
    assert "RiseupVPN" in counters["detail"] or "VPN" in counters["detail"]


def test_shutdown_stops_both_vpn_and_tor_managers(env):
    env.start_vpn()
    tor_before = env.tor.stop_calls
    vpn_before = env.vpn.stop_calls
    env.engine.shutdown()
    assert env.vpn.stop_calls > vpn_before
    assert env.vpn.is_running is False
    assert env.tor.stop_calls > tor_before
    assert env.tor.is_running is False
    assert env.engine.snapshot()["state"] == "stopped"


def test_snapshot_does_not_wait_for_busy_vpn_manager(env):
    manager = VpnManager(env.paths, tor=env.tor)
    env.engine.vpn = manager
    entered, release, finished = (
        threading.Event(), threading.Event(), threading.Event()
    )

    def connecting():
        with manager._lock:
            entered.set()
            release.wait(3)

    holder = threading.Thread(target=connecting)
    reader = threading.Thread(
        target=lambda: (env.engine.snapshot(), finished.set())
    )
    holder.start()
    try:
        assert entered.wait(1)
        reader.start()
        assert finished.wait(0.5), "UI snapshot blocked on VPN lifecycle lock"
    finally:
        release.set()
        holder.join(3)
        reader.join(3)


def test_shutdown_signals_cancellation_before_busy_manager_lock(env):
    manager = VpnManager(env.paths, tor=env.tor)
    env.engine.vpn = manager
    env.chrome = env.engine.chrome = __import__(
        "ntd_ip_rotator.chrome_manager", fromlist=["ChromeManager"]
    ).ChromeManager(env.paths, browser=env.chrome.browser, vpn=manager)
    entered = threading.Event()
    cancel = env.engine._cancel_event

    def connecting():
        with manager._lock:
            entered.set()
            cancel.wait(3)

    holder = threading.Thread(target=connecting)
    stopper = threading.Thread(target=env.engine.shutdown)
    holder.start()
    try:
        assert entered.wait(1)
        stopper.start()
        assert cancel.wait(0.5), "Shutdown waited for VPN lock before cancelling startup"
    finally:
        cancel.set()
        holder.join(3)
        stopper.join(3)
    assert not stopper.is_alive()


@pytest.mark.parametrize("transition", ["backend", "restart", "rotation"])
def test_obsolete_leak_result_and_toast_are_discarded(env, transition, monkeypatch):
    env.start_vpn()
    entered, release = threading.Event(), threading.Event()

    def delayed_probe(**kwargs):
        entered.set()
        release.wait(3)
        return env.chrome.leak_result

    monkeypatch.setattr(env.chrome, "run_leak_check", delayed_probe)
    assert env.engine.run_leak_check()
    assert entered.wait(1)
    try:
        if transition == "backend":
            env.engine.stop()
            wait_until(lambda: env.engine.state() == "stopped")
            env.engine.set_backend("tor")
            env.engine.start()
        elif transition == "restart":
            env.engine.restart()
        else:
            env.engine.request_rotation()
        wait_until(lambda: env.engine.state() == "connected")
        release.set()
        wait_until(lambda: not env.engine.snapshot()["leak_check_running"])
        assert env.engine.snapshot()["leak_check"] is None
        assert not any(
            "Leak check passed" in item["message"] for item in env.payloads("toast")
        )
    finally:
        release.set()


def test_obsolete_diagnostics_cannot_repopulate_after_backend_switch(env, monkeypatch):
    env.start_vpn()
    entered, release = threading.Event(), threading.Event()

    def delayed_diagnostics():
        entered.set()
        release.wait(3)
        return [DiagnosticCheck("Old VPN observation", "ok", "obsolete")]

    monkeypatch.setattr(env.vpn, "build_diagnostics", delayed_diagnostics)
    assert env.engine.run_diagnostics()
    assert entered.wait(1)
    try:
        env.engine.stop()
        wait_until(lambda: env.engine.state() == "stopped")
        env.engine.set_backend("tor")
        env.engine.start()
        wait_until(lambda: env.engine.state() == "connected")
        release.set()
        wait_until(lambda: not env.engine.snapshot()["diagnostics_running"])
        assert env.engine.snapshot()["diagnostics"] is None
    finally:
        release.set()
