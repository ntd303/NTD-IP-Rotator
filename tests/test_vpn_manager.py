"""RiseupVPN host relay, manager, exit checker and worker control protocol."""

from __future__ import annotations

import json
import os
import socket
import stat
import threading
import time
from pathlib import Path

import pytest

from ntd_ip_rotator.paths import AppPaths
from ntd_ip_rotator.tor_manager import TorError
from ntd_ip_rotator.vpn_manager import (
    UnixUdpRelay,
    VpnError,
    VpnExitChecker,
    VpnHealth,
    VpnManager,
)
from ntd_ip_rotator.vpn_provider import (
    PROVIDER_RELAY_PORT,
    load_provider_bundle,
    save_provider_bundle,
)

from test_vpn_provider import _payload


def _paths(tmp_path):
    paths = AppPaths.from_roots(tmp_path / "cfg", tmp_path / "data")
    paths.ensure()
    return paths


def _save_bundle(paths, *, one_gateway=False):
    payload = _payload()
    if one_gateway:
        payload["gateways"] = payload["gateways"][:1]
    return save_provider_bundle(paths, payload)


class FakeProcess:
    _next_pid = 5100

    def __init__(self, command=None, **kwargs):
        FakeProcess._next_pid += 1
        self.pid = FakeProcess._next_pid
        self.command = list(command or [])
        self.kwargs = kwargs
        self.returncode = None
        self.terminated = 0
        self.killed = 0

    def poll(self):
        return self.returncode

    def terminate(self):
        self.terminated += 1
        if self.returncode is None:
            self.returncode = -15

    def kill(self):
        self.killed += 1
        self.returncode = -9

    def wait(self, timeout=None):
        return self.returncode if self.returncode is not None else 0


class FakeSpawn:
    def __init__(self, fail_on_call=None, events=None):
        self.calls = []
        self.processes = []
        self.fail_on_call = fail_on_call
        self.events = events

    def __call__(self, command, **kwargs):
        self.calls.append((list(command), kwargs))
        if self.events is not None:
            self.events.append("spawn.in")
        if self.fail_on_call == len(self.calls):
            raise OSError("spawn failed")
        proc = FakeProcess(command, **kwargs)
        self.processes.append(proc)
        return proc


class FakeTor:
    def __init__(self, events, *, fail_start=False):
        self.events = events
        self.running = False
        self.socks_host = "127.0.0.1"
        self.socks_port = 9050
        self.fail_start = fail_start
        self.start_calls = 0
        self.stop_calls = 0

    @property
    def is_running(self):
        return self.running

    def start(self, progress_cb=None, cancel_event=None, timeout=90.0):
        self.start_calls += 1
        self.events.append("tor.start")
        if self.fail_start:
            raise TorError("Tor bootstrap failed")
        self.running = True

    def stop(self):
        self.stop_calls += 1
        self.events.append("tor.stop")
        self.running = False


class FakeRpc:
    def __init__(self, status=None):
        self.calls = []
        self.status = status or {
            "ok": True,
            "ready": True,
            "tunnel_ready": True,
            "interfaces": ["lo", "ntdvpn0"],
        }
        self.exit_payload = {
            "ok": True,
            "ip": "51.159.197.108",
            "country_code": "FR",
            "country": "France",
            "region": "Ile-de-France",
            "city": "Paris",
            "org": "Riseup Networks",
            "source_detail": "ipwho.is",
        }
        self.error = None

    def __call__(self, command, payload=None, timeout=10.0):
        self.calls.append((command, payload, timeout))
        if self.error is not None:
            raise self.error
        if command == "status":
            return dict(self.status)
        if command == "shutdown":
            return {"ok": True}
        if command == "cancel_probe":
            return {"ok": True}
        if command == "exit_ip":
            return dict(self.exit_payload)
        if command == "launch_browser":
            return {"ok": True, "pid": 7777, "running": True}
        if command == "probe_browser":
            return {"ok": True, "result": {"passed": True, "summary": "No leaks detected"}}
        return {"ok": True}


def _fake_udp_provider():
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))
    server.settimeout(0.2)
    received = []
    stop = threading.Event()

    def run():
        while not stop.is_set():
            try:
                data, peer = server.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            received.append((data, peer))
            try:
                server.sendto(b"echo:" + data, peer)
            except OSError:
                break

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return server, received, stop, thread


def test_unix_udp_relay_forwards_only_worker_socket_and_cleans_up(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir(mode=0o700)
    server, received, stop_server, server_thread = _fake_udp_provider()
    relay = UnixUdpRelay(run_dir, server.getsockname())
    try:
        host_path = run_dir / "host.sock"
        worker_path = run_dir / "worker.sock"
        assert host_path.exists()
        assert stat.S_IMODE(host_path.stat().st_mode) == 0o600
        assert relay.counters() == {
            "to_provider_datagrams": 0,
            "from_provider_datagrams": 0,
        }

        worker = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        worker.bind(str(worker_path))
        worker.settimeout(3.0)
        try:
            # An unbound AF_UNIX sender has no trusted sender path and must be dropped.
            outsider = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            outsider.sendto(b"untrusted", str(host_path))
            outsider.close()
            time.sleep(0.25)
            assert received == []
            assert relay.counters()["to_provider_datagrams"] == 0

            worker.sendto(b"ping", str(host_path))
            reply, _ = worker.recvfrom(1024)
            assert reply == b"echo:ping"
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                counters = relay.counters()
                if counters["from_provider_datagrams"]:
                    break
                time.sleep(0.02)
            assert relay.counters() == {
                "to_provider_datagrams": 1,
                "from_provider_datagrams": 1,
            }
            assert [item[0] for item in received] == [b"ping"]
        finally:
            worker.close()
    finally:
        relay.close()
        stop_server.set()
        server.close()
        server_thread.join(timeout=2.0)
    assert not (run_dir / "host.sock").exists()
    assert not relay.is_alive


def test_start_bootstraps_provider_through_tor_and_stops_tor_before_spawn(
    tmp_path, monkeypatch
):
    paths = _paths(tmp_path)
    events = []
    tor = FakeTor(events)
    spawn = FakeSpawn(events=events)
    sessions = []
    rpc = FakeRpc()
    import ntd_ip_rotator.vpn_manager as vpn_manager_module

    def fake_ensure(paths_arg, session, **kwargs):
        events.append("provider.fetch")
        sessions.append(session)
        return _save_bundle(paths_arg)

    monkeypatch.setattr(vpn_manager_module, "ensure_provider_config", fake_ensure)
    progress = []
    manager = VpnManager(
        paths,
        tor=tor,
        spawn=spawn,
        openvpn_binary="/usr/sbin/openvpn",
        unshare_binary="/usr/bin/unshare",
        python_executable="/usr/bin/python3",
    )
    manager._rpc = rpc
    try:
        assert manager.start(progress_cb=lambda status: progress.append(status)) is True
        assert tor.start_calls == 1 and tor.stop_calls == 1
        assert tor.is_running is False
        assert events == ["tor.start", "provider.fetch", "tor.stop", "spawn.in"]
        assert len(sessions) == 1
        proxies = sessions[0].proxies
        assert proxies["https"] == "socks5h://127.0.0.1:9050"
        assert proxies["http"] == "socks5h://127.0.0.1:9050"
        assert sessions[0].trust_env is False
        assert manager.is_running is True
        assert manager.provider_name == "RiseupVPN"
        assert manager.gateway is not None
        assert manager.gateway.host in {
            "vpn13-ams.riseup.net",
            "vpn02-par.riseup.net",
        }
        status_command = [call for call in rpc.calls if call[0] == "status"]
        assert status_command
        assert progress and progress[-1].done is True
        assert progress[-1].summary.startswith("Connected through RiseupVPN")
    finally:
        manager.stop()
    assert manager.is_running is False


def test_start_skips_provider_bootstrap_when_bundle_exists(tmp_path):
    paths = _paths(tmp_path)
    _save_bundle(paths)
    events = []
    tor = FakeTor(events)
    spawn = FakeSpawn(events=events)
    rpc = FakeRpc()
    import ntd_ip_rotator.vpn_manager as vpn_manager_module

    def fail_ensure(*args, **kwargs):
        raise AssertionError("provider must not be fetched when bundle exists")

    original = vpn_manager_module.ensure_provider_config
    vpn_manager_module.ensure_provider_config = fail_ensure
    manager = VpnManager(paths, tor=tor, spawn=spawn, openvpn_binary="/usr/sbin/openvpn")
    manager._rpc = rpc
    try:
        assert manager.start() is True
        assert tor.start_calls == 0 and tor.stop_calls == 0
        assert events == ["spawn.in"]
    finally:
        vpn_manager_module.ensure_provider_config = original
        manager.stop()


def test_provider_bootstrap_requires_tor_and_never_spawns_without_bundle(tmp_path, monkeypatch):
    paths = _paths(tmp_path)
    spawn = FakeSpawn()
    import ntd_ip_rotator.vpn_manager as vpn_manager_module

    def fail_fetch(*args, **kwargs):
        raise AssertionError("direct provider fetch must never happen")

    monkeypatch.setattr(vpn_manager_module, "ensure_provider_config", fail_fetch)
    manager = VpnManager(paths, tor=None, spawn=spawn)
    with pytest.raises(VpnError) as excinfo:
        manager.start()
    text = str(excinfo.value).lower()
    assert "tor" in text or "configured" in text
    assert spawn.calls == []
    assert manager.is_running is False


def test_provider_bootstrap_tor_failure_never_spawns_and_cleans_up(tmp_path, monkeypatch):
    paths = _paths(tmp_path)
    events = []
    tor = FakeTor(events, fail_start=True)
    spawn = FakeSpawn()
    import ntd_ip_rotator.vpn_manager as vpn_manager_module

    def fail_fetch(*args, **kwargs):
        raise AssertionError("provider fetch must not run after Tor failure")

    monkeypatch.setattr(vpn_manager_module, "ensure_provider_config", fail_fetch)
    manager = VpnManager(paths, tor=tor, spawn=spawn)
    with pytest.raises(VpnError) as excinfo:
        manager.start()
    assert "tor" in str(excinfo.value).lower()
    assert spawn.calls == []
    assert tor.stop_calls >= 1
    assert not (paths.vpn_run_dir / "host.sock").exists()


def test_provider_bootstrap_failure_is_vpn_error_and_stops_tor(tmp_path, monkeypatch):
    paths = _paths(tmp_path)
    events = []
    tor = FakeTor(events)
    spawn = FakeSpawn()
    import ntd_ip_rotator.vpn_manager as vpn_manager_module

    def fail_fetch(*args, **kwargs):
        events.append("provider.fetch")
        from ntd_ip_rotator.vpn_provider import VpnProviderError

        raise VpnProviderError("provider metadata rejected")

    monkeypatch.setattr(vpn_manager_module, "ensure_provider_config", fail_fetch)
    manager = VpnManager(paths, tor=tor, spawn=spawn)
    with pytest.raises(VpnError) as excinfo:
        manager.start()
    assert "metadata" in str(excinfo.value)
    assert events == ["tor.start", "provider.fetch", "tor.stop"]
    assert spawn.calls == []
    assert tor.is_running is False


def _started_manager(paths, spawn, rpc, tor=None):
    manager = VpnManager(
        paths,
        tor=tor,
        spawn=spawn,
        openvpn_binary="/usr/sbin/openvpn",
        unshare_binary="/usr/bin/unshare",
        python_executable="/usr/bin/python3",
    )
    manager._rpc = rpc
    assert manager.start() is True
    return manager


def test_worker_command_and_relay_config_are_isolated_and_fixed(tmp_path):
    paths = _paths(tmp_path)
    _save_bundle(paths)
    spawn = FakeSpawn()
    rpc = FakeRpc()
    manager = _started_manager(paths, spawn, rpc)
    try:
        command = spawn.calls[0][0]
        assert command[:7] == [
            "/usr/bin/unshare",
            "--user",
            "--map-root-user",
            "--net",
            "--mount",
            "--propagation",
            "private",
        ]
        assert command[7:11] == [
            "/usr/bin/python3",
            "-m",
            "ntd_ip_rotator.vpn_worker",
            "--run-dir",
        ]
        assert str(paths.vpn_run_dir) in command
        assert "--config" in command and str(paths.vpn_config_file) in command
        assert "--openvpn" in command and "/usr/sbin/openvpn" in command
        kwargs = spawn.calls[0][1]
        assert kwargs["start_new_session"] is True
        assert kwargs["stdin"] is not None
        config = paths.vpn_config_file.read_text()
        assert "dev ntdvpn0" in config
        assert f"remote 127.0.0.1 {PROVIDER_RELAY_PORT}" in config
        assert "proto udp4" in config
        # Host side relay talks UDP to the provider gateway IP, not loopback.
        assert manager._relay_target(manager.gateway) == (
            manager.gateway.ip_address,
            1194,
        )
    finally:
        manager.stop()


def test_switch_gateway_skips_current_and_fails_closed_on_error(tmp_path):
    paths = _paths(tmp_path)
    _save_bundle(paths)
    spawn = FakeSpawn(fail_on_call=2)
    rpc = FakeRpc()
    manager = _started_manager(paths, spawn, rpc)
    first = manager.gateway
    try:
        assert first.host == "vpn13-ams.riseup.net"
        with pytest.raises(VpnError):
            manager.switch_gateway()
        assert manager.is_running is False
        assert manager.gateway is None
        assert not (paths.vpn_run_dir / "host.sock").exists()
        assert spawn.processes[0].terminated >= 1
    finally:
        manager.stop()


def test_switch_gateway_selects_a_different_gateway_and_cycles(tmp_path):
    paths = _paths(tmp_path)
    _save_bundle(paths)
    spawn = FakeSpawn()
    rpc = FakeRpc()
    manager = _started_manager(paths, spawn, rpc)
    try:
        first = manager.gateway
        manager.switch_gateway()
        second = manager.gateway
        assert second is not None and second.host != first.host
        assert manager.is_running is True
        assert spawn.processes[0].terminated >= 1
        manager.switch_gateway()
        third = manager.gateway
        assert third is not None and third.host != second.host
        assert third.host == first.host
    finally:
        manager.stop()


def test_switch_gateway_requires_at_least_two_and_stops(tmp_path):
    paths = _paths(tmp_path)
    _save_bundle(paths, one_gateway=True)
    spawn = FakeSpawn()
    rpc = FakeRpc()
    manager = _started_manager(paths, spawn, rpc)
    try:
        with pytest.raises(VpnError) as excinfo:
            manager.switch_gateway()
        assert "gateway" in str(excinfo.value).lower()
        assert manager.is_running is False
    finally:
        manager.stop()


def test_fetch_exit_info_validates_public_ip_and_marks_vpn_source(tmp_path):
    paths = _paths(tmp_path)
    _save_bundle(paths)
    rpc = FakeRpc()
    manager = _started_manager(paths, FakeSpawn(), rpc)
    try:
        info = manager.fetch_exit_info()
        assert info.ip == "51.159.197.108"
        assert info.is_tor is False
        assert info.country_code == "FR"
        assert info.city == "Paris"
        assert info.source.startswith("RiseupVPN tunnel exit")
        assert "ipwho.is" in info.source
        checker = VpnExitChecker(manager)
        assert checker.fetch().ip == "51.159.197.108"

        for bad_ip in ("10.0.0.8", "127.0.0.1", "not-an-ip", ""):
            rpc.exit_payload["ip"] = bad_ip
            with pytest.raises(VpnError):
                manager.fetch_exit_info()
        rpc.exit_payload = {"ok": True, "ip": 12345}
        with pytest.raises(VpnError):
            manager.fetch_exit_info()
    finally:
        manager.stop()


def test_health_fails_closed_on_rpc_error_not_ready_or_dead_worker(tmp_path):
    paths = _paths(tmp_path)
    _save_bundle(paths)
    rpc = FakeRpc()
    spawn = FakeSpawn()
    manager = _started_manager(paths, spawn, rpc)
    try:
        health = manager.health()
        assert health == VpnHealth(True, True, health.detail)
        assert health.healthy is True

        rpc.error = VpnError("RPC failed")
        health = manager.health()
        assert health.healthy is False
        assert health.alive is False
        assert health.tunnel_ready is False
        assert "RPC failed" in health.detail

        rpc.error = None
        rpc.status = {"ok": True, "ready": False, "tunnel_ready": False}
        health = manager.health()
        assert health.healthy is False
        assert health.alive is False
        assert health.tunnel_ready is False

        rpc.status = {"ok": True, "ready": True, "tunnel_ready": True}
        spawn.processes[0].returncode = 1
        health = manager.health()
        assert health.healthy is False
        assert health.alive is False
        assert "exited" in health.detail.lower()
    finally:
        manager.stop()


def test_rpc_rejects_non_json_and_error_responses(tmp_path):
    paths = _paths(tmp_path)
    manager = VpnManager(paths)
    sock_path = paths.vpn_run_dir / "control.sock"
    responses = [b"not json\n", b'{"ok": false, "error": "bad worker"}\n']
    seen = []
    ready = threading.Event()

    def serve():
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(sock_path))
        listener.listen(1)
        ready.set()
        for response in responses:
            conn, _ = listener.accept()
            with conn:
                data = b""
                while not data.endswith(b"\n"):
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                seen.append(json.loads(data))
                conn.sendall(response)
        listener.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    assert ready.wait(2.0), "Test control socket did not start listening"
    with pytest.raises(VpnError):
        manager._rpc("status", timeout=2.0)
    with pytest.raises(VpnError) as excinfo:
        manager._rpc("status", timeout=2.0)
    assert "bad worker" in str(excinfo.value)
    thread.join(timeout=2.0)
    assert [item["cmd"] for item in seen] == ["status", "status"]


def test_status_snapshot_and_diagnostics_disclose_vpn_not_tor(tmp_path):
    paths = _paths(tmp_path)
    manager = VpnManager(paths, openvpn_binary="/usr/sbin/openvpn", unshare_binary="/usr/bin/unshare")
    assert manager.status() == {
        "provider": "RiseupVPN",
        "running": False,
        "gateway": "",
        "location": "",
        "configured": False,
    }
    _save_bundle(paths)
    status = manager.status()
    assert status["configured"] is True
    assert status["provider"] == "RiseupVPN"
    assert status["running"] is False

    checks = manager.build_diagnostics()
    names = [check.name for check in checks]
    assert any("RiseupVPN" in name for name in names)
    assert any("OpenVPN" in name for name in names)
    assert any("namespaced" in name.lower() or "isolation" in name.lower() for name in names)
    joined = " ".join(check.detail for check in checks)
    assert "RiseupVPN" in joined
    assert "not Tor" in joined
    assert "provider sees" in joined.lower()
    assert "Tor verified" not in joined


def test_health_fails_when_host_relay_stops_even_if_worker_says_ready(tmp_path):
    paths = _paths(tmp_path)
    _save_bundle(paths)
    manager = _started_manager(paths, FakeSpawn(), FakeRpc())
    try:
        manager._relay.close()
        assert manager.health().healthy is False
    finally:
        manager.stop()


def test_gateway_switch_honors_cancel_before_starting_replacement(tmp_path):
    paths = _paths(tmp_path)
    _save_bundle(paths)
    spawn = FakeSpawn()
    manager = _started_manager(paths, spawn, FakeRpc())
    cancel = threading.Event()
    cancel.set()
    try:
        with pytest.raises(VpnError, match="cancel"):
            manager.switch_gateway(cancel_event=cancel)
        assert len(spawn.processes) == 1
        assert manager.is_running is False
    finally:
        manager.stop()


def test_launch_browser_probe_and_netns_helpers(tmp_path, monkeypatch):
    paths = _paths(tmp_path)
    _save_bundle(paths)
    rpc = FakeRpc()
    spawn = FakeSpawn()
    manager = _started_manager(paths, spawn, rpc)
    try:
        result = manager.launch_browser(["/usr/bin/google-chrome", "--no-proxy-server"], {"HOME": "/tmp"}, "/tmp/chrome.log")
        assert result["pid"] == 7777
        launch_call = [c for c in rpc.calls if c[0] == "launch_browser"][-1]
        assert launch_call[1]["args"] == ["/usr/bin/google-chrome", "--no-proxy-server"]
        assert "log_path" in launch_call[1]

        probe = manager.run_browser_probe(
            {"path": "/usr/bin/google-chrome", "name": "Google Chrome", "version": "158", "kind": "chrome"},
            "/tmp/probe-profile",
            "51.159.197.108",
            timeout=30.0,
        )
        assert probe["passed"] is True
        probe_call = [c for c in rpc.calls if c[0] == "probe_browser"][-1]
        assert probe_call[1]["expected_exit_ip"] == "51.159.197.108"
        assert manager.cancel_browser_probe() is True
        assert any(c[0] == "cancel_probe" for c in rpc.calls)

        worker_pid = spawn.processes[0].pid

        def fake_readlink(path):
            if path == f"/proc/{worker_pid}/ns/net":
                return "net:[4026539999]"
            if path == "/proc/9001/ns/net":
                return "net:[4026539999]"
            if path == "/proc/9002/ns/net":
                return "net:[4026531111]"
            raise FileNotFoundError(path)

        monkeypatch.setattr("ntd_ip_rotator.vpn_manager.os.readlink", fake_readlink)
        assert manager.current_netns() == "net:[4026539999]"
        assert manager.process_in_current_netns(9001) is True
        assert manager.process_in_current_netns(9002) is False
        assert manager.process_in_current_netns(9003) is False
    finally:
        manager.stop()
    assert manager.current_netns() == ""
    assert manager.process_in_current_netns(9001) is False
