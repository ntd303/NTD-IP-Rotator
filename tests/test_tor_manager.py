"""Tor manager configuration and safety helpers."""

from __future__ import annotations

import socket
import stat

import pytest

from ntd_ip_rotator.diagnostics import DiagnosticCheck, build_diagnostics_report
from ntd_ip_rotator.paths import AppPaths
from ntd_ip_rotator.tor_manager import (
    TorError,
    TorManager,
    parse_bootstrap_phase,
    read_torrc_directives,
)


@pytest.fixture()
def paths(tmp_path):
    p = AppPaths.from_roots(tmp_path / "cfg", tmp_path / "data")
    p.ensure()
    return p


def test_parse_bootstrap_phase_full_and_partial():
    done = parse_bootstrap_phase(
        'PROGRESS=100 TAG=done SUMMARY="Done"'
    )
    assert (done.progress, done.tag, done.summary, done.done) == (100, "done", "Done", True)

    mid = parse_bootstrap_phase(
        'PROGRESS=45 TAG=requesting_descriptors SUMMARY="Asking for relay descriptors"'
    )
    assert mid.progress == 45
    assert mid.tag == "requesting_descriptors"
    assert mid.summary == "Asking for relay descriptors"
    assert mid.done is False

    empty = parse_bootstrap_phase("")
    assert empty.progress == 0
    assert empty.done is False


def test_torrc_is_loopback_only_with_cookie_auth(paths):
    manager = TorManager(paths, tor_binary="/usr/sbin/tor")
    content = manager.torrc_content()
    assert "SocksPort 127.0.0.1:9050" in content
    assert "ControlPort 127.0.0.1:9051" in content
    assert "CookieAuthentication 1" in content
    assert "CookieAuthFileGroupReadable 0" in content
    assert f"DataDirectory {paths.tor_data_dir}" in content
    assert f"CookieAuthFile {paths.cookie_file}" in content
    assert f"Log notice file {paths.tor_log}" in content
    assert "ClientOnly 1" in content
    assert "SocksPolicy accept 127.0.0.1" in content
    assert "SocksPolicy reject *" in content
    assert "0.0.0.0" not in content
    assert "ControlPort 0." not in content
    assert "HashedControlPassword" not in content


def test_ensure_config_writes_secure_file_and_backs_up_changes(paths):
    manager = TorManager(paths, tor_binary="/usr/sbin/tor")
    assert manager.ensure_config() is True
    assert manager.ensure_config() is False
    assert stat.S_IMODE(paths.torrc.stat().st_mode) == 0o600
    assert stat.S_IMODE(paths.tor_data_dir.stat().st_mode) == 0o700
    assert list(paths.backups_dir.glob("torrc.*")) == []

    paths.torrc.write_text("# hand-edited\nControlPort 0.0.0.0:9999\n")
    assert manager.ensure_config() is True
    backups = list(paths.backups_dir.glob("torrc.bak-*"))
    assert len(backups) == 1
    assert "hand-edited" in backups[0].read_text()
    assert stat.S_IMODE(backups[0].stat().st_mode) == 0o600
    assert "0.0.0.0" not in paths.torrc.read_text()


def test_port_probe_ignores_time_wait_after_recent_tor_traffic():
    from ntd_ip_rotator.tor_manager import _port_in_use

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    client = socket.create_connection(("127.0.0.1", port), timeout=2)
    accepted, _ = server.accept()
    # Close the server side first so the port enters TIME_WAIT.
    accepted.close()
    client.recv(1)
    client.close()
    server.close()
    assert _port_in_use("127.0.0.1", port) is False


def test_start_refuses_when_socks_port_is_already_in_use(paths):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    busy_port = sock.getsockname()[1]

    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    free_control = probe.getsockname()[1]
    probe.close()
    try:
        manager = TorManager(paths, socks_port=busy_port, control_port=free_control,
                             tor_binary="/bin/false")
        with pytest.raises(TorError) as excinfo:
            manager.start(timeout=2)
        assert str(busy_port) in str(excinfo.value)
        assert "already in use" in str(excinfo.value).lower()
        assert manager.is_running is False
        assert manager.is_connected is False
    finally:
        sock.close()


def test_read_torrc_directives_ignores_comments_and_keeps_multiple_values(tmp_path):
    torrc = tmp_path / "torrc"
    torrc.write_text(
        "# comment\n"
        "SocksPort 9050\n"
        "socksport 127.0.0.1:9150\n"
        "\n"
        "ControlPort 127.0.0.1:9051 # inline\n"
        "CookieAuthentication 1\n"
        "  HashedControlPassword deadbeef  \n"
    )
    directives = read_torrc_directives(torrc)
    assert directives["socksport"] == ["9050", "127.0.0.1:9150"]
    assert directives["controlport"] == ["127.0.0.1:9051"]
    assert directives["cookieauthentication"] == ["1"]
    assert directives["hashedcontrolpassword"] == ["deadbeef"]
    assert read_torrc_directives(tmp_path / "missing") == {}


def test_diagnostics_report_is_readable_and_actionable():
    checks = [
        DiagnosticCheck("Tor binary", "ok", "/usr/sbin/tor 0.4.9.12"),
        DiagnosticCheck("Control port", "error", "127.0.0.1:9051 is not listening"),
        DiagnosticCheck("Chrome", "warn", "Chromium not installed"),
    ]
    report = build_diagnostics_report(checks, generated_at=1700000000.0, app_version="1.0.0")
    assert "NTD IP Rotator Diagnostics" in report
    assert "Version: 1.0.0" in report
    assert "[OK] Tor binary: /usr/sbin/tor 0.4.9.12" in report
    assert "[ERROR] Control port: 127.0.0.1:9051 is not listening" in report
    assert "[WARN] Chrome: Chromium not installed" in report
    assert "Recovery:" in report


def test_diagnostics_default_version_matches_running_application():
    from ntd_ip_rotator import __version__

    report = build_diagnostics_report([], generated_at=1700000000.0)
    assert f"Version: {__version__}\n" in report


def test_stale_pid_cleanup_only_targets_own_torrc(paths, monkeypatch):
    manager = TorManager(paths, tor_binary="/usr/sbin/tor")
    # A pid file pointing at an unrelated process must never be signalled.
    paths.tor_data_dir.mkdir(parents=True, exist_ok=True)
    manager.pid_file.write_text("1\n")
    called = []
    monkeypatch.setattr(manager, "_pid_matches_own_tor", lambda pid: False)
    assert manager._cleanup_stale_process() is False
    assert called == []
    assert manager.pid_file.exists() is False


class _HealthProcess:
    def __init__(self, code=None):
        self._code = code

    def poll(self):
        return self._code

    @property
    def returncode(self):
        return self._code


class _HealthController:
    def __init__(self, info, circuits=None):
        self.info = info
        self.circuits = circuits or []
        self.asked = []

    def is_alive(self):
        return True

    def get_info(self, key, default=""):
        self.asked.append(key)
        if key not in self.info:
            raise RuntimeError(f"unrecognized GETINFO keyword: {key}")
        return self.info[key]

    def get_circuits(self):
        return list(self.circuits)


def test_health_queries_status_circuit_established_key(paths):
    manager = TorManager(paths, tor_binary="/usr/sbin/tor")
    manager._process = _HealthProcess()
    controller = _HealthController(
        {
            "status/bootstrap-phase": 'NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY="Done"',
            "status/circuit-established": "1",
        }
    )
    manager._controller = controller
    health = manager.health()
    assert health.healthy is True
    assert health.circuit_established is True
    assert "status/circuit-established" in controller.asked


def test_health_reports_no_circuits_when_not_established(paths):
    manager = TorManager(paths, tor_binary="/usr/sbin/tor")
    manager._process = _HealthProcess()
    manager._controller = _HealthController(
        {
            "status/bootstrap-phase": "NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY=\"Done\"",
            "status/circuit-established": "0",
        }
    )
    health = manager.health()
    assert health.alive is True
    assert health.bootstrapped is True
    assert health.circuit_established is False
    assert health.healthy is False
    assert health.detail == "No active circuits"


def test_health_falls_back_to_built_circuits_when_key_missing(paths):
    from types import SimpleNamespace

    manager = TorManager(paths, tor_binary="/usr/sbin/tor")
    manager._process = _HealthProcess()
    manager._controller = _HealthController(
        {
            "status/bootstrap-phase": 'PROGRESS=100 TAG=done SUMMARY="Done"',
        },
        circuits=[SimpleNamespace(status="LAUNCHED"), SimpleNamespace(status="BUILT")],
    )
    health = manager.health()
    assert health.circuit_established is True
    assert health.healthy is True


def test_health_detects_dead_process(paths):
    manager = TorManager(paths, tor_binary="/usr/sbin/tor")
    manager._process = _HealthProcess(code=1)
    health = manager.health()
    assert health.alive is False
    assert health.healthy is False
    assert "exited unexpectedly" in health.detail
