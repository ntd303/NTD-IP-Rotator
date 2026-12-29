"""Real user/network namespace integration with a fake OpenVPN process.

These tests exercise the actual unshare worker, worker-side UDP relay, worker
control socket and host relay. The fake OpenVPN creates a dummy ntdvpn0 and
proves a datagram round-trip through 127.0.0.1:16999 and the host relay to a
local UDP server standing in for the provider endpoint.
"""

from __future__ import annotations

import hashlib
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from ntd_ip_rotator.paths import AppPaths
from ntd_ip_rotator.vpn_manager import VpnManager
from ntd_ip_rotator.vpn_provider import save_provider_bundle

from test_vpn_provider import _payload


def _namespaces_available():
    if not shutil.which("unshare") or not shutil.which("ip"):
        return False
    try:
        proc = subprocess.run(
            [
                "unshare",
                "--user",
                "--map-root-user",
                "--net",
                "--mount",
                "--propagation",
                "private",
                "true",
            ],
            capture_output=True,
            timeout=8,
        )
    except Exception:
        return False
    return proc.returncode == 0


_NAMESPACES_AVAILABLE = _namespaces_available()
pytestmark = pytest.mark.skipif(
    not _NAMESPACES_AVAILABLE,
    reason="unprivileged user/network/mount namespaces are unavailable",
)


def _paths(tmp_path):
    paths = AppPaths.from_roots(tmp_path / "cfg", tmp_path / "data")
    paths.ensure()
    save_provider_bundle(paths, _payload())
    return paths


def _fake_openvpn(path: Path) -> Path:
    ip = shutil.which("ip") or "/usr/sbin/ip"
    script = f"""#!{sys.executable}
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

stop = False

def _stop(_signum, _frame):
    global stop
    stop = True

signal.signal(signal.SIGTERM, _stop)
signal.signal(signal.SIGINT, _stop)

args = sys.argv[1:]
config = args[args.index("--config") + 1]
assert "--dev-type" in args and "tun" in args
assert "--disable-dco" in args
text = Path(config).read_text(encoding="utf-8")
assert "dev ntdvpn0" in text
assert "remote 127.0.0.1 16999" in text
subprocess.run([{ip!r}, "link", "add", "ntdvpn0", "type", "dummy"], check=True)
subprocess.run([{ip!r}, "link", "set", "ntdvpn0", "up"], check=True)
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(8)
sock.sendto(b"vpn-probe", ("127.0.0.1", 16999))
data, _ = sock.recvfrom(2048)
if data != b"echo:vpn-probe":
    raise SystemExit(4)
print("Initialization Sequence Completed", flush=True)
while not stop:
    time.sleep(0.05)
sock.close()
"""
    path.write_text(script)
    path.chmod(0o700)
    return path


def _provider_echo_server():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(0.2)
    received = []
    stop = threading.Event()

    def run():
        while not stop.is_set():
            try:
                data, peer = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            received.append(data)
            sock.sendto(b"echo:" + data, peer)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return sock, received, stop, thread


@pytest.mark.parametrize("drop_tunnel", [False, True])
def test_real_namespace_start_relay_stop_and_host_safety(tmp_path, drop_tunnel):
    paths = _paths(tmp_path)
    fake_openvpn = _fake_openvpn(tmp_path / "fake-openvpn")
    provider, received, stop_server, server_thread = _provider_echo_server()
    manager = VpnManager(
        paths,
        tor=None,
        openvpn_binary=str(fake_openvpn),
        unshare_binary=shutil.which("unshare"),
        python_executable=sys.executable,
    )
    # Only the test's fake provider target is diverted to loopback. Production
    # uses the public provider gateway IP and UDP port 1194.
    manager._relay_target = lambda gateway: provider.getsockname()

    before_routes = subprocess.check_output(
        ["ip", "-j", "route", "show", "table", "all"], text=True
    )
    before_dns = hashlib.sha256(Path("/etc/resolv.conf").read_bytes()).hexdigest()
    try:
        assert manager.start(timeout=20.0) is True
        health = manager.health()
        assert health.healthy is True
        assert manager.gateway is not None
        assert manager.is_running is True

        status = manager._rpc("status", timeout=3.0)
        assert status["ready"] is True
        assert status["tunnel_ready"] is True
        assert status["interfaces"] == ["lo", "ntdvpn0"]
        assert b"vpn-probe" in received

        worker_pid = manager._process.pid
        assert manager.current_netns()
        assert manager.process_in_current_netns(worker_pid) is True
        assert manager.process_in_current_netns(1) is False

        # Host networking stays untouched while the namespace tunnel is live.
        assert subprocess.check_output(
            ["ip", "-j", "route", "show", "table", "all"], text=True
        ) == before_routes
        assert hashlib.sha256(Path("/etc/resolv.conf").read_bytes()).hexdigest() == before_dns
        counters = manager._relay.counters()
        assert counters["to_provider_datagrams"] >= 1
        assert counters["from_provider_datagrams"] >= 1
        if drop_tunnel:
            subprocess.run([
                "nsenter", "--preserve-credentials", "--target", str(worker_pid),
                "--user", "--net", "--", "ip", "link", "delete", "ntdvpn0",
            ], check=True, capture_output=True)
            status = manager._rpc("status", timeout=3.0)
            assert status["tunnel_ready"] is False
            assert status["ready"] is False
            assert status["interfaces"] == ["lo"]
            assert manager.health().healthy is False
    finally:
        manager.stop()
        stop_server.set()
        provider.close()
        server_thread.join(timeout=2.0)

    assert manager.is_running is False
    assert manager.gateway is None
    assert not (paths.vpn_run_dir / "host.sock").exists()
    assert not (paths.vpn_run_dir / "worker.sock").exists()
    assert not (paths.vpn_run_dir / "control.sock").exists()
    assert subprocess.check_output(
        ["ip", "-j", "route", "show", "table", "all"], text=True
    ) == before_routes
    assert hashlib.sha256(Path("/etc/resolv.conf").read_bytes()).hexdigest() == before_dns
