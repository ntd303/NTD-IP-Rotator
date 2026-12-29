"""Isolated RiseupVPN namespace worker.

This module is intentionally started only through ``VpnManager`` with
``unshare --user --map-root-user --net --mount --propagation private``. It
runs OpenVPN against a loopback relay, serves a small JSON control socket and
launches Chrome in a nested unprivileged user namespace. It never edits the
host's routes or DNS: both live only inside the child network/mount namespace.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import shutil
import signal
import socket
import selectors
import subprocess
import sys
import threading
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any, Sequence

import requests

from .chrome_manager import BrowserInfo, _terminate_process
from .vpn_browser import (
    VPN_DNS_SERVER,
    VPN_INTERFACE,
    run_vpn_browser_probe,
    verify_vpn_namespace,
)
from .vpn_provider import build_openvpn_config, VpnProviderError

WORKER_SOCKET = "worker.sock"
HOST_SOCKET = "host.sock"
CONTROL_SOCKET = "control.sock"
OPENVPN_LOG = "openvpn.log"
RESOLVER_FILE = "resolv.conf"
VPN_RELAY_PORT = 16999
MAX_RPC_BYTES = 4 * 1024 * 1024
OPENVPN_INIT_MARKER = "Initialization Sequence Completed"
_LOOPBACK_INTERFACE = "lo"
_PROXY_ENV_KEYS = {
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "socks_proxy",
    "ftp_proxy",
}


class WorkerError(RuntimeError):
    """The isolated worker cannot safely start or continue."""


def _emit_worker_error(message: str) -> None:
    try:
        print(f"RiseupVPN worker error: {message}", file=sys.stderr, flush=True)
    except Exception:
        pass


def _run_checked(command: Sequence[str], *, timeout: float = 8.0) -> str:
    try:
        proc = subprocess.run(
            list(command),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise WorkerError(f"Command failed: {command[0]}: {exc}") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip().splitlines()
        suffix = f": {detail[-1]}" if detail else ""
        raise WorkerError(
            f"Command failed ({proc.returncode}): {' '.join(command)}{suffix}"
        )
    return proc.stdout or ""


def _ip_json(*args: str) -> Any:
    ip_binary = shutil.which("ip") or "/usr/sbin/ip"
    output = _run_checked([ip_binary, *args])
    try:
        return json.loads(output)
    except ValueError as exc:
        raise WorkerError("ip command returned invalid JSON.") from exc


def _interface_names() -> list[str]:
    links = _ip_json("-j", "link", "show")
    if not isinstance(links, list):
        raise WorkerError("ip link output was not a list.")
    names = {
        str(link["ifname"])
        for link in links
        if isinstance(link, dict) and isinstance(link.get("ifname"), str)
    }
    return sorted(names)


def _verify_only_interfaces(expected: Sequence[str]) -> None:
    names = _interface_names()
    wanted = sorted(expected)
    if names != wanted:
        raise WorkerError(
            f"Unexpected network namespace interfaces {names}; expected only {wanted}."
        )


def _configure_tunnel_network() -> list[str]:
    """Verify links, install the default route and verify public/DNS routes."""
    _verify_only_interfaces([_LOOPBACK_INTERFACE, VPN_INTERFACE])
    ip_binary = shutil.which("ip") or "/usr/sbin/ip"
    _run_checked([ip_binary, "route", "replace", "default", "dev", VPN_INTERFACE])
    for target in ("1.1.1.1", VPN_DNS_SERVER):
        routes = _ip_json("-j", "route", "get", target)
        if not isinstance(routes, list) or not routes:
            raise WorkerError(f"No route found for {target} inside VPN namespace.")
        first = routes[0] if isinstance(routes[0], dict) else {}
        if first.get("dev") != VPN_INTERFACE:
            raise WorkerError(
                f"Route for {target} uses {first.get('dev')!r}, expected {VPN_INTERFACE}."
            )
    namespace_ok, names, detail = verify_vpn_namespace()
    if not namespace_ok:
        raise WorkerError(f"VPN namespace verification failed: {detail}")
    return names


def _validate_config(config_path: Path) -> str:
    try:
        text = config_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise WorkerError(f"Could not read provider OpenVPN config: {exc}") from exc
    if len(text) > 1024 * 1024 or "\0" in text:
        raise WorkerError("Provider OpenVPN config is invalid.")
    try:
        metadata = json.loads(
            config_path.with_name("provider.json").read_text(encoding="utf-8")
        )
        if not isinstance(metadata, dict):
            raise ValueError("Provider metadata is not an object")
        expected = build_openvpn_config(
            metadata.get("openvpn_options"),
            config_path.with_name("provider-ca.crt"),
            config_path.with_name("client.pem"),
        )
    except (OSError, ValueError, TypeError, VpnProviderError) as exc:
        raise WorkerError("Could not validate canonical provider configuration.") from exc
    if text != expected:
        raise WorkerError("Provider OpenVPN config differs from the canonical isolated settings.")
    return text


def _install_resolver(run_dir: Path) -> None:
    resolver = run_dir / RESOLVER_FILE
    try:
        resolver.unlink(missing_ok=True)
        resolver.write_text(
            f"nameserver {VPN_DNS_SERVER}\noptions timeout:2 attempts:2\n",
            encoding="utf-8",
        )
        os.chmod(resolver, 0o400)
    except OSError as exc:
        raise WorkerError(f"Could not prepare namespace resolver file: {exc}") from exc
    mount_binary = shutil.which("mount") or "/usr/bin/mount"
    _run_checked([mount_binary, "--bind", str(resolver), "/etc/resolv.conf"])


def _safe_environment(extra: dict[str, Any] | None = None) -> dict[str, str]:
    env = {
        str(key): str(value)
        for key, value in os.environ.items()
        if str(key).lower() not in _PROXY_ENV_KEYS
        and not str(key).startswith("LD_")
    }
    if extra:
        for key, value in extra.items():
            if not isinstance(key, str) or not isinstance(value, str):
                continue
            if key.lower() in _PROXY_ENV_KEYS or key.startswith("LD_"):
                continue
            env[key] = value
    return env


def _validate_browser_args(args: Any) -> list[str]:
    if not isinstance(args, list) or not args:
        raise WorkerError("Browser launch args must be a non-empty list.")
    if not all(isinstance(item, str) and item for item in args):
        raise WorkerError("Browser launch args must be non-empty strings.")
    executable = args[0]
    if not Path(executable).is_file() or not os.access(executable, os.X_OK):
        raise WorkerError("Browser executable is missing or not executable.")
    forbidden = (
        "--proxy-server",
        "--proxy-bypass-list",
        "--host-resolver-rules",
        "--force-webrtc-ip-handling-policy",
    )
    for arg in args[1:]:
        if any(arg == prefix or arg.startswith(prefix + "=") for prefix in forbidden):
            raise WorkerError("Tor proxy flags cannot be used in the VPN namespace browser.")
        if "disable_non_proxied_udp" in arg:
            raise WorkerError("Tor WebRTC flags cannot be used in the VPN namespace browser.")
    if "--no-proxy-server" not in args:
        raise WorkerError("VPN browser launch must include --no-proxy-server.")
    if "--webrtc-ip-handling-policy=default_public_interface_only" not in args:
        raise WorkerError("VPN browser launch is missing the WebRTC interface policy.")
    if not any(arg.startswith("--user-data-dir=") for arg in args):
        raise WorkerError("VPN browser launch must use an isolated profile.")
    return list(args)


class WorkerUdpRelay:
    """Worker-side 127.0.0.1:16999 UDP <-> AF_UNIX worker.sock bridge."""

    def __init__(
        self,
        run_dir: Path,
        *,
        loopback_port: int = VPN_RELAY_PORT,
    ) -> None:
        self.run_dir = Path(run_dir)
        self.worker_socket = self.run_dir / WORKER_SOCKET
        self.host_socket = self.run_dir / HOST_SOCKET
        self.loopback_port = int(loopback_port)
        self._stop = threading.Event()
        self._closed = False
        self._peer: tuple[str, int] | None = None
        self._thread: threading.Thread | None = None
        self._unix: socket.socket | None = None
        self._udp: socket.socket | None = None

    def start(self) -> None:
        self.run_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(self.run_dir, 0o700)
        except OSError:
            pass
        self.worker_socket.unlink(missing_ok=True)
        unix = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            unix.bind(str(self.worker_socket))
            os.chmod(self.worker_socket, 0o600)
            udp.bind(("127.0.0.1", self.loopback_port))
        except OSError as exc:
            unix.close()
            udp.close()
            self.worker_socket.unlink(missing_ok=True)
            raise WorkerError(f"Could not bind worker relay: {exc}") from exc
        self._unix = unix
        self._udp = udp
        self._thread = threading.Thread(
            target=self._loop, name="ntd-vpn-worker-relay", daemon=True
        )
        self._thread.start()

    def _loop(self) -> None:
        assert self._unix is not None and self._udp is not None
        with selectors.DefaultSelector() as selector:
            selector.register(self._unix, selectors.EVENT_READ, "unix")
            selector.register(self._udp, selectors.EVENT_READ, "udp")
            while not self._stop.is_set():
                try:
                    events = selector.select(0.2)
                except OSError:
                    if self._stop.is_set():
                        break
                    continue
                for key, _ in events:
                    try:
                        if key.data == "unix":
                            data, sender = self._unix.recvfrom(65535)
                            if str(sender) != str(self.host_socket):
                                continue
                            if self._peer is not None:
                                self._udp.sendto(data, self._peer)
                        else:
                            data, peer = self._udp.recvfrom(65535)
                            self._peer = peer
                            self._unix.sendto(data, str(self.host_socket))
                    except OSError:
                        if self._stop.is_set():
                            break

    @property
    def is_alive(self) -> bool:
        return bool(
            not self._closed and not self._stop.is_set()
            and self._thread is not None and self._thread.is_alive()
        )

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._stop.set()
        for sock in (self._unix, self._udp):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        self.worker_socket.unlink(missing_ok=True)


def _fetch_exit_info() -> dict[str, Any]:
    """Fetch the VPN exit IP and optional geo data inside the namespace."""
    session = requests.Session()
    session.trust_env = False
    session.proxies = {"http": "", "https": "", "no_proxy": "*"}
    session.headers.update(
        {
            "Accept": "application/json",
            "Cache-Control": "no-cache",
            "User-Agent": "NTD-IP-Rotator/1.1 (RiseupVPN tunnel check)",
        }
    )
    endpoints = (
        ("ipwho.is", "https://ipwho.is/"),
        ("ifconfig.co", "https://ifconfig.co/json"),
        ("ipify.org", "https://api.ipify.org?format=json"),
    )
    errors: list[str] = []
    for name, url in endpoints:
        try:
            response = session.get(url, timeout=(5.0, 12.0))
            if int(getattr(response, "status_code", 0) or 0) not in range(200, 300):
                errors.append(f"{name} returned HTTP {getattr(response, 'status_code', '?')}")
                continue
            payload = response.json()
        except Exception as exc:
            errors.append(f"{name} failed: {exc}")
            continue
        if not isinstance(payload, dict) or payload.get("success") is False:
            errors.append(f"{name} returned an invalid response")
            continue
        raw_ip = payload.get("ip")
        if not isinstance(raw_ip, str):
            errors.append(f"{name} returned no IP")
            continue
        try:
            address = ipaddress.ip_address(raw_ip.strip())
        except ValueError:
            errors.append(f"{name} returned an invalid IP")
            continue
        if not address.is_global or address.is_multicast:
            errors.append(f"{name} returned a non-public IP")
            continue

        def text(*keys: str) -> str:
            for key in keys:
                value = payload.get(key)
                if isinstance(value, str) and value.strip():
                    cleaned = "".join(
                        ch for ch in value.strip() if ord(ch) >= 32 and ord(ch) != 127
                    )
                    if cleaned:
                        return cleaned[:160]
            return ""

        org = text("org")
        if not org and isinstance(payload.get("connection"), dict):
            raw_org = payload["connection"].get("org")
            if isinstance(raw_org, str):
                org = "".join(
                    ch for ch in raw_org.strip() if ord(ch) >= 32 and ord(ch) != 127
                )[:160]
        return {
            "ip": address.compressed,
            "country_code": text("country_code", "country_iso"),
            "country": text("country"),
            "region": text("region", "region_name"),
            "city": text("city"),
            "org": org,
            "source_detail": name,
        }
    raise WorkerError(
        "Could not confirm a public exit IP through the RiseupVPN tunnel"
        + (": " + "; ".join(errors[-3:]) if errors else ".")
    )


class VpnWorkerRuntime:
    """State and JSON-RPC handlers for one namespace worker."""

    def __init__(
        self,
        run_dir: Path,
        config_path: Path,
        openvpn_binary: str,
        *,
        startup_timeout: float = 60.0,
    ) -> None:
        self.run_dir = Path(run_dir)
        self.config_path = Path(config_path)
        self.openvpn_binary = str(openvpn_binary)
        self.startup_timeout = max(2.0, float(startup_timeout))
        self.control_path = self.run_dir / CONTROL_SOCKET
        self.shutdown_event = threading.Event()
        self._lock = threading.RLock()
        self._openvpn: subprocess.Popen[bytes] | None = None
        self._browsers: list[subprocess.Popen[bytes]] = []
        self._ready = False
        self._ready_at: float | None = None
        self._interfaces: list[str] = []
        self._active_probe_cancel: threading.Event | None = None
        self._relay: WorkerUdpRelay | None = None
        self._listener: socket.socket | None = None
        self._listener_thread: threading.Thread | None = None

    # -------------------------------------------------------------- lifecycle
    def _start_control_server(self) -> None:
        self.control_path.unlink(missing_ok=True)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            listener.bind(str(self.control_path))
            os.chmod(self.control_path, 0o600)
            listener.listen(16)
            listener.settimeout(0.2)
        except OSError as exc:
            listener.close()
            self.control_path.unlink(missing_ok=True)
            raise WorkerError(f"Could not bind worker control socket: {exc}") from exc
        self._listener = listener
        self._listener_thread = threading.Thread(
            target=self._accept_loop, name="ntd-vpn-control", daemon=True
        )
        self._listener_thread.start()

    def _accept_loop(self) -> None:
        listener = self._listener
        if listener is None:
            return
        while not self.shutdown_event.is_set():
            try:
                conn, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(
                target=self._handle_connection,
                args=(conn,),
                name="ntd-vpn-rpc",
                daemon=True,
            ).start()

    def _handle_connection(self, conn: socket.socket) -> None:
        with conn:
            try:
                conn.settimeout(4.0)
                data = b""
                while b"\n" not in data and len(data) <= MAX_RPC_BYTES:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                if len(data) > MAX_RPC_BYTES:
                    raise WorkerError("Control request is too large.")
                line = data.split(b"\n", 1)[0]
                request = json.loads(line.decode("utf-8"))
                if not isinstance(request, dict) or not isinstance(request.get("cmd"), str):
                    raise WorkerError("Control request is invalid.")
                command = request["cmd"]
                if command == "shutdown":
                    conn.sendall(b'{"ok": true}\n')
                    self.request_shutdown()
                    return
                response = self._dispatch(command, request)
            except Exception as exc:
                response = {"ok": False, "error": str(exc) or type(exc).__name__}
            try:
                payload = json.dumps(response, ensure_ascii=False).encode("utf-8") + b"\n"
                if len(payload) > MAX_RPC_BYTES:
                    payload = json.dumps(
                        {"ok": False, "error": "Worker response is too large."}
                    ).encode("utf-8") + b"\n"
                conn.sendall(payload)
            except OSError:
                pass

    def _dispatch(self, command: str, request: dict[str, Any]) -> dict[str, Any]:
        if command == "status":
            return self.status()
        if command == "exit_ip":
            if not self._is_ready():
                raise WorkerError("RiseupVPN tunnel is not ready.")
            data = _fetch_exit_info()
            return {"ok": True, **data}
        if command == "launch_browser":
            return self.launch_browser(
                request.get("args"),
                request.get("env"),
                request.get("log_path"),
            )
        if command == "probe_browser":
            return self.run_browser_probe(request)
        if command == "cancel_probe":
            cancelled = self.cancel_probe()
            return {"ok": True, "cancelled": cancelled}
        raise WorkerError(f"Unknown worker command: {command}")

    def _is_ready(self) -> bool:
        return bool(self.status()["ready"])

    def status(self) -> dict[str, Any]:
        with self._lock:
            proc = self._openvpn
            openvpn_running = proc is not None and proc.poll() is None
            ready = bool(
                self._ready and openvpn_running and not self.shutdown_event.is_set()
            )
            relay = self._relay
        detail = ""
        if ready:
            network_ok, names, detail = verify_vpn_namespace()
            relay_ok = relay is not None and relay.is_alive
            with self._lock:
                self._interfaces = names
                if not network_ok or not relay_ok:
                    self._ready = False
                    self.shutdown_event.set()
                    if not relay_ok:
                        detail = "VPN namespace UDP relay is not running"
                ready = bool(self._ready and not self.shutdown_event.is_set())
        with self._lock:
            uptime = (
                max(0.0, time.monotonic() - self._ready_at)
                if ready and self._ready_at is not None
                else 0.0
            )
            return {
                "ok": True,
                "ready": ready,
                "tunnel_ready": ready,
                "interfaces": list(self._interfaces),
                "openvpn_running": openvpn_running,
                "uptime_seconds": round(uptime, 3),
                "detail": detail,
            }

    def mark_ready(self, interfaces: Sequence[str]) -> None:
        with self._lock:
            self._interfaces = list(interfaces)
            self._ready = True
            self._ready_at = time.monotonic()

    def request_shutdown(self) -> None:
        self.shutdown_event.set()

    # --------------------------------------------------------------- handlers
    def launch_browser(
        self,
        args: Any,
        env: Any,
        log_path: Any,
    ) -> dict[str, Any]:
        if not self._is_ready():
            raise WorkerError("RiseupVPN tunnel is not ready.")
        clean_args = _validate_browser_args(args)
        if env is not None and not isinstance(env, dict):
            raise WorkerError("Browser environment must be an object.")
        if not isinstance(log_path, str) or not log_path or "\0" in log_path:
            raise WorkerError("Browser log path is invalid.")
        log_file = Path(log_path)
        if not log_file.parent.is_dir():
            raise WorkerError("Browser log directory does not exist.")
        unshare = shutil.which("unshare") or "/usr/bin/unshare"
        if not Path(unshare).is_file():
            raise WorkerError("unshare is required to launch the VPN browser.")
        command = [
            unshare,
            "--user",
            "--map-user=1000",
            "--map-group=1000",
            "--",
            *clean_args,
        ]
        browser_env = _safe_environment(env if isinstance(env, dict) else None)
        try:
            handle = log_file.open("ab", buffering=0)
        except OSError as exc:
            raise WorkerError(f"Could not open browser log: {exc}") from exc
        try:
            proc = subprocess.Popen(
                command,
                stdin=subprocess.DEVNULL,
                stdout=handle,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                close_fds=True,
                env=browser_env,
            )
        except OSError as exc:
            raise WorkerError(f"Could not launch VPN browser: {exc}") from exc
        finally:
            handle.close()
        with self._lock:
            self._browsers = [p for p in self._browsers if p.poll() is None]
            self._browsers.append(proc)
        return {"ok": True, "pid": proc.pid, "running": proc.poll() is None}

    def run_browser_probe(self, request: dict[str, Any]) -> dict[str, Any]:
        if not self._is_ready():
            raise WorkerError("RiseupVPN tunnel is not ready.")
        raw_browser = request.get("browser")
        if not isinstance(raw_browser, dict):
            raise WorkerError("Browser probe metadata is missing.")
        browser = BrowserInfo(
            path=str(raw_browser.get("path") or ""),
            name=str(raw_browser.get("name") or ""),
            version=str(raw_browser.get("version") or ""),
            kind=str(raw_browser.get("kind") or ""),
        )
        profile = request.get("profile_dir")
        if not isinstance(profile, str) or not profile or "\0" in profile:
            raise WorkerError("Browser probe profile directory is invalid.")
        expected = request.get("expected_exit_ip")
        if not isinstance(expected, str):
            raise WorkerError("Browser probe expected exit IP is missing.")
        try:
            timeout = float(request.get("timeout", 45.0))
        except (TypeError, ValueError) as exc:
            raise WorkerError("Browser probe timeout is invalid.") from exc
        cancel = threading.Event()
        with self._lock:
            previous = self._active_probe_cancel
            if previous is not None:
                previous.set()
            self._active_probe_cancel = cancel
        try:
            result = run_vpn_browser_probe(
                browser,
                Path(profile),
                expected,
                timeout=timeout,
                cancel_event=cancel,
            )
            return {"ok": True, "result": asdict(result)}
        finally:
            with self._lock:
                if self._active_probe_cancel is cancel:
                    self._active_probe_cancel = None

    def cancel_probe(self) -> bool:
        with self._lock:
            cancel = self._active_probe_cancel
        if cancel is None:
            return False
        cancel.set()
        return True

    # ------------------------------------------------------------------- run
    def _start_openvpn(self) -> subprocess.Popen[bytes]:
        binary = self.openvpn_binary
        if not Path(binary).is_file() or not os.access(binary, os.X_OK):
            raise WorkerError("OpenVPN binary is missing or not executable.")
        log_path = self.run_dir / OPENVPN_LOG
        try:
            log_path.unlink(missing_ok=True)
            handle = log_path.open("wb", buffering=0)
            os.chmod(log_path, 0o600)
        except OSError as exc:
            raise WorkerError(f"Could not open OpenVPN log: {exc}") from exc
        try:
            proc = subprocess.Popen(
                [
                    binary,
                    "--config",
                    str(self.config_path),
                    "--dev-type",
                    "tun",
                    "--disable-dco",
                ],
                stdin=subprocess.DEVNULL,
                stdout=handle,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                close_fds=True,
            )
        except OSError as exc:
            raise WorkerError(f"Could not launch OpenVPN: {exc}") from exc
        finally:
            handle.close()
        with self._lock:
            self._openvpn = proc

        deadline = time.monotonic() + self.startup_timeout
        while time.monotonic() < deadline:
            if self.shutdown_event.is_set():
                raise WorkerError("RiseupVPN worker stopped during OpenVPN startup.")
            text = ""
            try:
                text = log_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                pass
            if OPENVPN_INIT_MARKER in text:
                return proc
            code = proc.poll()
            if code is not None:
                tail = text.strip().splitlines()
                detail = f": {tail[-1]}" if tail else ""
                raise WorkerError(
                    f"OpenVPN exited during startup (code {code}){detail}"
                )
            time.sleep(0.1)
        raise WorkerError(
            f"OpenVPN did not finish initializing within {int(self.startup_timeout)} seconds."
        )

    def _terminate_children(self) -> None:
        with self._lock:
            openvpn = self._openvpn
            browsers = list(self._browsers)
            self._browsers.clear()
            probe_cancel = self._active_probe_cancel
        if probe_cancel is not None:
            probe_cancel.set()
        for proc in browsers:
            try:
                _terminate_process(proc, grace=1.5)
            except Exception:
                pass
        if openvpn is not None:
            try:
                _terminate_process(openvpn, grace=2.0)
            except Exception:
                pass
        # Catch a probe Chrome or descendant that was not tracked directly.
        try:
            import psutil

            parent = psutil.Process(os.getpid())
            children = parent.children(recursive=True)
            for child in children:
                try:
                    child.terminate()
                except Exception:
                    pass
            _gone, alive = psutil.wait_procs(children, timeout=1.0)
            for child in alive:
                try:
                    child.kill()
                except Exception:
                    pass
        except Exception:
            pass
        with self._lock:
            self._openvpn = None
            self._ready = False

    def _cleanup(self) -> None:
        self.request_shutdown()
        listener = self._listener
        self._listener = None
        if listener is not None:
            try:
                listener.close()
            except OSError:
                pass
        thread = self._listener_thread
        self._listener_thread = None
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=1.0)
        relay = self._relay
        self._relay = None
        if relay is not None:
            relay.close()
        self._terminate_children()
        self.control_path.unlink(missing_ok=True)
        (self.run_dir / WORKER_SOCKET).unlink(missing_ok=True)

    def run(self) -> int:
        if os.geteuid() != 0:
            raise WorkerError("Worker must run as root inside its user namespace.")
        self.run_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(self.run_dir, 0o700)
        except OSError:
            pass
        _validate_config(self.config_path)
        ip_binary = shutil.which("ip") or "/usr/sbin/ip"
        _run_checked([ip_binary, "link", "set", _LOOPBACK_INTERFACE, "up"])
        # Fail closed before touching /etc/resolv.conf or launching anything:
        # a correctly created network namespace initially has only loopback.
        _verify_only_interfaces([_LOOPBACK_INTERFACE])
        _install_resolver(self.run_dir)
        self._relay = WorkerUdpRelay(self.run_dir)
        self._relay.start()
        self._start_control_server()

        exit_code = 0
        try:
            openvpn = self._start_openvpn()
            interfaces = _configure_tunnel_network()
            self.mark_ready(interfaces)
            while not self.shutdown_event.wait(0.15):
                if openvpn.poll() is not None:
                    code = openvpn.returncode
                    self._emit_exit_detail()
                    raise WorkerError(
                        f"OpenVPN exited unexpectedly (code {code})."
                    )
            if openvpn.poll() is not None:
                code = openvpn.returncode
                if not self.shutdown_event.is_set():
                    raise WorkerError(
                        f"OpenVPN exited unexpectedly (code {code})."
                    )
        except Exception as exc:
            _emit_worker_error(str(exc))
            exit_code = 1
        finally:
            self._cleanup()
        return exit_code

    def _emit_exit_detail(self) -> None:
        try:
            text = (self.run_dir / OPENVPN_LOG).read_text(
                encoding="utf-8", errors="replace"
            )
        except OSError:
            return
        lines = [line for line in text.splitlines() if line.strip()]
        if lines:
            _emit_worker_error(lines[-1])


def worker_main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ntd_ip_rotator.vpn_worker",
        description="Isolated RiseupVPN namespace worker (internal).",
    )
    parser.add_argument("--run-dir", required=True, type=Path)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--openvpn", required=True)
    parser.add_argument("--startup-timeout", type=float, default=60.0)
    args = parser.parse_args(list(argv) if argv is not None else None)

    runtime = VpnWorkerRuntime(
        args.run_dir,
        args.config,
        args.openvpn,
        startup_timeout=args.startup_timeout,
    )

    def handle_signal(_signum, _frame):
        runtime.request_shutdown()

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, handle_signal)
        except (OSError, ValueError):
            pass
    try:
        return runtime.run()
    except Exception as exc:
        _emit_worker_error(str(exc))
        try:
            runtime._cleanup()
        except Exception:
            pass
        return 1


if __name__ == "__main__":
    raise SystemExit(worker_main())
