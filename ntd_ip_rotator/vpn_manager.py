"""Optional RiseupVPN backend: host AF_UNIX relay and namespace worker manager.

The VPN backend is explicit and fail-closed. Encrypted OpenVPN UDP datagrams
are carried by a host-side AF_UNIX relay to the provider gateway; OpenVPN and
Chrome run inside an isolated user/network/mount namespace containing only
loopback and ``ntdvpn0``. Host routes and DNS are never changed.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import selectors
import shutil
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Sequence

import requests

from .diagnostics import DiagnosticCheck
from .models import IpInfo
from .paths import AppPaths
from .tor_manager import BootstrapStatus
from .vpn_provider import (
    PROVIDER_NAME,
    PROVIDER_RELAY_PORT,
    ProviderBundle,
    ProviderGateway,
    VpnProviderError,
    ensure_provider_config,
    load_provider_bundle,
)

LOG = logging.getLogger("ntd.vpn")

PROVIDER_OPENVPN_PORT = 1194
HOST_SOCKET = "host.sock"
WORKER_SOCKET = "worker.sock"
CONTROL_SOCKET = "control.sock"
MAX_RPC_BYTES = 4 * 1024 * 1024
DEFAULT_UNSHARE_FLAGS = (
    "--user",
    "--map-root-user",
    "--net",
    "--mount",
    "--propagation",
    "private",
)


class VpnError(RuntimeError):
    """A RiseupVPN lifecycle, relay, RPC or isolation failure."""


@dataclass(frozen=True)
class VpnHealth:
    alive: bool
    tunnel_ready: bool
    detail: str = ""

    @property
    def healthy(self) -> bool:
        return bool(self.alive and self.tunnel_ready)


class _ConnectedProviderSocket:
    """Connected UDP socket adapter used by the host relay."""

    def __init__(self, target: tuple[str, int]) -> None:
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self._socket.connect(target)
        except OSError:
            self._socket.close()
            raise

    def fileno(self) -> int:
        return self._socket.fileno()

    def sendto(self, data: bytes, _target: tuple[str, int]) -> int:
        return self._socket.send(data)

    def recvfrom(self, bufsize: int) -> tuple[bytes, tuple[str, int]]:
        return self._socket.recvfrom(bufsize)

    def close(self) -> None:
        try:
            self._socket.close()
        except OSError:
            pass


class UnixUdpRelay:
    """Host relay between the worker AF_UNIX socket and provider UDP endpoint.

    Only datagrams whose bound AF_UNIX sender path is exactly
    ``run_dir/worker.sock`` are forwarded to the provider. Datagrams from any
    other sender (including unbound senders) are dropped.
    """

    def __init__(
        self,
        run_dir: Path,
        target: tuple[str, int],
        *,
        provider_io: Any = None,
        select_timeout: float = 0.2,
    ) -> None:
        if not isinstance(target, (tuple, list)) or len(target) != 2:
            raise ValueError("Relay target must be a (host, port) pair.")
        host, port = target
        if not isinstance(host, str) or not host:
            raise ValueError("Relay target host is required.")
        if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
            raise ValueError("Relay target port is out of range.")
        self.run_dir = Path(run_dir)
        self.target = (host, port)
        self.run_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(self.run_dir, 0o700)
        except OSError:
            pass
        self.host_socket = self.run_dir / HOST_SOCKET
        self.worker_socket = self.run_dir / WORKER_SOCKET
        self._select_timeout = max(0.02, float(select_timeout))
        self._lock = threading.Lock()
        self._counters = {
            "to_provider_datagrams": 0,
            "from_provider_datagrams": 0,
        }
        self._closed = False
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._unix: socket.socket | None = None
        self._provider: Any = None

        try:
            self.host_socket.unlink(missing_ok=True)
            unix = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            self._unix = unix
            unix.bind(str(self.host_socket))
            os.chmod(self.host_socket, 0o600)
            if provider_io is None:
                self._provider = _ConnectedProviderSocket(self.target)
            elif callable(provider_io) and not hasattr(provider_io, "fileno"):
                self._provider = provider_io()
            else:
                self._provider = provider_io
        except Exception:
            self._close_sockets()
            self.host_socket.unlink(missing_ok=True)
            raise

        self._thread = threading.Thread(
            target=self._loop, name="ntd-vpn-host-relay", daemon=True
        )
        self._thread.start()

    @property
    def is_alive(self) -> bool:
        thread = self._thread
        return bool(
            not self._closed
            and thread is not None
            and thread.is_alive()
            and not self._stop.is_set()
        )

    def counters(self) -> dict[str, int]:
        with self._lock:
            return dict(self._counters)

    def _increment(self, key: str) -> None:
        with self._lock:
            self._counters[key] += 1

    def _loop(self) -> None:
        unix = self._unix
        provider = self._provider
        if unix is None or provider is None:
            return
        worker_path = str(self.worker_socket)
        with selectors.DefaultSelector() as selector:
            try:
                selector.register(unix, selectors.EVENT_READ, "unix")
                selector.register(provider, selectors.EVENT_READ, "provider")
            except (OSError, ValueError, TypeError) as exc:
                if not self._stop.is_set():
                    LOG.error(
                        "Host VPN relay could not register sockets: %s", exc
                    )
                    self._stop.set()
                return
            while not self._stop.is_set():
                try:
                    events = selector.select(self._select_timeout)
                except OSError:
                    if self._stop.is_set():
                        break
                    continue
                except ValueError:
                    break
                for key, _ in events:
                    if key.data == "unix":
                        try:
                            data, sender = unix.recvfrom(65535)
                        except OSError:
                            if self._stop.is_set():
                                break
                            continue
                        if str(sender) != worker_path:
                            LOG.warning(
                                "Dropping VPN relay datagram from untrusted AF_UNIX sender."
                            )
                            continue
                        try:
                            provider.sendto(data, self.target)
                        except OSError as exc:
                            LOG.debug("VPN relay send to provider failed: %s", exc)
                            continue
                        self._increment("to_provider_datagrams")
                    else:
                        try:
                            data, _addr = provider.recvfrom(65535)
                        except OSError:
                            if self._stop.is_set():
                                break
                            continue
                        self._increment("from_provider_datagrams")
                        try:
                            unix.sendto(data, worker_path)
                        except OSError as exc:
                            LOG.debug("VPN relay reply to worker failed: %s", exc)

    def _close_sockets(self) -> None:
        unix = self._unix
        self._unix = None
        if unix is not None:
            try:
                unix.close()
            except OSError:
                pass
        provider = self._provider
        self._provider = None
        if provider is not None:
            try:
                if hasattr(provider, "close"):
                    provider.close()
                elif hasattr(provider, "fileno"):
                    os.close(provider.fileno())
            except OSError:
                pass

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._stop.set()
        self._close_sockets()
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=2.0)
        self.host_socket.unlink(missing_ok=True)


def _clean_text(value: Any, limit: int = 160) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = "".join(ch for ch in value.strip() if ord(ch) >= 32 and ord(ch) != 127)
    return cleaned[:limit]


class VpnManager:
    """Owns the optional RiseupVPN relay, namespace worker and provider files."""

    provider_name = PROVIDER_NAME

    def __init__(
        self,
        paths: AppPaths,
        *,
        tor: Any = None,
        openvpn_binary: str | None = None,
        unshare_binary: str | None = None,
        python_executable: str | None = None,
        spawn: Callable[..., Any] | None = None,
    ) -> None:
        self.paths = paths
        self.tor = tor
        self._openvpn_binary = openvpn_binary
        self._unshare_binary = unshare_binary
        self._python_executable = python_executable
        self._spawn = spawn or subprocess.Popen
        self._lock = threading.RLock()
        self._process: Any = None
        self._relay: UnixUdpRelay | None = None
        self._gateway: ProviderGateway | None = None
        self._bundle: ProviderBundle | None = None
        self._started_at: float | None = None
        self._worker_log_path = Path(paths.vpn_run_dir) / "worker.log"
        self.paths.ensure()

    # ------------------------------------------------------------- properties
    @property
    def is_running(self) -> bool:
        with self._lock:
            proc = self._process
            relay = self._relay
            return bool(
                proc is not None
                and proc.poll() is None
                and relay is not None
                and relay.is_alive
            )

    @property
    def gateway(self) -> ProviderGateway | None:
        with self._lock:
            return self._gateway

    def _resolve_openvpn_binary(self) -> str:
        if self._openvpn_binary:
            return str(self._openvpn_binary)
        found = shutil.which("openvpn")
        if found:
            return found
        for candidate in (
            "/usr/sbin/openvpn",
            "/usr/bin/openvpn",
            "/usr/local/sbin/openvpn",
            "/usr/local/bin/openvpn",
        ):
            if Path(candidate).is_file():
                return candidate
        return ""

    def _resolve_unshare_binary(self) -> str:
        if self._unshare_binary:
            return str(self._unshare_binary)
        found = shutil.which("unshare")
        if found:
            return found
        for candidate in ("/usr/bin/unshare", "/bin/unshare"):
            if Path(candidate).is_file():
                return candidate
        return ""

    @property
    def _python(self) -> str:
        return str(self._python_executable or sys.executable)

    # --------------------------------------------------------------- provider
    def _provider_session(self) -> requests.Session:
        host = _clean_text(getattr(self.tor, "socks_host", "127.0.0.1"), 80) or "127.0.0.1"
        try:
            port = int(getattr(self.tor, "socks_port", 9050))
        except (TypeError, ValueError):
            port = 9050
        if host not in {"127.0.0.1", "localhost", "::1"}:
            raise VpnError("App-managed Tor SOCKS proxy must be on loopback.")
        proxy = f"socks5h://{host}:{port}"
        session = requests.Session()
        session.trust_env = False
        session.proxies = {
            "http": proxy,
            "https": proxy,
            "no_proxy": "",
        }
        session.headers.update(
            {
                "Accept": "application/json",
                "Cache-Control": "no-cache",
                "User-Agent": "NTD-IP-Rotator/1.1 (RiseupVPN setup)",
            }
        )
        return session

    def _emit_progress(
        self,
        progress_cb: Callable[[BootstrapStatus], None] | None,
        progress: int,
        tag: str,
        summary: str,
        done: bool = False,
    ) -> None:
        if progress_cb is None:
            return
        try:
            progress_cb(BootstrapStatus(int(progress), tag, summary, bool(done)))
        except Exception:
            LOG.exception("VPN progress callback failed")

    def _ensure_bundle(
        self,
        progress_cb: Callable[[BootstrapStatus], None] | None,
        cancel_event: threading.Event | None,
        timeout: float,
    ) -> ProviderBundle:
        bundle = load_provider_bundle(self.paths)
        if bundle is not None:
            return bundle
        if self.tor is None:
            raise VpnError(
                "RiseupVPN is not configured and app-managed Tor is unavailable "
                "to fetch provider settings."
            )
        if cancel_event is not None and cancel_event.is_set():
            raise VpnError("RiseupVPN start was cancelled before provider setup.")
        self._emit_progress(
            progress_cb,
            10,
            "provider",
            "Preparing RiseupVPN provider settings through app-owned Tor",
        )
        try:
            if not bool(getattr(self.tor, "is_running", False)):
                if cancel_event is not None and cancel_event.is_set():
                    raise VpnError("RiseupVPN start was cancelled before Tor start.")
                tor_timeout = min(max(5.0, float(timeout)), 90.0)
                self.tor.start(cancel_event=cancel_event, timeout=tor_timeout)
            if cancel_event is not None and cancel_event.is_set():
                raise VpnError("RiseupVPN start was cancelled during provider setup.")
            self._emit_progress(
                progress_cb,
                25,
                "provider",
                "Fetching RiseupVPN provider metadata and anonymous credential",
            )
            session = self._provider_session()
            bundle = ensure_provider_config(self.paths, session)
            if not isinstance(bundle, ProviderBundle):
                raise VpnProviderError("Provider bootstrap returned an invalid bundle.")
            return bundle
        except VpnError:
            raise
        except Exception as exc:
            raise VpnError(
                "Could not prepare RiseupVPN provider configuration through Tor: "
                f"{exc}"
            ) from exc
        finally:
            # Tor is used only to obtain provider files and must be stopped
            # before the isolated VPN worker starts.
            try:
                self.tor.stop()
            except Exception as exc:
                LOG.warning("Could not stop Tor after VPN provider setup: %s", exc)

    def ensure_provider_bundle(self) -> ProviderBundle:
        """Explicitly fetch/validate provider files through app-owned Tor."""
        with self._lock:
            if self.is_running:
                raise VpnError("Stop RiseupVPN before refreshing provider configuration.")
            return self._ensure_bundle(None, None, 90.0)

    # ---------------------------------------------------------------- gateway
    def _choose_initial_gateway(self, bundle: ProviderBundle) -> ProviderGateway:
        if not bundle.gateways:
            raise VpnError("RiseupVPN provider configuration has no gateways.")
        return bundle.gateways[0]

    def _choose_next_gateway(
        self, bundle: ProviderBundle, current: ProviderGateway | None
    ) -> ProviderGateway:
        if len(bundle.gateways) < 2:
            raise VpnError(
                "At least two RiseupVPN gateways are required to switch gateway."
            )
        current_host = current.host if current is not None else ""
        for index, gateway in enumerate(bundle.gateways):
            if gateway.host == current_host:
                candidate = bundle.gateways[(index + 1) % len(bundle.gateways)]
                if candidate.host == current_host:
                    raise VpnError("No different RiseupVPN gateway is available.")
                return candidate
        for gateway in bundle.gateways:
            if gateway.host != current_host:
                return gateway
        raise VpnError("No different RiseupVPN gateway is available.")

    # ------------------------------------------------------------------ worker
    def _relay_target(self, gateway: ProviderGateway) -> tuple[str, int]:
        return (gateway.ip_address, PROVIDER_OPENVPN_PORT)

    def _build_worker_command(self, gateway: ProviderGateway) -> list[str]:
        unshare = self._resolve_unshare_binary()
        openvpn = self._resolve_openvpn_binary()
        if not unshare:
            raise VpnError("unshare is required for the isolated RiseupVPN worker.")
        if not openvpn:
            raise VpnError(
                "OpenVPN is not installed. Install openvpn for the RiseupVPN backend."
            )
        return [
            unshare,
            *DEFAULT_UNSHARE_FLAGS,
            self._python,
            "-m",
            "ntd_ip_rotator.vpn_worker",
            "--run-dir",
            str(self.paths.vpn_run_dir),
            "--config",
            str(self.paths.vpn_config_file),
            "--openvpn",
            openvpn,
        ]

    def _worker_environment(self) -> dict[str, str]:
        env = dict(os.environ)
        package_root = str(Path(__file__).resolve().parent.parent)
        existing = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = (
            package_root + (os.pathsep + existing if existing else "")
        )
        env["PYTHONUNBUFFERED"] = "1"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return env

    def _clean_run_dir(self) -> None:
        run_dir = self.paths.vpn_run_dir
        run_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(run_dir, 0o700)
        except OSError:
            pass
        for name in (HOST_SOCKET, WORKER_SOCKET, CONTROL_SOCKET):
            try:
                (run_dir / name).unlink(missing_ok=True)
            except OSError:
                pass

    def _start_with_bundle_locked(
        self,
        bundle: ProviderBundle,
        gateway: ProviderGateway,
        progress_cb: Callable[[BootstrapStatus], None] | None,
        cancel_event: threading.Event | None,
        timeout: float,
    ) -> None:
        command = self._build_worker_command(gateway)
        self._clean_run_dir()
        self._emit_progress(
            progress_cb,
            40,
            "gateway",
            f"Starting isolated RiseupVPN tunnel via {gateway.label}",
        )
        try:
            relay = UnixUdpRelay(self.paths.vpn_run_dir, self._relay_target(gateway))
        except Exception as exc:
            raise VpnError(f"Could not start VPN host relay: {exc}") from exc
        self._relay = relay

        log_path = self._worker_log_path
        try:
            log_path.unlink(missing_ok=True)
            log_handle = log_path.open("wb", buffering=0)
            os.chmod(log_path, 0o600)
        except OSError as exc:
            self._cleanup_locked()
            raise VpnError(f"Could not open VPN worker log: {exc}") from exc

        try:
            proc = self._spawn(
                command,
                stdin=subprocess.DEVNULL,
                stdout=log_handle,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                close_fds=True,
                env=self._worker_environment(),
            )
        except Exception as exc:
            self._cleanup_locked()
            raise VpnError(f"Could not launch isolated RiseupVPN worker: {exc}") from exc
        finally:
            try:
                log_handle.close()
            except OSError:
                pass

        self._process = proc
        self._gateway = gateway
        self._bundle = bundle
        self._started_at = time.monotonic()

        try:
            deadline = time.monotonic() + max(1.0, float(timeout))
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    raise VpnError("RiseupVPN start was cancelled while connecting.")
                code = proc.poll()
                if code is not None:
                    raise VpnError(
                        "RiseupVPN worker exited during startup "
                        f"(code {code}){self._log_detail()}"
                    )
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise VpnError(
                        f"RiseupVPN tunnel did not become ready within "
                        f"{int(float(timeout))} seconds{self._log_detail()}"
                    )
                status = None
                try:
                    status = self._rpc(
                        "status", timeout=min(1.0, max(0.2, remaining))
                    )
                except VpnError:
                    status = None
                if isinstance(status, dict):
                    ready = bool(status.get("ready")) and bool(
                        status.get("tunnel_ready", True)
                    )
                    if ready:
                        break
                if cancel_event is not None:
                    cancel_event.wait(0.15)
                else:
                    time.sleep(0.15)
        except Exception as exc:
            self._cleanup_locked()
            if isinstance(exc, VpnError):
                raise
            raise VpnError(str(exc) or "RiseupVPN failed to start.") from exc

    def _log_detail(self) -> str:
        lines: list[str] = []
        for name in ("worker.log", "openvpn.log"):
            path = self.paths.vpn_run_dir / name
            try:
                text = path.read_text(encoding="utf-8", errors="replace").strip()
            except OSError:
                continue
            if text:
                tail = [line for line in text.splitlines() if line.strip()]
                if tail:
                    lines.append(tail[-1][:220])
        return (" (" + " | ".join(lines) + ")") if lines else ""

    def _cleanup_locked(self) -> None:
        proc = self._process
        self._process = None
        if proc is not None:
            if proc.poll() is None:
                try:
                    self._rpc("shutdown", timeout=2.0)
                except Exception:
                    pass
                try:
                    proc.wait(timeout=2.5)
                except subprocess.TimeoutExpired:
                    pass
                except Exception:
                    pass
            if proc.poll() is None:
                try:
                    proc.terminate()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    try:
                        proc.kill()
                    except OSError:
                        pass
                    try:
                        proc.wait(timeout=2.0)
                    except (subprocess.TimeoutExpired, Exception):
                        pass
                except Exception:
                    pass
            try:
                proc.wait(timeout=0.1)
            except Exception:
                pass
        relay = self._relay
        self._relay = None
        if relay is not None:
            try:
                relay.close()
            except Exception:
                pass
        for name in (HOST_SOCKET, WORKER_SOCKET, CONTROL_SOCKET):
            try:
                (self.paths.vpn_run_dir / name).unlink(missing_ok=True)
            except OSError:
                pass
        self._gateway = None
        self._bundle = None
        self._started_at = None

    # ------------------------------------------------------------- lifecycle
    def start(
        self,
        progress_cb: Callable[[BootstrapStatus], None] | None = None,
        cancel_event: threading.Event | None = None,
        timeout: float = 90.0,
    ) -> bool:
        with self._lock:
            if self.is_running:
                raise VpnError("RiseupVPN is already running.")
            self.paths.ensure()
            self._cleanup_locked()
            if cancel_event is not None and cancel_event.is_set():
                raise VpnError("RiseupVPN start was cancelled before launch.")
            LOG.info("Starting RiseupVPN backend.")
            self._emit_progress(
                progress_cb, 5, "provider", "Preparing RiseupVPN backend"
            )
            bundle = self._ensure_bundle(progress_cb, cancel_event, timeout)
            if cancel_event is not None and cancel_event.is_set():
                raise VpnError("RiseupVPN start was cancelled before tunnel launch.")
            gateway = self._choose_initial_gateway(bundle)
            self._start_with_bundle_locked(
                bundle, gateway, progress_cb, cancel_event, timeout
            )
            self._emit_progress(
                progress_cb,
                100,
                "done",
                f"Connected through RiseupVPN ({gateway.location})",
                True,
            )
            LOG.info(
                "RiseupVPN tunnel ready via %s (%s).", gateway.host, gateway.location
            )
            return True

    def stop(self) -> None:
        with self._lock:
            was_running = self._process is not None
            self._cleanup_locked()
            if was_running:
                LOG.info("RiseupVPN stopped.")

    def switch_gateway(
        self, cancel_event: threading.Event | None = None
    ) -> ProviderGateway:
        """Switch to a different provider gateway; fail closed on error."""
        with self._lock:
            if cancel_event is not None and cancel_event.is_set():
                self._cleanup_locked()
                raise VpnError("RiseupVPN gateway switch cancelled.")
            if not self.is_running:
                raise VpnError("RiseupVPN is not running.")
            bundle = load_provider_bundle(self.paths)
            if bundle is None:
                self._cleanup_locked()
                raise VpnError(
                    "RiseupVPN provider configuration is missing or invalid."
                )
            current = self._gateway
            if current is None or len(bundle.gateways) < 2:
                self._cleanup_locked()
                raise VpnError(
                    "At least two RiseupVPN gateways are required to switch gateway."
                )
            target = self._choose_next_gateway(bundle, current)
            self._cleanup_locked()
            try:
                self._start_with_bundle_locked(bundle, target, None, cancel_event, 90.0)
            except Exception as exc:
                self._cleanup_locked()
                if isinstance(exc, VpnError):
                    raise
                raise VpnError(str(exc) or "RiseupVPN gateway switch failed.") from exc
            LOG.info(
                "Switched RiseupVPN gateway to %s (%s).", target.host, target.location
            )
            return target

    def signal_newnym(self) -> None:
        self.switch_gateway()

    # ---------------------------------------------------------------- queries
    def _rpc(
        self,
        command: str,
        payload: dict[str, Any] | None = None,
        timeout: float = 10.0,
    ) -> dict[str, Any]:
        if not isinstance(command, str) or not command:
            raise VpnError("VPN worker command is invalid.")
        request: dict[str, Any] = {"cmd": command}
        if payload is not None:
            if not isinstance(payload, dict):
                raise VpnError("VPN worker RPC payload must be an object.")
            request.update(payload)
        try:
            encoded = json.dumps(request, ensure_ascii=False).encode("utf-8") + b"\n"
        except (TypeError, ValueError) as exc:
            raise VpnError("VPN worker RPC payload is not JSON serializable.") from exc
        sock_path = self.paths.vpn_run_dir / CONTROL_SOCKET
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(max(0.2, float(timeout)))
            sock.connect(str(sock_path))
            sock.sendall(encoded)
            try:
                sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            deadline = time.monotonic() + max(0.2, float(timeout))
            chunks = bytearray()
            while b"\n" not in chunks:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise socket.timeout("timed out waiting for worker response")
                sock.settimeout(remaining)
                chunk = sock.recv(65536)
                if not chunk:
                    break
                chunks.extend(chunk)
                if len(chunks) > MAX_RPC_BYTES:
                    raise VpnError("RiseupVPN worker response is too large.")
        except VpnError:
            raise
        except (OSError, socket.timeout) as exc:
            raise VpnError(
                f"RiseupVPN worker RPC '{command}' failed: {exc}"
            ) from exc
        finally:
            try:
                sock.close()
            except OSError:
                pass
        line = bytes(chunks).split(b"\n", 1)[0]
        if not line:
            raise VpnError(f"RiseupVPN worker returned an empty response to '{command}'.")
        try:
            response = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise VpnError(
                f"RiseupVPN worker returned invalid JSON for '{command}'."
            ) from exc
        if not isinstance(response, dict):
            raise VpnError(f"RiseupVPN worker returned an invalid response to '{command}'.")
        if response.get("ok") is False:
            error = _clean_text(response.get("error"), 400) or "worker rejected request"
            raise VpnError(error)
        return response

    def _parse_exit_info(self, payload: Any) -> IpInfo:
        if not isinstance(payload, dict):
            raise VpnError("RiseupVPN exit check returned an invalid response.")
        raw_ip = payload.get("ip")
        if not isinstance(raw_ip, str) or not raw_ip.strip():
            raise VpnError("RiseupVPN exit check returned no public IP.")
        try:
            address = ipaddress.ip_address(raw_ip.strip())
        except ValueError as exc:
            raise VpnError("RiseupVPN exit check returned an invalid IP.") from exc
        if not address.is_global or address.is_multicast:
            raise VpnError("RiseupVPN exit check returned a non-public IP.")
        detail = _clean_text(payload.get("source_detail"), 80)
        if not detail:
            detail = _clean_text(payload.get("source"), 80) or "VPN tunnel"
        return IpInfo(
            ip=address.compressed,
            is_tor=False,
            country_code=_clean_text(payload.get("country_code"), 16),
            country=_clean_text(payload.get("country"), 100),
            region=_clean_text(payload.get("region"), 100),
            city=_clean_text(payload.get("city"), 100),
            org=_clean_text(payload.get("org"), 160),
            source=f"RiseupVPN tunnel exit · {detail}",
            checked_at=time.time(),
        )

    def fetch_exit_info(self) -> IpInfo:
        if not self.is_running:
            raise VpnError("RiseupVPN is not running.")
        payload = self._rpc("exit_ip", timeout=35.0)
        return self._parse_exit_info(payload)

    def health(self) -> VpnHealth:
        with self._lock:
            proc = self._process
            relay = self._relay
            if proc is None:
                return VpnHealth(False, False, "RiseupVPN is not running")
            if relay is None or not relay.is_alive:
                return VpnHealth(False, False, "RiseupVPN host UDP relay is not running")
            code = proc.poll()
            if code is not None:
                return VpnHealth(
                    False,
                    False,
                    f"RiseupVPN worker exited unexpectedly (code {code})",
                )
        try:
            status = self._rpc("status", timeout=3.0)
        except Exception as exc:
            return VpnHealth(
                False, False, f"RiseupVPN tunnel control failed: {exc}"
            )
        ready = bool(status.get("ready")) and bool(status.get("tunnel_ready", True))
        if not ready:
            detail = _clean_text(status.get("detail"), 220)
            if not detail:
                detail = "RiseupVPN tunnel is not ready"
            return VpnHealth(False, False, detail)
        with self._lock:
            proc = self._process
            if proc is None or proc.poll() is not None:
                return VpnHealth(
                    False, False, "RiseupVPN worker is no longer running"
                )
            gateway = self._gateway
        detail = (
            f"RiseupVPN tunnel ready via {gateway.label}"
            if gateway is not None
            else "RiseupVPN tunnel ready"
        )
        return VpnHealth(True, True, detail)

    def status(self) -> dict[str, Any]:
        # Snapshots run on the UI thread, sometimes under the engine lock.
        # Never wait on a lifecycle operation that can call back into the engine.
        acquired = self._lock.acquire(blocking=False)
        try:
            if not acquired:
                return {
                    "provider": self.provider_name,
                    "running": False,
                    "gateway": "",
                    "location": "",
                    "configured": self._bundle is not None,
                }
            running = self.is_running
            gateway = self._gateway if running else None
        finally:
            if acquired:
                self._lock.release()
        bundle = load_provider_bundle(self.paths)
        return {
            "provider": self.provider_name,
            "running": bool(running),
            "gateway": gateway.host if gateway is not None else "",
            "location": gateway.location if gateway is not None else "",
            "configured": bundle is not None,
        }

    # ---------------------------------------------------------------- browser
    def launch_browser(
        self,
        args: Sequence[str],
        env: dict[str, str],
        log_path: Path | str,
    ) -> dict[str, Any]:
        if not self.is_running:
            raise VpnError("RiseupVPN is not running.")
        if not isinstance(args, (list, tuple)) or not args or not all(
            isinstance(item, str) for item in args
        ):
            raise VpnError("Browser launch arguments are invalid.")
        if not isinstance(env, dict) or not all(
            isinstance(key, str) and isinstance(value, str)
            for key, value in env.items()
        ):
            raise VpnError("Browser launch environment is invalid.")
        response = self._rpc(
            "launch_browser",
            payload={
                "args": list(args),
                "env": env,
                "log_path": str(log_path),
            },
            timeout=15.0,
        )
        pid = response.get("pid")
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
            raise VpnError("RiseupVPN worker returned an invalid browser PID.")
        return response

    def run_browser_probe(
        self,
        browser: Any,
        profile_dir: Path | str,
        expected_exit_ip: str,
        timeout: float = 45.0,
    ) -> dict[str, Any]:
        if not self.is_running:
            raise VpnError("RiseupVPN is not running.")
        if hasattr(browser, "path"):
            browser_payload = {
                "path": str(getattr(browser, "path", "")),
                "name": str(getattr(browser, "name", "")),
                "version": str(getattr(browser, "version", "")),
                "kind": str(getattr(browser, "kind", "")),
            }
        elif isinstance(browser, dict):
            browser_payload = {
                key: str(browser.get(key) or "")
                for key in ("path", "name", "version", "kind")
            }
        else:
            raise VpnError("Browser probe metadata is invalid.")
        expected = str(expected_exit_ip or "").strip()
        if not expected:
            raise VpnError("VPN browser probe requires a tunnel exit IP.")
        profile = str(profile_dir)
        if not profile:
            raise VpnError("VPN browser probe requires a profile directory.")
        try:
            probe_timeout = max(5.0, float(timeout))
        except (TypeError, ValueError) as exc:
            raise VpnError("VPN browser probe timeout is invalid.") from exc
        response = self._rpc(
            "probe_browser",
            payload={
                "browser": browser_payload,
                "profile_dir": profile,
                "expected_exit_ip": expected,
                "timeout": probe_timeout,
            },
            timeout=probe_timeout + 15.0,
        )
        result = response.get("result")
        if not isinstance(result, dict):
            raise VpnError("RiseupVPN worker returned an invalid browser probe result.")
        return result

    def cancel_browser_probe(self) -> bool:
        # Cancelling must not wait for startup/rotation's lifecycle lock.
        if not self._lock.acquire(blocking=False):
            return False
        try:
            running = self.is_running
        finally:
            self._lock.release()
        if not running:
            return False
        try:
            self._rpc("cancel_probe", timeout=3.0)
            return True
        except Exception as exc:
            LOG.debug("Could not cancel VPN browser probe: %s", exc)
            return False

    def current_netns(self) -> str:
        with self._lock:
            proc = self._process
            if proc is None or proc.poll() is not None:
                return ""
            pid = proc.pid
        try:
            return os.readlink(f"/proc/{pid}/ns/net")
        except OSError:
            return ""

    def process_in_current_netns(self, pid: int) -> bool:
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            return False
        current = self.current_netns()
        if not current:
            return False
        try:
            return os.readlink(f"/proc/{pid}/ns/net") == current
        except OSError:
            return False

    # ------------------------------------------------------------ diagnostics
    def build_diagnostics(self) -> list[DiagnosticCheck]:
        checks: list[DiagnosticCheck] = []
        bundle = load_provider_bundle(self.paths)
        configured_files = any(
            path.exists()
            for path in (
                self.paths.vpn_ca_file,
                self.paths.vpn_credential_file,
                self.paths.vpn_config_file,
                self.paths.vpn_provider_file,
            )
        )
        if bundle is not None:
            checks.append(
                DiagnosticCheck(
                    "RiseupVPN provider",
                    "ok",
                    f"{bundle.provider_name} configured with {len(bundle.gateways)} "
                    "gateways; the provider sees the connecting client IP",
                )
            )
        elif configured_files:
            checks.append(
                DiagnosticCheck(
                    "RiseupVPN provider",
                    "warn",
                    "Provider files are incomplete or failed validation; "
                    "remove them and restart RiseupVPN to fetch them through Tor",
                )
            )
        else:
            checks.append(
                DiagnosticCheck(
                    "RiseupVPN provider",
                    "info",
                    "Not configured yet; provider settings are fetched anonymously "
                    "through app-owned Tor on first RiseupVPN start",
                )
            )

        openvpn = self._resolve_openvpn_binary()
        if openvpn and Path(openvpn).is_file() and os.access(openvpn, os.X_OK):
            version = ""
            try:
                proc = subprocess.run(
                    [openvpn, "--version"],
                    capture_output=True,
                    text=True,
                    timeout=4,
                    check=False,
                )
                lines = (proc.stdout or proc.stderr or "").strip().splitlines()
                version = lines[0].strip() if lines else ""
            except Exception as exc:
                version = f"version check failed: {exc}"
            checks.append(
                DiagnosticCheck(
                    "OpenVPN binary", "ok", f"{openvpn} {version}".strip()
                )
            )
        else:
            checks.append(
                DiagnosticCheck(
                    "OpenVPN binary",
                    "error",
                    "OpenVPN is not installed or not executable (install openvpn)",
                )
            )

        unshare = self._resolve_unshare_binary()
        if unshare and Path(unshare).is_file() and os.access(unshare, os.X_OK):
            checks.append(
                DiagnosticCheck(
                    "VPN namespace tooling",
                    "ok",
                    f"{unshare} provides unprivileged user, network and mount namespaces",
                )
            )
        else:
            checks.append(
                DiagnosticCheck(
                    "VPN namespace tooling",
                    "error",
                    "unshare is not installed or not executable (install util-linux)",
                )
            )

        with self._lock:
            running = self.is_running
            gateway = self._gateway
            relay = self._relay
            counters = relay.counters() if relay is not None else {}
        if running and gateway is not None:
            checks.append(
                DiagnosticCheck(
                    "VPN tunnel",
                    "ok",
                    f"Connected to {gateway.label}; host relay carried "
                    f"{counters.get('to_provider_datagrams', 0)} datagrams to the "
                    f"provider and {counters.get('from_provider_datagrams', 0)} back; "
                    "host routes and DNS are unchanged",
                )
            )
            checks.append(
                DiagnosticCheck(
                    "VPN browser isolation",
                    "ok",
                    "Chrome launches through worker RPC inside the isolated VPN "
                    "network namespace without Tor proxy flags",
                )
            )
        else:
            checks.append(
                DiagnosticCheck(
                    "VPN tunnel",
                    "info",
                    "RiseupVPN tunnel is not running",
                )
            )
            checks.append(
                DiagnosticCheck(
                    "VPN browser isolation",
                    "info",
                    "Chrome will run inside the isolated VPN network namespace when "
                    "the RiseupVPN tunnel is active",
                )
            )
        checks.append(
            DiagnosticCheck(
                "VPN privacy disclosure",
                "info",
                "RiseupVPN is not Tor and provides no onion routing; the provider "
                "sees the connecting client IP; the backend is fail-closed and "
                "never falls back automatically to Tor or direct routing",
            )
        )
        return checks


class VpnExitChecker:
    """IpChecker-compatible exit lookup backed by the VPN worker RPC."""

    def __init__(self, manager: VpnManager) -> None:
        self.manager = manager

    def fetch(self) -> IpInfo:
        return self.manager.fetch_exit_info()
