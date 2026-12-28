"""App-managed, user-mode Tor process and cookie-authenticated control port."""

from __future__ import annotations

import logging
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .diagnostics import DiagnosticCheck
from .paths import AppPaths

LOG = logging.getLogger("ntd.tor")

DEFAULT_SOCKS_HOST = "127.0.0.1"
DEFAULT_SOCKS_PORT = 9050
DEFAULT_CONTROL_HOST = "127.0.0.1"
DEFAULT_CONTROL_PORT = 9051


class TorError(RuntimeError):
    """A Tor lifecycle or control-port failure."""


class TorCancelled(TorError):
    """A Tor start was cancelled by the user or application shutdown."""


@dataclass(frozen=True)
class BootstrapStatus:
    progress: int
    tag: str
    summary: str
    done: bool = False

    def to_dict(self) -> dict:
        return {
            "progress": int(self.progress),
            "tag": self.tag,
            "summary": self.summary,
            "done": bool(self.done),
        }


@dataclass(frozen=True)
class TorHealth:
    alive: bool
    control_ok: bool
    bootstrapped: bool
    circuit_established: bool
    progress: int
    detail: str = ""

    @property
    def healthy(self) -> bool:
        return self.alive and self.control_ok and self.bootstrapped and self.circuit_established


_PROGRESS_RE = re.compile(r"PROGRESS=(\d+)")
_TAG_RE = re.compile(r"TAG=([^\s]+)")
_SUMMARY_RE = re.compile(r'SUMMARY="((?:[^"\\]|\\.)*)"')
_LOG_BOOTSTRAP_RE = re.compile(
    r"Bootstrapped\s+(\d+)%\s+\(([^)]+)\):\s*(.*?)\s*$"
)
_LOG_PROGRESS_RE = re.compile(r"Bootstrapped\s+(\d+)%")


def parse_bootstrap_phase(text: str) -> BootstrapStatus:
    """Parse Tor's ``status/bootstrap-phase`` value or a log-style line."""
    text = (text or "").strip()
    if not text:
        return BootstrapStatus(0, "", "", False)

    progress_match = _PROGRESS_RE.search(text)
    if progress_match:
        progress = max(0, min(100, int(progress_match.group(1))))
        tag_match = _TAG_RE.search(text)
        summary_match = _SUMMARY_RE.search(text)
        tag = tag_match.group(1) if tag_match else ""
        summary = summary_match.group(1) if summary_match else ""
        summary = summary.replace('\\"', '"').replace("\\\\", "\\")
        done = progress >= 100 or tag == "done"
        return BootstrapStatus(progress, tag, summary, done)

    # Tor's notice log format:
    # "Bootstrapped 45% (requesting_descriptors): Asking for relay descriptors"
    log_match = _LOG_BOOTSTRAP_RE.search(text)
    if log_match:
        progress = max(0, min(100, int(log_match.group(1))))
        return BootstrapStatus(progress, log_match.group(2), log_match.group(3), progress >= 100)
    prog_match = _LOG_PROGRESS_RE.search(text)
    if prog_match:
        progress = max(0, min(100, int(prog_match.group(1))))
        return BootstrapStatus(progress, "", "", progress >= 100)
    return BootstrapStatus(0, "", "", False)


def read_torrc_directives(path: Path | str) -> dict[str, list[str]]:
    """Return lower-cased Torrc option names mapped to their values in order."""
    result: dict[str, list[str]] = {}
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return result
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if not parts:
            continue
        key = parts[0].lower()
        value = parts[1].strip() if len(parts) > 1 else ""
        if len(value) >= 2 and value[0] == value[-1] == '"':
            value = value[1:-1]
        result.setdefault(key, []).append(value)
    return result


def _port_in_use(host: str, port: int) -> bool:
    """Best-effort check for a listening or bound TCP port on loopback."""
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.settimeout(0.25)
    try:
        if probe.connect_ex((host, int(port))) == 0:
            return True
    finally:
        probe.close()

    # A socket that is bound but not listening won't accept a connection yet.
    # SO_REUSEADDR lets the probe ignore TIME_WAIT remnants from a just-stopped
    # Tor while still failing when another socket is actually bound/listening.
    binder = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    binder.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        binder.bind((host, int(port)))
        return False
    except OSError:
        return True
    finally:
        binder.close()


def _atomic_write_private(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
        os.chmod(path, 0o600)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


class TorManager:
    """Runs a dedicated Tor under the current user with a private data dir."""

    def __init__(
        self,
        paths: AppPaths,
        *,
        tor_binary: str | None = None,
        socks_host: str = DEFAULT_SOCKS_HOST,
        socks_port: int = DEFAULT_SOCKS_PORT,
        control_host: str = DEFAULT_CONTROL_HOST,
        control_port: int = DEFAULT_CONTROL_PORT,
    ) -> None:
        self.paths = paths
        self.socks_host = socks_host
        self.socks_port = int(socks_port)
        self.control_host = control_host
        self.control_port = int(control_port)
        self._tor_binary = tor_binary
        self._process: subprocess.Popen[bytes] | None = None
        self._log_handle = None
        self._controller = None
        self._lock = threading.RLock()
        self.pid_file = paths.tor_pid_file

    # ------------------------------------------------------------------ paths
    @property
    def binary(self) -> str:
        if self._tor_binary:
            return str(self._tor_binary)
        for candidate in (
            shutil.which("tor"),
            "/usr/sbin/tor",
            "/usr/bin/tor",
            "/usr/local/bin/tor",
        ):
            if candidate and Path(candidate).is_file():
                return str(candidate)
        return "tor"

    @property
    def torrc(self) -> str:
        return str(self.paths.torrc)

    @property
    def pid(self) -> int | None:
        proc = self._process
        if proc is not None and proc.poll() is None:
            return int(proc.pid)
        return None

    @property
    def is_running(self) -> bool:
        proc = self._process
        return proc is not None and proc.poll() is None

    @property
    def is_connected(self) -> bool:
        controller = self._controller
        if controller is None or not self.is_running:
            return False
        try:
            return bool(controller.is_alive())
        except Exception:
            return False

    # ------------------------------------------------------------------ torrc
    def torrc_content(self) -> str:
        lines = [
            "# Managed by NTD IP Rotator. User-mode Tor, loopback only, cookie auth.",
            "# The system /etc/tor/torrc is never modified.",
        ]
        if self.socks_host == "127.0.0.1":
            lines.append(f"SocksPort {self.socks_host}:{self.socks_port}")
        else:
            # A dedicated loopback Tor always binds 127.0.0.1 for IPv4 clients.
            lines.append(f"SocksPort 127.0.0.1:{self.socks_port}")
        lines.extend(
            [
                "SocksPolicy accept 127.0.0.1",
                "SocksPolicy reject *",
                f"ControlPort {self.control_host}:{self.control_port}",
                "CookieAuthentication 1",
                "CookieAuthFileGroupReadable 0",
                f"CookieAuthFile {self.paths.cookie_file}",
                f"DataDirectory {self.paths.tor_data_dir}",
                "ClientOnly 1",
            ]
        )
        geoip = Path("/usr/share/tor/geoip")
        geoip6 = Path("/usr/share/tor/geoip6")
        if geoip.is_file():
            lines.append(f"GeoIPFile {geoip}")
        if geoip6.is_file():
            lines.append(f"GeoIPv6File {geoip6}")
        lines.extend(
            [
                "SafeLogging 1",
                "AvoidDiskWrites 1",
                f"Log notice file {self.paths.tor_log}",
                "",
            ]
        )
        return "\n".join(lines)

    def ensure_config(self) -> bool:
        """Write the dedicated torrc if missing/changed, backing up changes."""
        self.paths.ensure()
        try:
            os.chmod(self.paths.tor_data_dir, 0o700)
        except OSError:
            pass
        wanted = self.torrc_content()
        existing: str | None = None
        try:
            existing = self.paths.torrc.read_text(encoding="utf-8")
        except FileNotFoundError:
            pass
        except OSError as exc:
            LOG.warning("Could not read existing managed torrc: %s", exc)
        if existing == wanted:
            try:
                os.chmod(self.paths.torrc, 0o600)
            except OSError:
                pass
            return False

        if existing is not None:
            stamp = time.strftime("%Y%m%d-%H%M%S")
            suffix = f"{time.time_ns() % 1_000_000_000:09d}"
            backup = self.paths.backups_dir / f"torrc.bak-{stamp}-{suffix}"
            _atomic_write_private(backup, existing)
            LOG.info("Backed up previous managed torrc to %s", backup.name)

        _atomic_write_private(self.paths.torrc, wanted)
        LOG.info("Wrote managed torrc at %s", self.paths.torrc)
        return True

    # ------------------------------------------------------------ stale process
    def _pid_matches_own_tor(self, pid: int) -> bool:
        if pid <= 1:
            return False
        try:
            raw = Path(f"/proc/{pid}/cmdline").read_bytes()
        except OSError:
            return False
        args = [part.decode("utf-8", "replace") for part in raw.split(b"\x00") if part]
        if not args:
            return False
        if not Path(args[0]).name.startswith("tor"):
            return False
        torrc = str(self.paths.torrc)
        has_torrc = torrc in args
        if not has_torrc:
            return False
        try:
            if "-f" in args and args.index("-f") + 1 < len(args):
                return Path(args[args.index("-f") + 1]).resolve() == self.paths.torrc.resolve()
            return any(Path(a).resolve() == self.paths.torrc.resolve() for a in args if a.startswith("/"))
        except OSError:
            return False

    def _cleanup_stale_process(self) -> bool:
        """Stop a leftover Tor only if its cmdline proves it uses our torrc."""
        pid_path = self.pid_file
        if not pid_path.exists():
            return False
        pid: int | None = None
        try:
            pid = int(pid_path.read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            pid = None
        if pid is None or not self._pid_matches_own_tor(pid):
            try:
                pid_path.unlink(missing_ok=True)
            except OSError:
                pass
            return False
        LOG.warning("Stopping stale app-managed Tor process %s", pid)
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
            except OSError:
                break
            time.sleep(0.05)
        else:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        try:
            pid_path.unlink(missing_ok=True)
        except OSError:
            pass
        return True

    # ------------------------------------------------------------ control port
    def _connect_controller(self, attempts: int = 1, delay: float = 0.2):
        last_exc: Exception | None = None
        for attempt in range(max(1, attempts)):
            controller = None
            try:
                import stem.connection
                import stem.control

                controller = stem.control.Controller.from_port(
                    address=self.control_host, port=self.control_port
                )
                stem.connection.authenticate_cookie(
                    controller, str(self.paths.cookie_file), suppress_ctl_errors=True
                )
                self._controller = controller
                return controller
            except Exception as exc:  # stem raises several transport/auth types
                last_exc = exc
                if controller is not None:
                    try:
                        controller.close()
                    except Exception:
                        pass
                if attempt + 1 < attempts:
                    time.sleep(delay)
        if last_exc is not None:
            raise last_exc
        raise TorError("Control port authentication failed")

    def _new_log_bytes(self, offset: int) -> str:
        try:
            with self.paths.tor_log.open("rb") as handle:
                handle.seek(offset)
                return handle.read().decode("utf-8", "replace")
        except OSError:
            return ""

    def _emit_progress(self, progress_cb: Callable[[BootstrapStatus], None] | None,
                       status: BootstrapStatus) -> None:
        if progress_cb is None:
            return
        try:
            progress_cb(status)
        except Exception as exc:
            LOG.debug("Bootstrap progress callback failed: %s", exc)

    # ------------------------------------------------------------------- start
    def start(
        self,
        progress_cb: Callable[[BootstrapStatus], None] | None = None,
        cancel_event: threading.Event | None = None,
        timeout: float = 90.0,
    ) -> bool:
        with self._lock:
            if self.is_running:
                raise TorError("Tor is already running under this application.")

            self.paths.ensure()
            self.ensure_config()
            self._cleanup_stale_process()

            if cancel_event is not None and cancel_event.is_set():
                raise TorCancelled("Tor start was cancelled before launch.")

            if _port_in_use(self.socks_host, self.socks_port):
                raise TorError(
                    f"SOCKS port {self.socks_host}:{self.socks_port} is already in use "
                    "by another process."
                )
            if _port_in_use(self.control_host, self.control_port):
                raise TorError(
                    f"Control port {self.control_host}:{self.control_port} is already in use "
                    "by another process."
                )

            binary = self.binary
            if not Path(binary).is_file() or not os.access(binary, os.X_OK):
                raise TorError(
                    "Tor binary was not found. Install Tor (for example: sudo apt install tor)."
                )

            try:
                start_offset = self.paths.tor_log.stat().st_size
            except OSError:
                start_offset = 0

            LOG.info("Starting Tor: %s -f %s", binary, self.paths.torrc)
            try:
                log_handle = self.paths.tor_log.open("ab", buffering=0)
            except OSError as exc:
                raise TorError(f"Could not open Tor log file: {exc}") from exc
            self._log_handle = log_handle

            try:
                proc = subprocess.Popen(
                    [binary, "-f", str(self.paths.torrc)],
                    stdin=subprocess.DEVNULL,
                    stdout=log_handle,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                    close_fds=True,
                )
            except OSError as exc:
                self._close_log_handle()
                raise TorError(f"Could not launch Tor: {exc}") from exc

            self._process = proc
            try:
                self.pid_file.write_text(f"{proc.pid}\n", encoding="utf-8")
                os.chmod(self.pid_file, 0o600)
            except OSError as exc:
                LOG.warning("Could not write Tor pid file: %s", exc)

            last_reported = -1
            self._emit_progress(progress_cb, BootstrapStatus(0, "starting", "Starting Tor", False))
            deadline = time.monotonic() + max(1.0, float(timeout))
            try:
                while time.monotonic() < deadline:
                    if cancel_event is not None and cancel_event.is_set():
                        raise TorCancelled("Tor start was cancelled during bootstrap.")
                    if proc.poll() is not None:
                        tail = self._new_log_bytes(start_offset)[-1600:].strip()
                        raise TorError(
                            "Tor exited during startup"
                            + (f": {tail.splitlines()[-1]}" if tail else ".")
                        )

                    new_text = self._new_log_bytes(start_offset)
                    status: BootstrapStatus | None = None
                    for line in new_text.splitlines():
                        parsed = parse_bootstrap_phase(line)
                        if parsed.progress > 0:
                            status = parsed
                    if status is not None and status.progress != last_reported:
                        last_reported = status.progress
                        LOG.info(
                            "Tor bootstrap %s%% (%s): %s",
                            status.progress,
                            status.tag or "starting",
                            status.summary,
                        )
                        self._emit_progress(progress_cb, status)
                        if status.done:
                            try:
                                self._connect_controller(attempts=1)
                            except Exception as exc:
                                LOG.debug("Control port not ready yet: %s", exc)
                            if self._controller is not None:
                                LOG.info("Tor is bootstrapped and control port is authenticated.")
                                return True
                    elif last_reported == 100 and self._controller is None:
                        try:
                            self._connect_controller(attempts=1)
                        except Exception:
                            pass
                        if self._controller is not None:
                            LOG.info("Tor is bootstrapped and control port is authenticated.")
                            return True

                    if cancel_event is not None:
                        cancel_event.wait(0.15)
                    else:
                        time.sleep(0.15)

                tail = self._new_log_bytes(start_offset)[-600:].strip().splitlines()
                detail = f" ({tail[-1]})" if tail else ""
                raise TorError(
                    f"Tor did not finish bootstrapping within {int(timeout)} seconds{detail}"
                )
            except BaseException:
                self._stop_locked(remove_pid=True)
                raise

    # -------------------------------------------------------------------- stop
    def _close_log_handle(self) -> None:
        handle = self._log_handle
        self._log_handle = None
        if handle is not None:
            try:
                handle.close()
            except OSError:
                pass

    def _stop_locked(self, remove_pid: bool = True) -> None:
        controller = self._controller
        self._controller = None
        if controller is not None:
            try:
                controller.signal("SHUTDOWN")
            except Exception:
                pass
            try:
                controller.close()
            except Exception:
                pass

        proc = self._process
        self._process = None
        if proc is not None:
            if proc.poll() is None:
                try:
                    proc.terminate()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=4.0)
                except subprocess.TimeoutExpired:
                    try:
                        proc.kill()
                    except OSError:
                        pass
                    try:
                        proc.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        pass
            else:
                try:
                    proc.wait(timeout=0.1)
                except Exception:
                    pass

        self._close_log_handle()
        if remove_pid:
            try:
                self.pid_file.unlink(missing_ok=True)
            except OSError:
                pass

    def stop(self) -> None:
        with self._lock:
            was_running = self._process is not None or self._controller is not None
            self._stop_locked(remove_pid=True)
            if was_running:
                LOG.info("Tor stopped.")

    # ----------------------------------------------------------------- control
    def _ensure_controller(self):
        controller = self._controller
        if controller is not None:
            try:
                if controller.is_alive():
                    return controller
            except Exception:
                pass
            self._controller = None
            try:
                controller.close()
            except Exception:
                pass
        if not self.is_running:
            raise TorError("Tor process is not running.")
        return self._connect_controller(attempts=4, delay=0.15)

    def signal_newnym(self) -> None:
        with self._lock:
            try:
                controller = self._ensure_controller()
                controller.signal("NEWNYM")
            except TorError:
                raise
            except Exception as exc:
                raise TorError(f"Could not request a new Tor identity: {exc}") from exc
            LOG.info("Requested a new Tor identity (SIGNAL NEWNYM).")

    def health(self) -> TorHealth:
        with self._lock:
            proc = self._process
            if proc is None:
                return TorHealth(False, False, False, False, 0, "Tor is not running")
            if proc.poll() is not None:
                code = proc.returncode
                return TorHealth(
                    False, False, False, False, 0,
                    f"Tor process exited unexpectedly (code {code})",
                )
            try:
                controller = self._ensure_controller()
                phase_raw = controller.get_info("status/bootstrap-phase", "")
                phase = parse_bootstrap_phase(phase_raw)
                # The Tor control-spec key is "status/circuit-established";
                # older code queried "circuit-established", which Tor 0.4.9
                # rejects as an unrecognized keyword (which would make every
                # health check look like "No active circuits").
                try:
                    circuit_raw = controller.get_info(
                        "status/circuit-established", ""
                    )
                except Exception:
                    circuit_raw = ""
                circuit_text = str(circuit_raw).strip()
                if circuit_text in ("0", "1"):
                    circuit = circuit_text == "1"
                else:
                    # Fallback for builds that do not expose the key: inspect
                    # the circuit list for a BUILT circuit.
                    try:
                        circuit = any(
                            str(getattr(circ, "status", "")).upper() == "BUILT"
                            for circ in controller.get_circuits()
                        )
                    except Exception:
                        circuit = False
                if phase.done and not circuit:
                    detail = "No active circuits"
                else:
                    detail = ""
                return TorHealth(
                    alive=True,
                    control_ok=True,
                    bootstrapped=phase.done,
                    circuit_established=circuit,
                    progress=phase.progress,
                    detail=detail,
                )
            except Exception as exc:
                return TorHealth(
                    True, False, False, False, 0,
                    f"Control connection failed: {exc}",
                )

    # ------------------------------------------------------------ diagnostics
    def build_diagnostics(self) -> list[DiagnosticCheck]:
        checks: list[DiagnosticCheck] = []
        binary = self.binary
        version = ""
        if Path(binary).is_file() and os.access(binary, os.X_OK):
            try:
                proc = subprocess.run(
                    [binary, "--version"], capture_output=True, text=True, timeout=4
                )
                first = (proc.stdout or proc.stderr or "").strip().splitlines()
                version = first[0].strip() if first else ""
            except Exception as exc:
                version = f"version check failed: {exc}"
            checks.append(
                DiagnosticCheck(
                    "Tor binary", "ok", f"{binary} {version}".strip()
                )
            )
        else:
            checks.append(
                DiagnosticCheck("Tor binary", "error", "Tor is not installed or not executable")
            )

        if self.paths.torrc.exists():
            checks.append(DiagnosticCheck("Tor configuration", "ok", str(self.paths.torrc)))
        else:
            checks.append(
                DiagnosticCheck(
                    "Tor configuration", "info",
                    f"{self.paths.torrc} will be created on first start",
                )
            )

        running = self.is_running
        if self.socks_port:
            if _port_in_use(self.socks_host, self.socks_port):
                if running:
                    checks.append(
                        DiagnosticCheck(
                            "SOCKS proxy", "ok",
                            f"127.0.0.1:{self.socks_port} is served by app-managed Tor",
                        )
                    )
                else:
                    checks.append(
                        DiagnosticCheck(
                            "SOCKS port", "error",
                            f"{self.socks_host}:{self.socks_port} is in use by another process",
                        )
                    )
            else:
                checks.append(
                    DiagnosticCheck(
                        "SOCKS port", "info",
                        f"{self.socks_host}:{self.socks_port} is free (Tor is stopped)",
                    )
                )

        if _port_in_use(self.control_host, self.control_port):
            if running and self.is_connected:
                checks.append(
                    DiagnosticCheck(
                        "Control port", "ok",
                        f"{self.control_host}:{self.control_port} cookie-authenticated",
                    )
                )
            elif running:
                checks.append(
                    DiagnosticCheck(
                        "Control port", "warn",
                        f"{self.control_host}:{self.control_port} is listening but not authenticated",
                    )
                )
            else:
                checks.append(
                    DiagnosticCheck(
                        "Control port", "error",
                        f"{self.control_host}:{self.control_port} is in use by another process",
                    )
                )
        else:
            checks.append(
                DiagnosticCheck(
                    "Control port", "info",
                    f"{self.control_host}:{self.control_port} is free (Tor is stopped)",
                )
            )

        try:
            mode = stat.S_IMODE(self.paths.tor_data_dir.stat().st_mode)
            status = "ok" if mode == 0o700 else "warn"
            checks.append(
                DiagnosticCheck(
                    "Tor data directory", status,
                    f"{self.paths.tor_data_dir} (mode {mode:o})",
                )
            )
        except OSError:
            checks.append(
                DiagnosticCheck(
                    "Tor data directory", "warn",
                    f"{self.paths.tor_data_dir} does not exist yet",
                )
            )
        return checks
