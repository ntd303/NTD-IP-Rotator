"""Isolated Chrome/Chromium launcher with Tor SOCKS5 and leak checks."""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable, Sequence

from .diagnostics import DiagnosticCheck
from .ip_service import TOR_CHECK_URL
from .paths import AppPaths
from .process_args import parse_cmdline

LOG = logging.getLogger("ntd.chrome")

PROXY_HOST = "127.0.0.1"
PROXY_PORT = 9050
DEFAULT_CANDIDATES = (
    "google-chrome-stable",
    "google-chrome",
    "chromium",
    "chromium-browser",
    "/opt/google/chrome/google-chrome",
)
REQUIRED_SOCKS_PROXY = "socks5://127.0.0.1:9050"
# Force remote DNS for destinations, but exempt the literal loopback proxy IP.
# Without EXCLUDE 127.0.0.1, Chrome 158 fails to connect to its own SOCKS proxy
# with ERR_PROXY_CONNECTION_FAILED because the catch-all rule also matches the
# proxy address.
REQUIRED_RESOLVER_RULE = "MAP * ~NOTFOUND , EXCLUDE localhost , EXCLUDE 127.0.0.1"
_VERSION_RE = re.compile(r"(\d+\.\d+\.\d+\.\d+)")
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


@dataclass(frozen=True)
class BrowserInfo:
    path: str
    name: str
    version: str
    kind: str

    @property
    def available(self) -> bool:
        return bool(self.path) and Path(self.path).is_file()


@dataclass(frozen=True)
class WebRtcCandidate:
    foundation: str
    component: str
    protocol: str
    priority: int
    address: str
    port: int
    typ: str


@dataclass
class LeakCheckResult:
    timestamp: float
    passed: bool
    summary: str
    chrome_ip: str
    is_tor: bool | None
    exit_matches_tor: bool | None
    webrtc_candidates: list[str] = field(default_factory=list)
    webrtc_leaks: list[str] = field(default_factory=list)
    dns_policy_ok: bool = False
    runtime_flags_ok: bool = False
    udp53_sockets: int | None = None
    notes: list[str] = field(default_factory=list)
    measurements_complete: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: Any) -> "LeakCheckResult | None":
        if not isinstance(raw, dict):
            return None
        try:
            return cls(
                timestamp=float(raw.get("timestamp", 0.0)),
                passed=bool(raw.get("passed", False)),
                summary=str(raw.get("summary", "")),
                chrome_ip=str(raw.get("chrome_ip", "")),
                is_tor=raw.get("is_tor") if isinstance(raw.get("is_tor"), bool) else None,
                exit_matches_tor=(
                    raw.get("exit_matches_tor")
                    if isinstance(raw.get("exit_matches_tor"), bool)
                    else None
                ),
                webrtc_candidates=[str(x) for x in raw.get("webrtc_candidates", []) or []],
                webrtc_leaks=[str(x) for x in raw.get("webrtc_leaks", []) or []],
                dns_policy_ok=bool(raw.get("dns_policy_ok", False)),
                runtime_flags_ok=bool(raw.get("runtime_flags_ok", False)),
                udp53_sockets=(int(raw["udp53_sockets"])
                               if raw.get("udp53_sockets") is not None else None),
                notes=[str(x) for x in raw.get("notes", []) or []],
                measurements_complete=bool(raw.get("measurements_complete", False)),
            )
        except Exception:
            return None


def detect_browser(candidates: Sequence[str] | None = None) -> BrowserInfo | None:
    """Find Chrome or Chromium and parse its version."""
    for candidate in candidates or DEFAULT_CANDIDATES:
        resolved: str | None
        raw = str(candidate)
        if os.path.sep in raw:
            resolved = raw if Path(raw).is_file() else None
        else:
            resolved = shutil.which(raw)
        if not resolved:
            continue
        if not os.access(resolved, os.X_OK):
            continue
        try:
            proc = subprocess.run(
                [resolved, "--version"],
                capture_output=True,
                text=True,
                timeout=6,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            LOG.debug("Browser version probe failed for %s: %s", resolved, exc)
            continue
        output = (proc.stdout or proc.stderr or "").strip()
        if proc.returncode != 0 or not output:
            continue
        first_line = output.splitlines()[0].strip()
        match = _VERSION_RE.search(first_line)
        version = match.group(1) if match else ""
        lowered = first_line.lower()
        if "chromium" in lowered:
            name, kind = "Chromium", "chromium"
        elif "chrome" in lowered:
            name, kind = "Google Chrome", "chrome"
        else:
            name, kind = Path(resolved).name, "chromium"
        return BrowserInfo(resolved, name, version, kind)
    return None


def _is_loopback_host(host: str) -> bool:
    return host in _LOOPBACK_HOSTS


def _validate_isolated_profile(profile_dir: Path | str) -> Path:
    profile = Path(profile_dir).expanduser()
    if not profile.is_absolute():
        raise ValueError("Chrome profile directory must be an absolute path.")
    try:
        resolved = profile.resolve(strict=False)
        home = Path.home().resolve()
        forbidden = (
            home / ".config" / "google-chrome",
            home / ".config" / "google-chrome-beta",
            home / ".config" / "google-chrome-unstable",
            home / ".config" / "chromium",
            home / ".config" / "chromium-browser",
        )
        for default in forbidden:
            default_resolved = default.resolve(strict=False)
            if resolved == default_resolved or default_resolved in resolved.parents:
                raise ValueError(
                    "Refusing to launch Chrome with the normal user profile. "
                    "Use the application's isolated profile."
                )
        if resolved == home or resolved == home / ".config":
            raise ValueError("Refusing to use a home/config directory as Chrome profile.")
    except ValueError:
        raise
    except OSError as exc:
        raise ValueError(f"Could not validate Chrome profile path: {exc}") from exc
    return profile


def build_launch_args(
    executable: str,
    profile_dir: Path | str,
    url: str,
    *,
    headless: bool = False,
    socks_host: str = PROXY_HOST,
    socks_port: int = PROXY_PORT,
) -> list[str]:
    """Build Chrome flags that keep the session on Tor with leak mitigations."""
    if not executable:
        raise ValueError("Chrome executable is required.")
    if not _is_loopback_host(socks_host):
        raise ValueError("SOCKS host must be a loopback address.")
    if isinstance(socks_port, bool) or not isinstance(socks_port, int) or not (1 <= socks_port <= 65535):
        raise ValueError("SOCKS port must be between 1 and 65535.")
    profile = _validate_isolated_profile(profile_dir)
    url = str(url or "").strip()
    if not url:
        raise ValueError("A launch URL is required.")
    if not (url.startswith(("https://", "http://")) or url in {"about:blank", "chrome://newtab/"}):
        raise ValueError("Launch URL must be an http(s) URL or about:blank.")

    args = [
        str(executable),
        f"--user-data-dir={profile}",
        f"--proxy-server=socks5://{socks_host}:{socks_port}",
        "--proxy-bypass-list=<-loopback>",
        f"--host-resolver-rules={REQUIRED_RESOLVER_RULE}",
        "--disable-quic",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-domain-reliability",
        "--disable-sync",
        "--disable-default-apps",
        "--no-service-autorun",
        "--metrics-recording-only",
        "--no-first-run",
        "--no-default-browser-check",
        "--password-store=basic",
    ]
    if headless:
        args.extend([
            "--headless=new",
            "--disable-gpu",
            "--remote-debugging-address=127.0.0.1",
            "--remote-debugging-port=0",
        ])
    args.append(url)
    return args


def verify_runtime_flags(args: Sequence[str], profile_dir: str) -> dict[str, bool]:
    """Verify the security-relevant flags are present on a running cmdline."""
    args = [str(a) for a in (args or [])]
    expected_profile = f"--user-data-dir={profile_dir}"
    resolver = ""
    for arg in args:
        if arg.startswith("--host-resolver-rules="):
            resolver = arg.split("=", 1)[1].strip()
    return {
        "isolated_profile": expected_profile in args,
        "socks_proxy": "--proxy-server=socks5://127.0.0.1:9050" in args,
        "remote_dns": (
            "MAP * ~NOTFOUND" in resolver
            and "EXCLUDE localhost" in resolver
            and "EXCLUDE 127.0.0.1" in resolver
        ),
        "quic_disabled": "--disable-quic" in args,
        "webrtc_restricted": (
            "--webrtc-ip-handling-policy=disable_non_proxied_udp" in args
        ),
        "loopback_bypass_closed": "--proxy-bypass-list=<-loopback>" in args,
        "background_networking_disabled": "--disable-background-networking" in args,
    }


def is_profile_cmdline(cmdline: Sequence[str], profile_dir: str) -> bool:
    """True only when the exact isolated profile flag is present."""
    expected = f"--user-data-dir={profile_dir}"
    return any(str(arg) == expected for arg in (cmdline or []))


def parse_webrtc_candidates(raw: Iterable[str]) -> list[WebRtcCandidate]:
    candidates: list[WebRtcCandidate] = []
    for line in raw or []:
        if not isinstance(line, str):
            continue
        tokens = line.strip().split()
        if len(tokens) < 8 or not tokens[0].startswith("candidate:"):
            continue
        try:
            priority = int(tokens[3])
            port = int(tokens[5])
        except (ValueError, IndexError):
            continue
        if tokens[6] != "typ":
            continue
        if not (0 <= port <= 65535):
            continue
        address = tokens[4]
        if not address:
            continue
        candidates.append(
            WebRtcCandidate(
                foundation=tokens[0].split(":", 1)[1],
                component=tokens[1],
                protocol=tokens[2].lower(),
                priority=priority,
                address=address,
                port=port,
                typ=tokens[7],
            )
        )
    return candidates


_LOCAL_V4_NETWORKS = tuple(
    ipaddress.ip_network(net)
    for net in (
        "0.0.0.0/32",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
    )
)
_LOCAL_V6_NETWORKS = tuple(
    ipaddress.ip_network(net)
    for net in (
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
)


def _is_local_candidate_address(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if isinstance(addr, ipaddress.IPv4Address):
        return any(addr in net for net in _LOCAL_V4_NETWORKS)
    return any(addr in net for net in _LOCAL_V6_NETWORKS)


def evaluate_webrtc_candidates(raw: Iterable[str], tor_ip: str | None = None) -> list[str]:
    """Return public host/srflx candidate addresses that are not the Tor exit."""
    allowed: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    if tor_ip:
        try:
            allowed = ipaddress.ip_address(str(tor_ip).strip())
        except ValueError:
            allowed = None
    leaks: list[str] = []
    for candidate in parse_webrtc_candidates(raw):
        address = candidate.address.strip().strip("[]")
        lowered = address.lower()
        if lowered.endswith((".local", ".invalid", ".localhost")):
            continue
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError:
            # Ignore malformed or obfuscated values rather than flagging them.
            continue
        if _is_local_candidate_address(parsed):
            continue
        if allowed is not None and parsed == allowed:
            continue
        canonical = parsed.compressed
        if canonical not in leaks:
            leaks.append(canonical)
    return leaks


def evaluate_leak_check(
    *,
    flag_map: dict[str, bool],
    runtime_flags_ok: bool,
    chrome_ip: str,
    is_tor: bool | None,
    tor_exit_ip: str | None,
    webrtc_leaks: Sequence[str],
    dns_policy_ok: bool,
    udp53: int | None,
    measurement_errors: Sequence[str] = (),
) -> tuple[bool, str, bool | None, list[str]]:
    """Evaluate probe facts.

    Returns ``(passed, summary, exit_matches, notes)``. Chrome may receive a
    different Tor exit than the app's current IP because Tor builds circuits
    independently; that is not a direct-connection leak as long as the Tor
    check confirms Chrome's exit is itself a Tor exit.
    """
    exit_matches: bool | None = None
    if tor_exit_ip and chrome_ip:
        exit_matches = bool(chrome_ip == str(tor_exit_ip).strip())

    issues: list[str] = []
    if not runtime_flags_ok:
        missing = [key for key, ok in flag_map.items() if not ok]
        issues.append("missing flags: " + ", ".join(missing))
    if not chrome_ip:
        issues.append("Chrome did not report an exit IP")
    if is_tor is False:
        issues.append("Chrome exit IP is not recognized as Tor")
    elif is_tor is None:
        issues.append("Tor check did not confirm Chrome's exit as Tor")
    if webrtc_leaks:
        issues.append("WebRTC exposed public address(es): " + ", ".join(webrtc_leaks))
    if not dns_policy_ok:
        issues.append("remote DNS/proxy policy flags missing")
    if udp53 is None:
        issues.append("UDP/53 inspection unavailable")
    elif udp53 > 0:
        issues.append(f"{udp53} UDP/53 socket(s) observed")
    issues.extend(measurement_errors)
    passed = not issues and is_tor is True
    summary = "No leaks detected" if passed else "; ".join(issues)
    if not passed and (measurement_errors or udp53 is None):
        summary = "Inconclusive/incomplete check: " + summary

    notes: list[str] = []
    if exit_matches is False and is_tor is True:
        notes.append(
            f"Chrome used a different verified Tor exit ({chrome_ip}) than the app's "
            f"current exit ({tor_exit_ip}). Tor selects circuits independently, so this "
            "is normal and is not a direct-connection leak."
        )
    return passed, summary, exit_matches, notes


def _read_cmdline(pid: int) -> list[str]:
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return []
    return parse_cmdline(raw)


def _tail(path: Path, limit: int = 900) -> str:
    try:
        text = path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""
    return text[-limit:]


def _terminate_process(proc: subprocess.Popen[bytes], grace: float = 4.0) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except OSError:
        try:
            proc.terminate()
        except OSError:
            pass
    try:
        proc.wait(timeout=grace)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            pass


class _CDPClient:
    """Minimal Chrome DevTools Protocol client over websocket-client."""

    def __init__(self, ws, timeout: float = 20.0) -> None:
        self._ws = ws
        self._next_id = 0
        self._timeout = timeout

    def call(self, method: str, params: dict[str, Any] | None = None, timeout: float | None = None):
        self._next_id += 1
        request_id = self._next_id
        self._ws.settimeout(timeout or self._timeout)
        self._ws.send(json.dumps({"id": request_id, "method": method, "params": params or {}}))
        deadline = time.monotonic() + (timeout or self._timeout)
        while True:
            if time.monotonic() > deadline:
                raise RuntimeError(f"DevTools call timed out: {method}")
            raw = self._ws.recv()
            if not raw:
                raise RuntimeError("DevTools websocket closed unexpectedly.")
            try:
                message = json.loads(raw)
            except (TypeError, ValueError):
                continue
            if message.get("id") != request_id:
                continue
            if "error" in message:
                error = message["error"]
                raise RuntimeError(
                    f"DevTools error for {method}: {error.get('message', error)}"
                )
            return message.get("result", {})

    def close(self) -> None:
        try:
            self._ws.close()
        except Exception:
            pass


def _fetch_json_via_http(port: int, path: str = "/json/list", timeout: float = 5.0) -> Any:
    import http.client

    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        body = response.read().decode("utf-8", "replace")
        if response.status != 200:
            raise RuntimeError(f"DevTools HTTP endpoint returned {response.status}")
        return json.loads(body)
    finally:
        connection.close()


class ChromeManager:
    """Launch the isolated browser and run controlled leak probes."""

    def __init__(
        self,
        paths: AppPaths,
        browser: BrowserInfo | None = None,
        *,
        socks_host: str = PROXY_HOST,
        socks_port: int = PROXY_PORT,
        probe_timeout: float = 30.0,
        vpn: Any | None = None,
    ) -> None:
        self.paths = paths
        self.browser = browser if browser is not None else detect_browser()
        self.socks_host = socks_host
        self.socks_port = socks_port
        self.probe_timeout = float(probe_timeout)
        self.vpn = vpn
        self._backend = "tor"
        self.profile_dir = paths.chrome_profile_dir
        self._process: subprocess.Popen[bytes] | None = None
        self._log_handle = None
        self._lock = __import__("threading").RLock()
        self._probe_lock = threading.RLock()
        self._probe_cancel = threading.Event()
        self._probe_processes: dict[int, tuple[subprocess.Popen, Path]] = {}
        self.paths.ensure()
        try:
            os.chmod(self.profile_dir, 0o700)
        except OSError:
            pass

    def set_backend(self, backend: str) -> None:
        """Select which backend's browser isolation diagnostics describe."""
        if backend not in ("tor", "vpn"):
            raise ValueError("Backend must be 'tor' or 'vpn'.")
        with self._lock:
            self._backend = backend

    # --------------------------------------------------------------- processes
    def _matching_pids(self) -> list[int]:
        pids: list[int] = []
        proc_root = Path("/proc")
        try:
            entries = list(proc_root.iterdir())
        except OSError:
            return pids
        profile = str(self.profile_dir)
        for entry in entries:
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            cmdline = _read_cmdline(pid)
            if cmdline and is_profile_cmdline(cmdline, profile):
                pids.append(pid)
        return sorted(pids)

    def is_running(self) -> bool:
        proc = self._process
        if proc is not None and proc.poll() is not None:
            self._process = None
            if self._log_handle is not None:
                try:
                    self._log_handle.close()
                except OSError:
                    pass
                self._log_handle = None
        return bool(self._matching_pids())

    def _browser_environment(self, profile: Path) -> dict[str, str]:
        """Keep crashpad/config/cache defaults out of the normal Chrome tree."""
        config = profile / "os-config"
        cache = profile / "os-cache"
        data = profile / "os-data"
        for directory in (config, cache, data):
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            directory.chmod(0o700)
        return {
            **os.environ,
            "XDG_CONFIG_HOME": str(config),
            "CHROME_CONFIG_HOME": str(config),
            "CHROME_USER_DATA_DIR": str(profile),
            "XDG_CACHE_HOME": str(cache),
            "XDG_DATA_HOME": str(data),
        }

    def _verified_browser_pid(self, pids: Sequence[int]) -> int:
        """Never infer protection merely from the isolated profile's name."""
        for pid in pids:
            cmdline = _read_cmdline(pid)
            if not cmdline or any(arg.startswith("--type=") for arg in cmdline):
                continue
            if all(verify_runtime_flags(cmdline, str(self.profile_dir)).values()):
                return pid
        raise RuntimeError(
            "Cannot verify the running isolated Chrome's protection flags. "
            "Close that browser window, then launch it again from the app."
        )

    def _require_vpn(self) -> Any:
        vpn = self.vpn
        if vpn is None or not bool(getattr(vpn, "is_running", False)):
            raise RuntimeError(
                "RiseupVPN is not running. Start RiseupVPN protection before using Chrome."
            )
        return vpn

    def _verified_vpn_browser_pid(self, pids: Sequence[int]) -> int:
        """Require VPN runtime flags and the current worker network namespace."""
        from .vpn_browser import verify_vpn_runtime_flags

        vpn = self._require_vpn()
        last_reason = ""
        for pid in pids:
            cmdline = _read_cmdline(pid)
            if not cmdline or any(arg.startswith("--type=") for arg in cmdline):
                continue
            flags = verify_vpn_runtime_flags(cmdline, str(self.profile_dir))
            missing = [name for name, ok in flags.items() if not ok]
            if missing:
                last_reason = "missing VPN isolation flags: " + ", ".join(missing)
                continue
            try:
                in_netns = bool(vpn.process_in_current_netns(pid))
            except Exception:
                in_netns = False
            if not in_netns:
                last_reason = (
                    "process is not inside the current RiseupVPN network namespace"
                )
                continue
            return pid
        detail = f" ({last_reason})" if last_reason else ""
        raise RuntimeError(
            "Cannot verify the running isolated Chrome in the RiseupVPN namespace"
            f"{detail}. Close that browser window, then launch it again from the app."
        )

    def _launch_vpn_locked(self, url: str) -> dict[str, Any]:
        from .vpn_browser import build_vpn_launch_args

        vpn = self._require_vpn()
        existing = self._matching_pids()
        if existing:
            pid = self._verified_vpn_browser_pid(existing)
            LOG.info("Existing isolated Chrome RiseupVPN namespace and flags verified.")
            return {"running": True, "reused": True, "pid": pid}

        self.paths.ensure()
        os.chmod(self.profile_dir, 0o700)
        args = build_vpn_launch_args(self.browser.path, self.profile_dir, url)
        env = self._browser_environment(self.profile_dir)
        log_path = str(self.paths.chrome_log)
        try:
            response = vpn.launch_browser(args, env, log_path)
        except Exception as exc:
            raise RuntimeError(
                f"Could not launch {self.browser.name} through RiseupVPN: {exc}"
            ) from exc
        pid = response.get("pid") if isinstance(response, dict) else None
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            raise RuntimeError("RiseupVPN worker returned an invalid Chrome PID.")
        if response.get("running") is not True:
            raise RuntimeError("Chrome exited while the VPN worker was launching the browser.")
        deadline = time.monotonic() + 5.0
        while True:
            try:
                self._verified_vpn_browser_pid([pid])
                break
            except RuntimeError as exc:
                if not Path(f"/proc/{pid}").is_dir():
                    raise RuntimeError("Chrome exited before VPN browser verification.") from exc
                if time.monotonic() >= deadline:
                    raise RuntimeError(f"Chrome VPN browser could not be verified: {exc}") from exc
                time.sleep(0.05)
        LOG.info(
            "%s is running (pid %s) inside the RiseupVPN namespace with VPN browser flags.",
            self.browser.name,
            pid,
        )
        return {"running": True, "reused": False, "pid": pid}

    def launch(self, url: str | None = None, via_vpn: bool = False) -> dict[str, Any]:
        with self._lock:
            if not self.browser or not self.browser.available:
                raise RuntimeError(
                    "Google Chrome or Chromium was not found. Install Chrome to use this feature."
                )
            url = str(url or "https://check.torproject.org/")
            if via_vpn:
                return self._launch_vpn_locked(url)
            existing = self._matching_pids()
            if existing:
                pid = self._verified_browser_pid(existing)
                LOG.info("Existing isolated Chrome protection flags verified.")
                return {"running": True, "reused": True, "pid": pid}

            self.paths.ensure()
            os.chmod(self.profile_dir, 0o700)
            args = build_launch_args(
                self.browser.path,
                self.profile_dir,
                url,
                socks_host=self.socks_host,
                socks_port=self.socks_port,
            )
            try:
                log_handle = self.paths.chrome_log.open("ab", buffering=0)
            except OSError as exc:
                raise RuntimeError(f"Could not open Chrome log: {exc}") from exc
            self._log_handle = log_handle
            LOG.info("Launching %s with isolated profile %s", self.browser.name, self.profile_dir)
            try:
                proc = subprocess.Popen(
                    args,
                    stdin=subprocess.DEVNULL,
                    stdout=log_handle,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                    close_fds=True,
                    env=self._browser_environment(self.profile_dir),
                )
            except OSError as exc:
                self._close_log()
                raise RuntimeError(f"Could not launch {self.browser.name}: {exc}") from exc
            self._process = proc

            # Give Chrome a moment to fail fast (bad flags, unavailable display, etc.).
            deadline = time.monotonic() + 1.5
            while time.monotonic() < deadline:
                code = proc.poll()
                if code is not None:
                    tail = _tail(self.paths.chrome_log)
                    self._close_log()
                    raise RuntimeError(
                        f"{self.browser.name} exited immediately (code {code})."
                        + (f" {tail.splitlines()[-1]}" if tail else "")
                    )
                if proc.pid in self._matching_pids():
                    break
                time.sleep(0.05)

            cmdline = _read_cmdline(proc.pid)
            flags = verify_runtime_flags(cmdline, str(self.profile_dir))
            missing = [name for name, ok in flags.items() if not ok]
            if not cmdline or missing:
                _terminate_process(proc)
                self._process = None
                self._close_log()
                raise RuntimeError(
                    "Could not verify Chrome's required isolation flags: "
                    + (", ".join(missing) if cmdline else "command line unreadable")
                )
            LOG.info("Chrome is running (pid %s) with Tor SOCKS5 and leak-mitigation flags.", proc.pid)
            return {"running": True, "reused": False, "pid": proc.pid}

    def _close_log(self) -> None:
        handle = self._log_handle
        self._log_handle = None
        if handle is not None:
            try:
                handle.close()
            except OSError:
                pass

    # -------------------------------------------------------------- leak check
    def _launch_probe(self, profile: Path, log_path: Path, url: str) -> subprocess.Popen[bytes]:
        if not self.browser or not self.browser.available:
            raise RuntimeError("Google Chrome or Chromium is not available for the leak check.")
        args = build_launch_args(
            self.browser.path,
            profile,
            url,
            headless=True,
            socks_host=self.socks_host,
            socks_port=self.socks_port,
        )
        handle = log_path.open("ab", buffering=0)
        try:
            return subprocess.Popen(
                args,
                stdin=subprocess.DEVNULL,
                stdout=handle,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                close_fds=True,
                env=self._browser_environment(profile),
            )
        finally:
            handle.close()

    def _count_udp53_sockets(self, root_pid: int) -> int | None:
        try:
            import psutil
        except Exception:
            return None
        try:
            pids = {root_pid}
            try:
                pids.update(child.pid for child in psutil.Process(root_pid).children(recursive=True))
            except Exception:
                return None
            count = 0
            for conn in psutil.net_connections(kind="udp"):
                if conn.pid not in pids:
                    continue
                if conn.raddr and getattr(conn.raddr, "port", None) == 53:
                    count += 1
            return count
        except Exception:
            return None

    def cancel_leak_checks(self) -> None:
        """Stop only temporary probes, not the intentionally persistent browser."""
        self._probe_cancel.set()
        with self._probe_lock:
            probes = list(self._probe_processes.values())
        for proc, directory in probes:
            _terminate_process(proc)
            shutil.rmtree(directory, ignore_errors=True)
        vpn = self.vpn
        if vpn is not None:
            try:
                vpn.cancel_browser_probe()
            except Exception as exc:
                LOG.debug("Could not cancel VPN browser probe: %s", exc)

    def _check_probe_cancelled(self, proc: subprocess.Popen) -> None:
        if self._probe_cancel.is_set() or proc.poll() is not None:
            raise RuntimeError("Chrome leak check cancelled or browser stopped.")

    def _run_cdp_probe(self, proc: subprocess.Popen[bytes], profile: Path,
                       log_path: Path, tor_exit_ip: str | None) -> LeakCheckResult:
        import websocket

        devtools_file = profile / "DevToolsActivePort"
        deadline = time.monotonic() + 18.0
        port: int | None = None
        while time.monotonic() < deadline:
            self._check_probe_cancelled(proc)
            if proc.poll() is not None:
                tail = _tail(log_path)
                raise RuntimeError(
                    "Headless Chrome exited before the leak check could start."
                    + (f" {tail.splitlines()[-1]}" if tail else "")
                )
            if devtools_file.is_file():
                try:
                    lines = devtools_file.read_text(encoding="utf-8").splitlines()
                    if lines and lines[0].strip().isdigit():
                        port = int(lines[0].strip())
                        break
                except OSError:
                    pass
            time.sleep(0.1)
        if port is None:
            raise RuntimeError("Timed out waiting for Chrome's DevTools endpoint.")

        cmdline = _read_cmdline(proc.pid)
        flag_map = verify_runtime_flags(cmdline, str(profile))
        if not cmdline:
            flag_map = {key: False for key in flag_map}
        runtime_flags_ok = all(flag_map.values())

        # Pick the page target that exposes the DevTools websocket.
        target_ws = ""
        target_deadline = time.monotonic() + 8.0
        while time.monotonic() < target_deadline:
            self._check_probe_cancelled(proc)
            try:
                targets = _fetch_json_via_http(port, "/json/list")
            except Exception:
                targets = []
            if isinstance(targets, list):
                pages = [t for t in targets if isinstance(t, dict) and t.get("type") == "page"]
                pages.sort(key=lambda t: 0 if t.get("url", "").startswith(("about:", "chrome:")) else 1)
                if pages and pages[0].get("webSocketDebuggerUrl"):
                    target_ws = str(pages[0]["webSocketDebuggerUrl"])
                    break
            time.sleep(0.15)
        if not target_ws:
            raise RuntimeError("Could not find a Chrome page target for the leak check.")

        ws = None
        client = None
        try:
            ws = websocket.create_connection(
                target_ws,
                timeout=20,
                suppress_origin=True,
                enable_multithread=False,
                http_no_proxy=["127.0.0.1", "localhost"],
            )
            client = _CDPClient(ws, timeout=22.0)
            client.call("Page.enable")
            client.call("Runtime.enable")
            client.call("Network.enable")

            def read_body_json() -> tuple[str, dict[str, Any] | None]:
                result = client.call(
                    "Runtime.evaluate",
                    {
                        "expression": "document.body ? document.body.innerText : ''",
                        "returnByValue": True,
                    },
                )
                value = result.get("result", {}).get("value", "")
                text = value if isinstance(value, str) else ""
                try:
                    payload = json.loads(text)
                    if isinstance(payload, dict):
                        return text, payload
                except ValueError:
                    pass
                return text, None

            client.call("Page.navigate", {"url": TOR_CHECK_URL})
            ip_payload: dict[str, Any] | None = None
            ip_deadline = time.monotonic() + 20.0
            while time.monotonic() < ip_deadline:
                self._check_probe_cancelled(proc)
                _, payload = read_body_json()
                if payload is not None and ("IP" in payload or "IsTor" in payload):
                    ip_payload = payload
                    break
                time.sleep(0.3)
            if ip_payload is None:
                raise RuntimeError(
                    "Chrome could not load the Tor check page through the SOCKS5 proxy."
                )
            chrome_ip = str(ip_payload.get("IP") or "").strip()
            is_tor_value = ip_payload.get("IsTor")
            is_tor = is_tor_value if isinstance(is_tor_value, bool) else None

            webrtc_js = r"""
            (async () => {
              const found = [];
              let pc = null;
              try {
                pc = new RTCPeerConnection({
                  iceServers: [{ urls: 'stun:stun.l.google.com:19302' }]
                });
                pc.onicecandidate = (event) => {
                  if (event.candidate && event.candidate.candidate) {
                    found.push(event.candidate.candidate);
                  }
                };
                pc.createDataChannel('ntd-probe');
                const offer = await pc.createOffer();
                await pc.setLocalDescription(offer);
                await new Promise((resolve) => setTimeout(resolve, 3500));
                if (pc.iceGatheringState !== 'complete') {
                  found.push('probe-error:ICE gathering did not complete');
                }
              } catch (err) {
                found.push('probe-error:' + String(err));
              } finally {
                if (pc) { try { pc.close(); } catch (e) {} }
              }
              return found;
            })()
            """
            candidates: list[str] = []
            measurement_errors: list[str] = []
            try:
                result = client.call(
                    "Runtime.evaluate",
                    {
                        "expression": webrtc_js,
                        "awaitPromise": True,
                        "returnByValue": True,
                    },
                    timeout=15.0,
                )
                if result.get("exceptionDetails"):
                    raise RuntimeError("WebRTC JavaScript evaluation failed")
                value = result.get("result", {}).get("value")
                if not isinstance(value, list):
                    raise RuntimeError("WebRTC probe did not return candidate observations")
                candidates = [str(item) for item in value if isinstance(item, str)]
                measurement_errors.extend(
                    "WebRTC measurement failed: " + item.removeprefix("probe-error:")
                    for item in candidates if item.startswith("probe-error:")
                )
            except Exception as exc:
                LOG.warning("WebRTC candidate probe failed: %s", exc)
                measurement_errors.append(f"WebRTC measurement failed: {exc}")

            webrtc_leaks = evaluate_webrtc_candidates(candidates, tor_ip=tor_exit_ip)
            udp53 = self._count_udp53_sockets(proc.pid)
            dns_policy_ok = bool(flag_map.get("remote_dns") and flag_map.get("socks_proxy"))
            passed, summary, exit_matches, leak_notes = evaluate_leak_check(
                flag_map=flag_map,
                runtime_flags_ok=runtime_flags_ok,
                chrome_ip=chrome_ip,
                is_tor=is_tor,
                tor_exit_ip=tor_exit_ip,
                webrtc_leaks=webrtc_leaks,
                dns_policy_ok=dns_policy_ok,
                udp53=udp53,
                measurement_errors=measurement_errors,
            )
            notes = [
                "Probe used a temporary headless Chrome profile with the same Tor flags.",
                f"Runtime isolation flags: {'all verified' if runtime_flags_ok else 'missing some'}.",
                f"WebRTC candidates observed: {len(parse_webrtc_candidates(candidates))}.",
                *leak_notes,
                *measurement_errors,
                *(["UDP socket inspection was unavailable; no clean result can be claimed."]
                  if udp53 is None else []),
            ]
            return LeakCheckResult(
                timestamp=time.time(),
                passed=passed,
                summary=summary,
                chrome_ip=chrome_ip,
                is_tor=is_tor,
                exit_matches_tor=exit_matches,
                webrtc_candidates=candidates,
                webrtc_leaks=webrtc_leaks,
                dns_policy_ok=dns_policy_ok,
                runtime_flags_ok=runtime_flags_ok,
                udp53_sockets=udp53,
                notes=notes,
                measurements_complete=not measurement_errors and udp53 is not None,
            )
        finally:
            if client is not None:
                client.close()
            elif ws is not None:
                try:
                    ws.close()
                except Exception:
                    pass

    def _run_vpn_leak_check(self, expected_exit_ip: str | None) -> LeakCheckResult:
        self._require_vpn()
        expected = str(expected_exit_ip or "").strip()
        if not expected:
            raise RuntimeError(
                "The RiseupVPN leak check requires the current VPN tunnel exit IP."
            )
        self.paths.leak_profiles_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(self.paths.leak_profiles_dir, 0o700)
        except OSError:
            pass
        probe_dir = Path(
            tempfile.mkdtemp(
                prefix="vpn-probe-", dir=str(self.paths.leak_profiles_dir)
            )
        )
        try:
            os.chmod(probe_dir, 0o700)
        except OSError:
            pass
        try:
            LOG.info(
                "Starting controlled Chrome leak check inside the RiseupVPN namespace."
            )
            with self._probe_lock:
                if self._probe_cancel.is_set():
                    raise RuntimeError("Chrome leak check cancelled during shutdown.")
            raw = self.vpn.run_browser_probe(
                self.browser,
                probe_dir,
                expected,
                timeout=max(45.0, self.probe_timeout),
            )
            if self._probe_cancel.is_set():
                raise RuntimeError("Chrome leak check cancelled during shutdown.")
            if isinstance(raw, LeakCheckResult):
                result = raw
            elif isinstance(raw, dict):
                result = LeakCheckResult.from_dict(raw)
            else:
                result = None
            if result is None:
                raise RuntimeError(
                    "RiseupVPN worker returned an invalid leak check result."
                )
            if result.is_tor is not False:
                result.is_tor = False
            LOG.info("VPN leak check finished: %s", result.summary)
            return result
        except Exception as exc:
            LOG.error("VPN leak check failed: %s", exc)
            raise RuntimeError(str(exc)) from exc
        finally:
            shutil.rmtree(probe_dir, ignore_errors=True)

    def run_leak_check(
        self,
        tor_exit_ip: str | None = None,
        via_vpn: bool = False,
        expected_exit_ip: str | None = None,
    ) -> LeakCheckResult:
        if not self.browser or not self.browser.available:
            raise RuntimeError("Google Chrome or Chromium is not available for the leak check.")
        if via_vpn:
            expected = expected_exit_ip if expected_exit_ip is not None else tor_exit_ip
            return self._run_vpn_leak_check(expected)
        self.paths.leak_profiles_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        probe_dir = Path(
            tempfile.mkdtemp(prefix="probe-", dir=str(self.paths.leak_profiles_dir))
        )
        try:
            os.chmod(probe_dir, 0o700)
        except OSError:
            pass
        log_path = self.paths.logs_dir / f"leak-probe-{int(time.time())}.log"
        proc: subprocess.Popen[bytes] | None = None
        try:
            LOG.info("Starting controlled Chrome leak check (headless, temporary profile).")
            with self._probe_lock:
                if self._probe_cancel.is_set():
                    raise RuntimeError("Chrome leak check cancelled during shutdown.")
                proc = self._launch_probe(probe_dir, log_path, "about:blank")
                self._probe_processes[proc.pid] = (proc, probe_dir)
            result = self._run_cdp_probe(proc, probe_dir, log_path, tor_exit_ip)
            LOG.info("Leak check finished: %s", result.summary)
            return result
        except Exception as exc:
            tail = _tail(log_path)
            LOG.error("Leak check failed: %s%s", exc, f" | {tail[-300:]}" if tail else "")
            raise RuntimeError(str(exc)) from exc
        finally:
            if proc is not None:
                _terminate_process(proc)
                with self._probe_lock:
                    self._probe_processes.pop(proc.pid, None)
            shutil.rmtree(probe_dir, ignore_errors=True)
            try:
                if log_path.exists() and log_path.stat().st_size == 0:
                    log_path.unlink()
            except OSError:
                pass

    # ------------------------------------------------------------- status/info
    def status(self) -> dict[str, Any]:
        return {
            "available": bool(self.browser and self.browser.available),
            "name": self.browser.name if self.browser else "",
            "version": self.browser.version if self.browser else "",
            "path": self.browser.path if self.browser else "",
            "running": self.is_running(),
            "pid_count": len(self._matching_pids()),
            "profile_dir": str(self.profile_dir),
        }

    def build_diagnostics(self) -> list[DiagnosticCheck]:
        checks: list[DiagnosticCheck] = []
        if self.browser and self.browser.available:
            checks.append(
                DiagnosticCheck(
                    "Chrome",
                    "ok",
                    f"{self.browser.name} {self.browser.version} ({self.browser.path})",
                )
            )
        else:
            checks.append(
                DiagnosticCheck(
                    "Chrome",
                    "error",
                    "Google Chrome or Chromium was not found. Install Chrome to launch a browser.",
                )
            )
        try:
            mode = self.profile_dir.stat().st_mode & 0o777
            profile_ok = self.profile_dir.is_dir() and mode == 0o700
            checks.append(
                DiagnosticCheck(
                    "Chrome profile",
                    "ok" if profile_ok else "warn",
                    f"{self.profile_dir} (isolated, mode {mode:o})",
                )
            )
        except OSError:
            checks.append(
                DiagnosticCheck(
                    "Chrome profile", "error",
                    f"{self.profile_dir} is unavailable",
                )
            )
        pids = self._matching_pids()
        running = bool(pids)
        isolation_status = "info"
        via_vpn = self._backend == "vpn"
        if via_vpn:
            isolation_detail = (
                "Isolated Chrome is not running; RiseupVPN launches it inside the VPN namespace"
            )
        else:
            isolation_detail = "Isolated Chrome is not running"
        if running:
            try:
                if via_vpn:
                    self._verified_vpn_browser_pid(pids)
                    isolation_detail = (
                        "Running browser's RiseupVPN namespace and isolation flags verified"
                    )
                else:
                    self._verified_browser_pid(pids)
                    isolation_detail = (
                        "Running browser's Tor SOCKS5 and isolation flags verified"
                    )
                isolation_status = "ok"
            except RuntimeError as exc:
                isolation_status = "warn"
                isolation_detail = str(exc)
        checks.append(
            DiagnosticCheck(
                "Chrome isolation",
                isolation_status,
                isolation_detail,
            )
        )
        return checks
