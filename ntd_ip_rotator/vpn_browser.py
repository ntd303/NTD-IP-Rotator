"""VPN browser policy, namespace checks and leak evaluation.

The VPN browser runs inside the worker's network namespace, which contains
only loopback and the OpenVPN tunnel interface. Chrome is launched there as an
unprivileged user via a nested user namespace, without any Tor proxy flags.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Iterable, Sequence

from .chrome_manager import (
    BrowserInfo,
    LeakCheckResult,
    _CDPClient,
    _fetch_json_via_http,
    _read_cmdline,
    _tail,
    _terminate_process,
    _validate_isolated_profile,
    evaluate_webrtc_candidates,
    parse_webrtc_candidates,
)

LOG = logging.getLogger("ntd.vpn.browser")

VPN_INTERFACE = "ntdvpn0"
VPN_DNS_SERVER = "10.42.0.1"
VPN_EXIT_ENDPOINTS = (
    "https://api.ipify.org?format=json",
    "https://ifconfig.co/json",
)
CHROME_NESTED_UID = 1000
CHROME_NESTED_GID = 1000

VPN_WEBRTC_JS = r"""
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
    pc.createDataChannel('ntd-vpn-probe');
    await pc.setLocalDescription(await pc.createOffer());
    await new Promise((resolve) => {
      if (pc.iceGatheringState === 'complete') return resolve();
      const timer = setTimeout(resolve, 15000);
      pc.onicegatheringstatechange = () => {
        if (pc.iceGatheringState === 'complete') {
          clearTimeout(timer);
          resolve();
        }
      };
    });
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


def _vpn_webrtc_probe_script() -> str:
    # Called only after namespace verification. This tunnel is IPv4-only;
    # allowing Chrome to try the STUN hostname's IPv6 records can leave ICE
    # gathering pending for ~40 seconds despite a valid IPv4 candidate.
    try:
        addresses = socket.getaddrinfo(
            "stun.l.google.com", 19302, socket.AF_INET, socket.SOCK_DGRAM
        )
        for item in addresses:
            address = ipaddress.ip_address(item[4][0])
            if address.version == 4 and address.is_global and not address.is_multicast:
                return VPN_WEBRTC_JS.replace(
                    "stun:stun.l.google.com:19302", f"stun:{address}:19302"
                )
    except (OSError, ValueError, IndexError, TypeError) as exc:
        raise RuntimeError(f"VPN DNS could not resolve the STUN IPv4 endpoint: {exc}") from exc
    raise RuntimeError("VPN DNS returned no public IPv4 STUN endpoint.")


def build_vpn_launch_args(
    executable: str,
    profile_dir: Path | str,
    url: str,
    *,
    headless: bool = False,
) -> list[str]:
    """Build Chrome flags for the namespace VPN backend (no proxy flags)."""
    if not executable:
        raise ValueError("Chrome executable is required.")
    profile = _validate_isolated_profile(profile_dir)
    url = str(url or "").strip()
    if not url:
        raise ValueError("A launch URL is required.")
    if not (
        url.startswith(("https://", "http://"))
        or url in {"about:blank", "chrome://newtab/"}
    ):
        raise ValueError("Launch URL must be an http(s) URL or about:blank.")

    args = [
        str(executable),
        f"--user-data-dir={profile}",
        "--no-proxy-server",
        "--webrtc-ip-handling-policy=default_public_interface_only",
        "--disable-quic",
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


def verify_vpn_runtime_flags(args: Sequence[str], profile_dir: str) -> dict[str, bool]:
    """Verify the security-relevant flags on a running VPN Chrome cmdline."""
    args = [str(a) for a in (args or [])]
    expected_profile = f"--user-data-dir={profile_dir}"
    forbidden_prefixes = (
        "--proxy-server",
        "--proxy-bypass-list",
        "--host-resolver-rules",
        "--force-webrtc-ip-handling-policy",
    )
    has_tor_proxy_flag = False
    for arg in args:
        if any(arg == prefix or arg.startswith(prefix + "=") for prefix in forbidden_prefixes):
            has_tor_proxy_flag = True
        if "disable_non_proxied_udp" in arg:
            has_tor_proxy_flag = True
    return {
        "isolated_profile": expected_profile in args,
        "no_proxy_server": "--no-proxy-server" in args,
        "no_tor_proxy_flags": not has_tor_proxy_flag,
        "webrtc_vpn_policy": (
            "--webrtc-ip-handling-policy=default_public_interface_only" in args
            and not has_tor_proxy_flag
        ),
        "quic_disabled": "--disable-quic" in args,
        "background_networking_disabled": "--disable-background-networking" in args,
    }


def _parse_public_ip(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    try:
        addr = ipaddress.ip_address(value.strip())
    except ValueError:
        return ""
    if not addr.is_global or addr.is_multicast:
        return ""
    return addr.compressed


def evaluate_vpn_leak_check(
    *,
    flag_map: dict[str, bool],
    runtime_flags_ok: bool,
    chrome_ip: str,
    expected_exit_ip: str,
    webrtc_leaks: Sequence[str],
    dns_policy_ok: bool,
    namespace_ok: bool,
    udp53_non_vpn: int | None,
    measurement_errors: Sequence[str] = (),
) -> tuple[bool, str, bool | None, list[str]]:
    """Evaluate VPN browser probe facts.

    Returns ``(passed, summary, exit_matches, notes)``. Every guard must be
    affirmatively verified; missing measurements are inconclusive and fail.
    """
    expected = _parse_public_ip(expected_exit_ip)
    observed = _parse_public_ip(chrome_ip)
    exit_matches: bool | None = None
    if expected and observed:
        exit_matches = observed == expected

    issues: list[str] = []
    flags_ok = bool(flag_map) and all(flag_map.values())
    if not runtime_flags_ok or not flags_ok:
        missing = [key for key, ok in flag_map.items() if not ok]
        if not flag_map:
            issues.append("runtime flags could not be verified")
        elif missing:
            issues.append("missing flags: " + ", ".join(missing))
        else:
            issues.append("runtime flags could not be verified")
    if not namespace_ok:
        issues.append("Chrome is not running in the isolated VPN network namespace")
    if not observed:
        issues.append("Chrome did not report a public exit IP")
    if not expected:
        issues.append("VPN tunnel exit IP could not be verified")
    elif observed and observed != expected:
        issues.append(
            f"Chrome exit IP ({observed}) does not match the VPN tunnel exit ({expected})"
        )
    if webrtc_leaks:
        issues.append("WebRTC exposed public address(es): " + ", ".join(webrtc_leaks))
    if not dns_policy_ok:
        issues.append("DNS resolver is not confined to the VPN namespace")
    if udp53_non_vpn is None:
        issues.append("UDP/53 inspection unavailable")
    elif udp53_non_vpn > 0:
        issues.append(f"{udp53_non_vpn} non-VPN UDP/53 socket(s) observed")
    issues.extend(str(item) for item in measurement_errors)

    passed = (
        not issues
        and runtime_flags_ok
        and flags_ok
        and namespace_ok
        and exit_matches is True
        and dns_policy_ok
        and udp53_non_vpn == 0
        and not webrtc_leaks
    )
    summary = "No leaks detected" if passed else "; ".join(issues)
    if not passed and (measurement_errors or udp53_non_vpn is None):
        summary = "Inconclusive/incomplete check: " + summary

    notes: list[str] = []
    if exit_matches is False:
        notes.append(
            f"Chrome reported exit {observed}, but the VPN tunnel exit was {expected}. "
            "The mismatch means the probe cannot be trusted."
        )
    return passed, summary, exit_matches, notes


def parse_resolv_nameservers(text: str) -> list[str]:
    names: list[str] = []
    if not isinstance(text, str):
        return names
    for line in text.splitlines():
        cleaned = line.split("#", 1)[0].split(";", 1)[0].strip()
        parts = cleaned.split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            names.append(parts[1])
    return names


def vpn_dns_policy_ok(resolv_text: str) -> bool:
    names = parse_resolv_nameservers(resolv_text)
    return bool(names) and all(name == VPN_DNS_SERVER for name in names)


def _ip_json(*args: str) -> Any:
    proc = subprocess.run(
        ["ip", *args],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"ip {' '.join(args)} failed: {proc.stderr.strip()}")
    return json.loads(proc.stdout)


def verify_vpn_namespace() -> tuple[bool, list[str], str]:
    """Check that the current network namespace has only lo + ntdvpn0."""
    names: list[str] = []
    try:
        links = _ip_json("-j", "link", "show")
        names = sorted({
            link["ifname"]
            for link in links
            if isinstance(link, dict) and isinstance(link.get("ifname"), str)
        })
        routes = _ip_json("-j", "route", "show", "default")
        default_ok = (
            isinstance(routes, list)
            and bool(routes)
            and all(isinstance(r, dict) and r.get("dev") == VPN_INTERFACE for r in routes)
        )
        dns_route = _ip_json("-j", "route", "get", VPN_DNS_SERVER)
        dns_ok = (
            isinstance(dns_route, list)
            and bool(dns_route)
            and isinstance(dns_route[0], dict)
            and dns_route[0].get("dev") == VPN_INTERFACE
        )
        expected = ["lo", VPN_INTERFACE]
        ok = names == expected and default_ok and dns_ok
        if ok:
            detail = f"Network namespace has only {', '.join(expected)}; default and DNS routes use {VPN_INTERFACE}"
        else:
            detail = (
                f"Interfaces {names}; default route ok={default_ok}; "
                f"DNS route via {VPN_INTERFACE} ok={dns_ok}"
            )
        return ok, names, detail
    except Exception as exc:
        return False, names, f"Namespace verification failed: {exc}"


def count_non_vpn_udp53(
    connections: Iterable[Any], pids: set[int], vpn_dns: str = VPN_DNS_SERVER
) -> int:
    count = 0
    for conn in connections:
        if getattr(conn, "pid", None) not in pids:
            continue
        raddr = getattr(conn, "raddr", None)
        if not raddr:
            continue
        ip = getattr(raddr, "ip", None)
        port = getattr(raddr, "port", None)
        if ip is None and isinstance(raddr, (tuple, list)) and len(raddr) >= 2:
            ip, port = raddr[0], raddr[1]
        if port != 53:
            continue
        if str(ip) == vpn_dns:
            continue
        count += 1
    return count


def _count_non_vpn_udp53(root_pid: int) -> int | None:
    try:
        import psutil
    except Exception:
        return None
    try:
        pids = {root_pid}
        try:
            pids.update(
                child.pid for child in psutil.Process(root_pid).children(recursive=True)
            )
        except Exception:
            return None
        connections = psutil.net_connections(kind="udp")
        return count_non_vpn_udp53(connections, pids)
    except Exception:
        return None


def _probe_environment(profile: Path) -> dict[str, str]:
    config = profile / "os-config"
    cache = profile / "os-cache"
    data = profile / "os-data"
    for directory in (config, cache, data):
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            directory.chmod(0o700)
        except OSError:
            pass
    return {
        **os.environ,
        "XDG_CONFIG_HOME": str(config),
        "CHROME_CONFIG_HOME": str(config),
        "CHROME_USER_DATA_DIR": str(profile),
        "XDG_CACHE_HOME": str(cache),
        "XDG_DATA_HOME": str(data),
    }


def _check_probe_state(
    proc: subprocess.Popen,
    cancel_event: threading.Event | None,
    deadline: float,
    log_path: Path,
) -> None:
    if cancel_event is not None and cancel_event.is_set():
        raise RuntimeError("Chrome VPN leak check cancelled.")
    if proc.poll() is not None:
        tail = _tail(log_path)
        raise RuntimeError(
            "Headless Chrome exited before the VPN leak check completed."
            + (f" {tail.splitlines()[-1]}" if tail else "")
        )
    if time.monotonic() >= deadline:
        raise RuntimeError("Chrome VPN leak check timed out.")


def _launch_probe(
    browser: BrowserInfo, profile: Path, log_path: Path
) -> subprocess.Popen[bytes]:
    unshare = shutil.which("unshare")
    if not unshare:
        raise RuntimeError("unshare is required for the isolated VPN browser probe.")
    args = build_vpn_launch_args(
        browser.path, profile, "about:blank", headless=True
    )
    command = [
        unshare,
        "--user",
        f"--map-user={CHROME_NESTED_UID}",
        f"--map-group={CHROME_NESTED_GID}",
        "--",
        *args,
    ]
    env = _probe_environment(profile)
    handle = log_path.open("ab", buffering=0)
    try:
        return subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=handle,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            close_fds=True,
            env=env,
        )
    finally:
        handle.close()


def _wait_devtools_port(
    proc: subprocess.Popen,
    profile: Path,
    log_path: Path,
    cancel_event: threading.Event | None,
    deadline: float,
) -> int:
    devtools_file = profile / "DevToolsActivePort"
    while time.monotonic() < deadline:
        _check_probe_state(proc, cancel_event, deadline, log_path)
        if devtools_file.is_file():
            try:
                lines = devtools_file.read_text(encoding="utf-8").splitlines()
                if lines and lines[0].strip().isdigit():
                    port = int(lines[0].strip())
                    if 1 <= port <= 65535:
                        return port
            except OSError:
                pass
        time.sleep(0.1)
    raise RuntimeError("Timed out waiting for Chrome's DevTools endpoint.")


def _connect_cdp(
    proc: subprocess.Popen,
    port: int,
    log_path: Path,
    cancel_event: threading.Event | None,
    deadline: float,
):
    import websocket

    target_ws = ""
    while time.monotonic() < deadline:
        _check_probe_state(proc, cancel_event, deadline, log_path)
        try:
            targets = _fetch_json_via_http(port, "/json/list")
        except Exception:
            targets = []
        if isinstance(targets, list):
            pages = [t for t in targets if isinstance(t, dict) and t.get("type") == "page"]
            pages.sort(
                key=lambda t: 0
                if str(t.get("url", "")).startswith(("about:", "chrome:"))
                else 1
            )
            if pages and pages[0].get("webSocketDebuggerUrl"):
                target_ws = str(pages[0]["webSocketDebuggerUrl"])
                break
        time.sleep(0.15)
    if not target_ws:
        raise RuntimeError("Could not find a Chrome page target for the VPN leak check.")
    remaining = max(2.0, min(15.0, deadline - time.monotonic()))
    try:
        ws = websocket.create_connection(
            target_ws,
            timeout=remaining,
            suppress_origin=True,
            enable_multithread=False,
            http_no_proxy=["127.0.0.1", "localhost"],
        )
    except Exception as exc:
        raise RuntimeError(f"Could not connect to Chrome DevTools: {exc}") from exc
    client = _CDPClient(ws, timeout=remaining)
    try:
        client.call("Page.enable")
        client.call("Runtime.enable")
        client.call("Network.enable")
        client.call("Network.setCacheDisabled", {"cacheDisabled": True})
    except Exception:
        client.close()
        raise
    return client


def _read_body_json(
    client: _CDPClient,
    timeout: float,
) -> dict[str, Any] | None:
    result = client.call(
        "Runtime.evaluate",
        {
            "expression": "document.body ? document.body.innerText : ''",
            "returnByValue": True,
        },
        timeout=timeout,
    )
    value = result.get("result", {}).get("value", "")
    if not isinstance(value, str):
        return None
    try:
        payload = json.loads(value)
    except ValueError:
        return None
    return payload if isinstance(payload, dict) else None


def _load_chrome_exit_ip(
    client: _CDPClient,
    proc: subprocess.Popen,
    log_path: Path,
    cancel_event: threading.Event | None,
    deadline: float,
) -> str:
    for url in VPN_EXIT_ENDPOINTS:
        now = time.monotonic()
        if now >= deadline:
            break
        endpoint_deadline = min(deadline, now + 15.0)
        try:
            client.call("Page.navigate", {"url": url}, timeout=min(10.0, max(2.0, deadline - now)))
        except Exception as exc:
            LOG.debug("VPN exit IP endpoint navigation failed for %s: %s", url, exc)
            continue
        while time.monotonic() < endpoint_deadline:
            _check_probe_state(proc, cancel_event, deadline, log_path)
            try:
                payload = _read_body_json(client, timeout=min(8.0, max(2.0, deadline - time.monotonic())))
            except Exception:
                payload = None
            if payload is not None:
                for key in ("ip", "IP"):
                    ip = _parse_public_ip(payload.get(key))
                    if ip:
                        return ip
            time.sleep(0.25)
    raise RuntimeError("Chrome could not confirm a public exit IP through the VPN.")


def run_vpn_browser_probe(
    browser: BrowserInfo,
    profile_dir: Path,
    expected_exit_ip: str,
    timeout: float = 45.0,
    cancel_event: threading.Event | None = None,
) -> LeakCheckResult:
    """Run a controlled headless Chrome probe inside the VPN network namespace.

    This function must execute inside the worker namespace; it refuses to
    launch Chrome unless the current namespace contains only lo + ntdvpn0.
    """
    if not browser or not browser.available:
        raise RuntimeError("Google Chrome or Chromium is not available for the VPN leak check.")
    expected = _parse_public_ip(expected_exit_ip)
    if not expected:
        raise RuntimeError("The VPN tunnel exit IP is not a public address.")
    namespace_ok, namespace_names, namespace_detail = verify_vpn_namespace()
    if not namespace_ok:
        raise RuntimeError(
            "Refusing to launch VPN browser outside the isolated VPN network namespace: "
            + namespace_detail
        )
    profile = _validate_isolated_profile(profile_dir)
    profile.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        profile.chmod(0o700)
    except OSError:
        pass
    log_path = profile / "probe.log"
    deadline = time.monotonic() + max(5.0, float(timeout))
    proc: subprocess.Popen[bytes] | None = None
    client: _CDPClient | None = None
    try:
        LOG.info("Starting headless Chrome VPN leak probe in isolated namespace.")
        proc = _launch_probe(browser, profile, log_path)
        port = _wait_devtools_port(proc, profile, log_path, cancel_event, deadline)
        cmdline = _read_cmdline(proc.pid)
        flag_map = verify_vpn_runtime_flags(cmdline, str(profile))
        if not cmdline:
            flag_map = {key: False for key in flag_map}
        runtime_flags_ok = bool(flag_map) and all(flag_map.values())
        if not runtime_flags_ok:
            missing = [name for name, ok in flag_map.items() if not ok]
            raise RuntimeError(
                "Could not verify Chrome's VPN isolation flags: "
                + (", ".join(missing) if missing else "command line unreadable")
            )
        client = _connect_cdp(proc, port, log_path, cancel_event, deadline)
        chrome_ip = _load_chrome_exit_ip(
            client, proc, log_path, cancel_event, deadline
        )

        candidates: list[str] = []
        measurement_errors: list[str] = []
        try:
            remaining = deadline - time.monotonic()
            if remaining <= 1.0:
                raise RuntimeError("no time left for WebRTC probe")
            result = client.call(
                "Runtime.evaluate",
                {
                    "expression": _vpn_webrtc_probe_script(),
                    "awaitPromise": True,
                    "returnByValue": True,
                },
                timeout=max(2.0, min(20.0, remaining)),
            )
            if result.get("exceptionDetails"):
                raise RuntimeError("WebRTC JavaScript evaluation failed")
            value = result.get("result", {}).get("value")
            if not isinstance(value, list):
                raise RuntimeError("WebRTC probe did not return candidate observations")
            candidates = [str(item) for item in value if isinstance(item, str)]
            measurement_errors.extend(
                "WebRTC measurement failed: " + item.removeprefix("probe-error:")
                for item in candidates
                if item.startswith("probe-error:")
            )
        except Exception as exc:
            LOG.warning("VPN WebRTC candidate probe failed: %s", exc)
            measurement_errors.append(f"WebRTC measurement failed: {exc}")

        webrtc_leaks = evaluate_webrtc_candidates(candidates, expected)
        try:
            resolv_text = Path("/etc/resolv.conf").read_text(
                encoding="utf-8", errors="replace"
            )
            dns_policy_ok = vpn_dns_policy_ok(resolv_text)
        except OSError:
            dns_policy_ok = False
        udp53_non_vpn = _count_non_vpn_udp53(proc.pid)

        namespace_after_ok, namespace_after_names, namespace_after_detail = (
            verify_vpn_namespace()
        )
        namespace_ok = namespace_ok and namespace_after_ok
        if not namespace_after_ok:
            namespace_names = namespace_after_names
        passed, summary, exit_matches, leak_notes = evaluate_vpn_leak_check(
            flag_map=flag_map,
            runtime_flags_ok=runtime_flags_ok,
            chrome_ip=chrome_ip,
            expected_exit_ip=expected,
            webrtc_leaks=webrtc_leaks,
            dns_policy_ok=dns_policy_ok,
            namespace_ok=namespace_ok,
            udp53_non_vpn=udp53_non_vpn,
            measurement_errors=measurement_errors,
        )
        notes = [
            "Probe used a temporary headless Chrome profile launched through a nested "
            "user namespace inside the VPN network namespace.",
            "Traffic exits through the RiseupVPN tunnel; the provider can see the "
            "connecting client address.",
            f"Namespace interfaces at launch: {', '.join(namespace_names)}.",
            f"Runtime isolation flags: {'all verified' if runtime_flags_ok else 'missing some'}.",
            f"WebRTC candidates observed: {len(parse_webrtc_candidates(candidates))}.",
            *leak_notes,
            *measurement_errors,
            *(
                [f"Namespace changed during probe: {namespace_after_detail}"]
                if not namespace_after_ok
                else []
            ),
            *(
                ["UDP socket inspection was unavailable; no clean result can be claimed."]
                if udp53_non_vpn is None
                else []
            ),
        ]
        return LeakCheckResult(
            timestamp=time.time(),
            passed=passed,
            summary=summary,
            chrome_ip=chrome_ip,
            is_tor=False,
            exit_matches_tor=exit_matches,
            webrtc_candidates=candidates,
            webrtc_leaks=webrtc_leaks,
            dns_policy_ok=dns_policy_ok,
            runtime_flags_ok=runtime_flags_ok,
            udp53_sockets=udp53_non_vpn,
            notes=notes,
            measurements_complete=not measurement_errors and udp53_non_vpn is not None,
        )
    finally:
        if client is not None:
            client.close()
        if proc is not None:
            _terminate_process(proc)
        try:
            if log_path.exists() and log_path.stat().st_size == 0:
                log_path.unlink()
        except OSError:
            pass
