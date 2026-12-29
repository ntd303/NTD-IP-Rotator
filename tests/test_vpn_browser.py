"""VPN browser flags, namespace/DNS checks and leak evaluation."""

from __future__ import annotations

from collections import namedtuple
from pathlib import Path

import pytest

from ntd_ip_rotator.chrome_manager import BrowserInfo, build_launch_args
from ntd_ip_rotator.vpn_browser import (
    build_vpn_launch_args,
    count_non_vpn_udp53,
    evaluate_vpn_leak_check,
    parse_resolv_nameservers,
    run_vpn_browser_probe,
    verify_vpn_namespace,
    verify_vpn_runtime_flags,
    vpn_dns_policy_ok,
)


def test_vpn_launch_args_drop_all_tor_flags_and_set_vpn_policy(tmp_path):
    profile = tmp_path / "isolated-profile"
    args = build_vpn_launch_args(
        "/usr/bin/google-chrome",
        profile,
        "https://example.org/",
    )
    assert args[0] == "/usr/bin/google-chrome"
    assert args[-1] == "https://example.org/"
    assert f"--user-data-dir={profile}" in args
    assert "--no-proxy-server" in args
    assert "--webrtc-ip-handling-policy=default_public_interface_only" in args
    assert "--disable-quic" in args
    assert "--disable-background-networking" in args
    assert "--disable-component-update" in args
    assert "--disable-sync" in args
    assert "--no-first-run" in args
    assert "--no-default-browser-check" in args
    assert "--password-store=basic" in args
    assert not any(arg.startswith("--remote-debugging") for arg in args)
    joined = " ".join(args)
    assert "--proxy-server" not in joined
    assert "--proxy-bypass-list" not in joined
    assert "--host-resolver-rules" not in joined
    assert "--force-webrtc-ip-handling-policy" not in joined
    assert "disable_non_proxied_udp" not in joined
    assert not any(".config/google-chrome" in arg for arg in args)

    headless = build_vpn_launch_args(
        "/usr/bin/google-chrome", profile, "about:blank", headless=True
    )
    assert "--headless=new" in headless
    assert "--disable-gpu" in headless
    assert "--remote-debugging-address=127.0.0.1" in headless
    assert "--remote-debugging-port=0" in headless
    assert "--no-proxy-server" in headless
    assert headless[-1] == "about:blank"

    with pytest.raises(ValueError):
        build_vpn_launch_args("", profile, "about:blank")
    with pytest.raises(ValueError):
        build_vpn_launch_args("chrome", Path.home() / ".config/google-chrome", "about:blank")
    with pytest.raises(ValueError):
        build_vpn_launch_args("chrome", profile, "javascript:alert(1)")
    with pytest.raises(ValueError):
        build_vpn_launch_args("chrome", profile, "")


def test_verify_vpn_runtime_flags_accepts_clean_vpn_launch(tmp_path):
    profile = str(tmp_path / "isolated-profile")
    args = build_vpn_launch_args("/usr/bin/google-chrome", Path(profile), "about:blank")
    flags = verify_vpn_runtime_flags(args, profile)
    assert flags == {
        "isolated_profile": True,
        "no_proxy_server": True,
        "no_tor_proxy_flags": True,
        "webrtc_vpn_policy": True,
        "quic_disabled": True,
        "background_networking_disabled": True,
    }


def test_verify_vpn_runtime_flags_rejects_tor_flags_and_missing_flags(tmp_path, monkeypatch):
    profile = "/tmp/ntd-vpn-profile"
    good = build_vpn_launch_args("/usr/bin/google-chrome", Path(profile), "about:blank")

    for extra in (
        ["--proxy-server=socks5://127.0.0.1:9050"],
        ["--proxy-bypass-list=<-loopback>"],
        ["--host-resolver-rules=MAP * ~NOTFOUND"],
        ["--force-webrtc-ip-handling-policy=disable_non_proxied_udp"],
        ["--webrtc-ip-handling-policy=disable_non_proxied_udp"],
    ):
        flags = verify_vpn_runtime_flags([*good, *extra], profile)
        assert flags["no_tor_proxy_flags"] is False

    flags = verify_vpn_runtime_flags([a for a in good if not a.startswith(
        "--webrtc-ip-handling-policy="
    )], profile)
    assert flags["webrtc_vpn_policy"] is False
    flags = verify_vpn_runtime_flags([a for a in good if a != "--no-proxy-server"], profile)
    assert flags["no_proxy_server"] is False
    flags = verify_vpn_runtime_flags([a for a in good if a != "--disable-quic"], profile)
    assert flags["quic_disabled"] is False
    flags = verify_vpn_runtime_flags([a for a in good if a != "--disable-background-networking"], profile)
    assert flags["background_networking_disabled"] is False
    flags = verify_vpn_runtime_flags(good, "/tmp/other-profile")
    assert flags["isolated_profile"] is False

    # A Tor launch must never pass as a VPN launch.
    tor_args = build_launch_args("/usr/bin/google-chrome", Path(profile), "about:blank")
    tor_flags = verify_vpn_runtime_flags(tor_args, profile)
    assert tor_flags["no_proxy_server"] is False
    assert tor_flags["no_tor_proxy_flags"] is False
    assert tor_flags["webrtc_vpn_policy"] is False


def _clean_flags():
    return {
        "isolated_profile": True,
        "no_proxy_server": True,
        "no_tor_proxy_flags": True,
        "webrtc_vpn_policy": True,
        "quic_disabled": True,
        "background_networking_disabled": True,
    }


def _check(**overrides):
    kwargs = {
        "flag_map": _clean_flags(),
        "runtime_flags_ok": True,
        "chrome_ip": "51.158.144.31",
        "expected_exit_ip": "51.158.144.31",
        "webrtc_leaks": [],
        "dns_policy_ok": True,
        "namespace_ok": True,
        "udp53_non_vpn": 0,
        "measurement_errors": (),
    }
    kwargs.update(overrides)
    return evaluate_vpn_leak_check(**kwargs)


def test_evaluate_vpn_leak_check_passes_only_on_complete_clean_evidence():
    passed, summary, exit_matches, notes = _check()
    assert passed is True
    assert summary == "No leaks detected"
    assert exit_matches is True
    assert notes == []

    passed, summary, exit_matches, notes = _check(
        chrome_ip="51.159.197.108", expected_exit_ip="51.158.144.31"
    )
    assert passed is False
    assert exit_matches is False
    assert "exit" in summary.lower()
    assert any("51.159.197.108" in note and "51.158.144.31" in note for note in notes)

    for bad_ip in ("", "10.42.0.12", "127.0.0.1", "not-an-ip", "192.0.2.5"):
        passed, summary, exit_matches, _ = _check(chrome_ip=bad_ip)
        assert passed is False
        assert exit_matches is None
        assert "public" in summary.lower()


def test_evaluate_vpn_leak_check_fails_for_every_missing_guard():
    passed, summary, _, _ = _check(webrtc_leaks=["8.8.8.8"])
    assert passed is False
    assert "WebRTC" in summary and "8.8.8.8" in summary

    passed, summary, _, _ = _check(namespace_ok=False)
    assert passed is False
    assert "namespace" in summary.lower()

    flags = _clean_flags()
    flags["no_tor_proxy_flags"] = False
    passed, summary, _, _ = _check(flag_map=flags)
    assert passed is False
    assert "no_tor_proxy_flags" in summary

    passed, summary, _, _ = _check(flag_map=flags, runtime_flags_ok=True)
    assert passed is False

    passed, summary, _, _ = _check(runtime_flags_ok=False)
    assert passed is False
    assert "flag" in summary.lower()

    passed, summary, _, _ = _check(dns_policy_ok=False)
    assert passed is False
    assert "DNS" in summary

    passed, summary, _, _ = _check(udp53_non_vpn=None)
    assert passed is False
    assert summary.startswith("Inconclusive/incomplete check:")
    assert "UDP/53" in summary

    passed, summary, _, _ = _check(udp53_non_vpn=2)
    assert passed is False
    assert "non-VPN UDP/53" in summary

    passed, summary, _, _ = _check(measurement_errors=["WebRTC measurement failed: x"])
    assert passed is False
    assert summary.startswith("Inconclusive/incomplete check:")
    assert "WebRTC measurement failed" in summary

    passed, summary, exit_matches, _ = _check(expected_exit_ip="")
    assert passed is False
    assert exit_matches is None

    passed, summary, _, _ = _check(flag_map={})
    assert passed is False


def test_resolv_conf_dns_policy_requires_only_vpn_resolver():
    text = (
        "# generated\n"
        "nameserver 10.42.0.1\n"
        "options timeout:2 attempts:2\n"
        "search example.org\n"
    )
    assert parse_resolv_nameservers(text) == ["10.42.0.1"]
    assert vpn_dns_policy_ok(text) is True
    assert vpn_dns_policy_ok("nameserver 10.42.0.1\nnameserver 8.8.8.8\n") is False
    assert vpn_dns_policy_ok("nameserver 127.0.0.53\n") is False
    assert vpn_dns_policy_ok("") is False
    assert vpn_dns_policy_ok("search example.org\n") is False
    assert vpn_dns_policy_ok("; nameserver 10.42.0.1\n") is False


def test_verify_vpn_namespace_requires_only_lo_and_vpn_interface(monkeypatch):
    outputs = {
        ("ip", "-j", "link", "show"): [{"ifname": "lo"}, {"ifname": "ntdvpn0"}],
        ("ip", "-j", "route", "show", "default"): [{"dst": "default", "dev": "ntdvpn0"}],
        ("ip", "-j", "route", "get", "10.42.0.1"): [{"dst": "10.42.0.1", "dev": "ntdvpn0"}],
    }

    def fake_run(command, **kwargs):
        if tuple(command) not in outputs:
            raise AssertionError(f"unexpected command {command}")

        class Result:
            returncode = 0
            stdout = __import__("json").dumps(outputs[tuple(command)])

        return Result()

    monkeypatch.setattr("ntd_ip_rotator.vpn_browser.subprocess.run", fake_run)
    ok, names, detail = verify_vpn_namespace()
    assert ok is True
    assert names == ["lo", "ntdvpn0"]
    assert "ntdvpn0" in detail

    outputs[("ip", "-j", "link", "show")] = [
        {"ifname": "lo"}, {"ifname": "ntdvpn0"}, {"ifname": "eth0"}
    ]
    ok, names, detail = verify_vpn_namespace()
    assert ok is False
    assert "eth0" in names

    outputs[("ip", "-j", "link", "show")] = [{"ifname": "lo"}, {"ifname": "ntdvpn0"}]
    outputs[("ip", "-j", "route", "show", "default")] = [{"dst": "default", "dev": "eth0"}]
    ok, _, _ = verify_vpn_namespace()
    assert ok is False

    outputs[("ip", "-j", "route", "show", "default")] = [{"dst": "default", "dev": "ntdvpn0"}]
    outputs[("ip", "-j", "route", "get", "10.42.0.1")] = [{"dst": "10.42.0.1", "dev": "eth0"}]
    ok, _, _ = verify_vpn_namespace()
    assert ok is False

    def failing_run(command, **kwargs):
        raise OSError("ip missing")

    monkeypatch.setattr("ntd_ip_rotator.vpn_browser.subprocess.run", failing_run)
    ok, names, detail = verify_vpn_namespace()
    assert ok is False
    assert names == []
    assert "failed" in detail.lower()


def test_count_non_vpn_udp53_ignores_vpn_dns_and_other_ports():
    Addr = namedtuple("Addr", "ip port")
    Conn = namedtuple("Conn", "pid raddr")
    connections = [
        Conn(10, Addr("10.42.0.1", 53)),      # VPN resolver: allowed
        Conn(10, Addr("8.8.8.8", 53)),        # non-VPN DNS: leak
        Conn(11, Addr("1.1.1.1", 53)),        # child process non-VPN DNS: leak
        Conn(10, Addr("10.42.0.1", 5353)),    # not port 53
        Conn(99, Addr("8.8.8.8", 53)),        # unrelated process
        Conn(10, None),
    ]
    assert count_non_vpn_udp53(connections, {10, 11}) == 2
    assert count_non_vpn_udp53(connections, {10}) == 1
    assert count_non_vpn_udp53([], {10}) == 0


def test_probe_refuses_to_run_outside_vpn_namespace(tmp_path, monkeypatch):
    profile = tmp_path / "probe-profile"
    browser = BrowserInfo("/usr/bin/google-chrome", "Google Chrome", "158.0", "chrome")
    monkeypatch.setattr(
        "ntd_ip_rotator.vpn_browser.verify_vpn_namespace",
        lambda: (False, ["lo", "eth0"], "unexpected host interface eth0"),
    )
    called = []

    def fail_popen(*args, **kwargs):
        called.append(args)
        raise AssertionError("Chrome must not launch outside the VPN namespace")

    monkeypatch.setattr("ntd_ip_rotator.vpn_browser.subprocess.Popen", fail_popen)
    with pytest.raises(RuntimeError) as excinfo:
        run_vpn_browser_probe(browser, profile, "51.158.144.31", timeout=5)
    assert "namespace" in str(excinfo.value).lower()
    assert called == []


@pytest.mark.parametrize("completes", [True, False])
def test_webrtc_probe_waits_for_delayed_ice_but_keeps_timeout_inconclusive(completes):
    import json
    import shutil
    import subprocess
    from ntd_ip_rotator.vpn_browser import VPN_WEBRTC_JS

    node = shutil.which("node")
    if not node:
        pytest.skip("Node is needed to execute the probe JavaScript deterministically")
    # The external browser's events arrive after nine virtual seconds. Execute
    # the real probe script with virtual timers, rather than checking its source.
    script = r"""
const nativeSetTimeout = globalThis.setTimeout;
globalThis.setTimeout = (fn, ms) => nativeSetTimeout(fn, ms / 100);
globalThis.RTCPeerConnection = class {
  iceGatheringState = 'gathering';
  createDataChannel() {}
  async createOffer() { return {}; }
  async setLocalDescription() {
    if (COMPLETES) {
      setTimeout(() => {
        this.onicecandidate({candidate: {candidate:
          'candidate:1 1 udp 1 51.159.197.108 5000 typ srflx'}});
        this.iceGatheringState = 'complete';
        this.onicegatheringstatechange();
      }, 9000);
    }
  }
  close() {}
};
const result = await (PROBE);
console.log(JSON.stringify(result));
""".replace("COMPLETES", "true" if completes else "false").replace("PROBE", VPN_WEBRTC_JS)
    result = subprocess.run(
        [node, "--input-type=module", "-e", script],
        capture_output=True, text=True, timeout=5, check=True,
    )
    candidates = json.loads(result.stdout)
    errors = [item for item in candidates if item.startswith("probe-error:")]
    if completes:
        assert errors == []
        assert any("typ srflx" in item for item in candidates)
    else:
        assert errors == ["probe-error:ICE gathering did not complete"]


def test_vpn_webrtc_uses_ipv4_stun_resolved_by_namespace_dns(monkeypatch):
    import json
    import shutil
    import socket
    import subprocess
    import ntd_ip_rotator.vpn_browser as module

    def resolve(host, port, family, kind):
        assert (host, port, family, kind) == (
            "stun.l.google.com", 19302, socket.AF_INET, socket.SOCK_DGRAM,
        )
        return [(socket.AF_INET, socket.SOCK_DGRAM, 17, "", ("74.125.250.129", 19302))]

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    script = module._vpn_webrtc_probe_script()
    node = shutil.which("node")
    if not node:
        pytest.skip("Node needed to execute WebRTC JavaScript")
    harness = r"""
let observed;
globalThis.RTCPeerConnection = class {
  iceGatheringState = 'complete';
  constructor(options) { observed = options.iceServers[0].urls; }
  createDataChannel() {}
  async createOffer() { return {}; }
  async setLocalDescription() {}
  close() {}
};
await (PROBE);
console.log(JSON.stringify(observed));
""".replace("PROBE", script)
    result = subprocess.run(
        [node, "--input-type=module", "-e", harness],
        capture_output=True, text=True, timeout=5, check=True,
    )
    assert json.loads(result.stdout) == "stun:74.125.250.129:19302"


def test_vpn_webrtc_dns_failure_is_not_silently_ignored(monkeypatch):
    import socket
    import ntd_ip_rotator.vpn_browser as module

    def unavailable(*args, **kwargs):
        raise socket.gaierror("VPN DNS unavailable")

    monkeypatch.setattr(socket, "getaddrinfo", unavailable)
    with pytest.raises(RuntimeError, match="STUN"):
        module._vpn_webrtc_probe_script()
