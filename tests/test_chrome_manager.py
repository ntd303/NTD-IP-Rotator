"""Chrome isolation flags, detection and leak-check parsers."""

from __future__ import annotations

import stat
from pathlib import Path

import pytest

from ntd_ip_rotator.chrome_manager import (
    BrowserInfo,
    ChromeManager,
    build_launch_args,
    detect_browser,
    evaluate_leak_check,
    evaluate_webrtc_candidates,
    is_profile_cmdline,
    parse_cmdline,
    parse_webrtc_candidates,
    verify_runtime_flags,
)
from ntd_ip_rotator.paths import AppPaths


def test_launch_args_lock_chrome_to_the_tor_socks_proxy(tmp_path):
    profile = tmp_path / "isolated-profile"
    args = build_launch_args(
        "/usr/bin/google-chrome",
        profile,
        "https://check.torproject.org/",
    )
    assert args[0] == "/usr/bin/google-chrome"
    assert args[-1] == "https://check.torproject.org/"
    assert f"--user-data-dir={profile}" in args
    assert "--proxy-server=socks5://127.0.0.1:9050" in args
    assert "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE localhost , EXCLUDE 127.0.0.1" in args
    assert "--disable-quic" in args
    assert "--force-webrtc-ip-handling-policy=disable_non_proxied_udp" in args
    assert "--webrtc-ip-handling-policy=disable_non_proxied_udp" in args
    assert "--proxy-bypass-list=<-loopback>" in args
    assert "--disable-background-networking" in args
    assert "--no-first-run" in args
    assert "--no-default-browser-check" in args
    assert not any(arg.startswith("--remote-debugging") for arg in args)
    assert "--password-store=basic" in args
    assert not any(".config/google-chrome" in a for a in args)
    assert not any("google-chrome/" in a and "--user-data-dir" in a for a in args)


def test_headless_probe_uses_the_same_protection_flags(tmp_path):
    args = build_launch_args(
        "/usr/bin/google-chrome",
        tmp_path / "probe",
        "about:blank",
        headless=True,
    )
    assert "--headless=new" in args
    assert "--disable-gpu" in args
    assert "--remote-debugging-port=0" in args
    assert "--proxy-server=socks5://127.0.0.1:9050" in args
    assert "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE localhost , EXCLUDE 127.0.0.1" in args
    assert "--disable-quic" in args
    assert "--force-webrtc-ip-handling-policy=disable_non_proxied_udp" in args


def test_launch_args_require_loopback_socks_and_isolated_profile(tmp_path):
    args = build_launch_args("chrome", tmp_path / "p", "about:blank")
    with pytest.raises(ValueError):
        build_launch_args("chrome", tmp_path / "p", "about:blank", socks_host="0.0.0.0")
    with pytest.raises(ValueError):
        build_launch_args("chrome", Path.home() / ".config/google-chrome", "about:blank")
    assert "--proxy-server=socks5://127.0.0.1:9050" in args


def test_verify_runtime_flags_detects_good_and_bad_command_lines(tmp_path):
    profile = str(tmp_path / "isolated-profile")
    args = build_launch_args("/usr/bin/google-chrome", Path(profile), "about:blank")
    flags = verify_runtime_flags(args, profile)
    assert flags == {
        "isolated_profile": True,
        "socks_proxy": True,
        "remote_dns": True,
        "quic_disabled": True,
        "webrtc_restricted": True,
        "loopback_bypass_closed": True,
        "background_networking_disabled": True,
    }

    bad = ["/usr/bin/google-chrome", "--user-data-dir=/tmp/other",
           "--proxy-server=socks5://127.0.0.1:9050"]
    flags = verify_runtime_flags(bad, profile)
    assert flags["isolated_profile"] is False
    assert flags["remote_dns"] is False
    assert flags["quic_disabled"] is False
    assert flags["webrtc_restricted"] is False
    flags = verify_runtime_flags(["/usr/bin/google-chrome", "--proxy-server=direct://"], profile)
    assert flags["socks_proxy"] is False


def test_is_profile_cmdline_only_matches_exact_profile(tmp_path):
    profile = tmp_path / "chrome-profile"
    assert is_profile_cmdline(["chrome", f"--user-data-dir={profile}"], str(profile)) is True
    assert is_profile_cmdline(["chrome", f"--user-data-dir={profile}-other"], str(profile)) is False
    assert is_profile_cmdline(["chrome", f"--user-data-dir={profile}/"], str(profile)) is False
    assert is_profile_cmdline(["chrome"], str(profile)) is False


def test_parse_cmdline_handles_chromium_rewritten_single_string_title(tmp_path):
    profile = str(tmp_path / "isolated-profile")
    args = build_launch_args("/opt/google/chrome/chrome", Path(profile), "about:blank")
    raw = " ".join(args).encode("utf-8") + b"\x00"
    parsed = parse_cmdline(raw)
    assert parsed == args
    flags = verify_runtime_flags(parsed, profile)
    assert all(flags.values())
    assert is_profile_cmdline(parsed, profile) is True
    assert parse_cmdline(b"/usr/bin/chrome\x00--flag\x00") == ["/usr/bin/chrome", "--flag"]


def _clean_flags():
    return {
        "isolated_profile": True,
        "socks_proxy": True,
        "remote_dns": True,
        "quic_disabled": True,
        "webrtc_restricted": True,
        "loopback_bypass_closed": True,
        "background_networking_disabled": True,
    }


def test_leak_check_passes_when_chrome_uses_a_different_verified_tor_exit():
    passed, summary, exit_matches, notes = evaluate_leak_check(
        flag_map=_clean_flags(),
        runtime_flags_ok=True,
        chrome_ip="192.42.116.66",
        is_tor=True,
        tor_exit_ip="171.25.193.25",
        webrtc_leaks=[],
        dns_policy_ok=True,
        udp53=0,
    )
    assert passed is True
    assert summary == "No leaks detected"
    assert exit_matches is False
    assert any("different verified Tor exit" in note for note in notes)


def test_leak_check_fails_when_chrome_exit_is_not_tor_or_flags_missing():
    passed, summary, exit_matches, _ = evaluate_leak_check(
        flag_map=_clean_flags(),
        runtime_flags_ok=True,
        chrome_ip="203.0.113.9",
        is_tor=False,
        tor_exit_ip="171.25.193.25",
        webrtc_leaks=[],
        dns_policy_ok=True,
        udp53=0,
    )
    assert passed is False
    assert "not recognized as Tor" in summary
    assert exit_matches is False

    passed, summary, exit_matches, _ = evaluate_leak_check(
        flag_map=_clean_flags(),
        runtime_flags_ok=True,
        chrome_ip="192.42.116.66",
        is_tor=None,
        tor_exit_ip="171.25.193.25",
        webrtc_leaks=["203.0.113.9"],
        dns_policy_ok=False,
        udp53=2,
    )
    assert passed is False
    assert "did not confirm" in summary
    assert "WebRTC" in summary
    assert "remote DNS" in summary
    assert "UDP/53" in summary

    bad = _clean_flags()
    bad["quic_disabled"] = False
    passed, summary, _, _ = evaluate_leak_check(
        flag_map=bad,
        runtime_flags_ok=False,
        chrome_ip="192.42.116.66",
        is_tor=True,
        tor_exit_ip=None,
        webrtc_leaks=[],
        dns_policy_ok=True,
        udp53=0,
    )
    assert passed is False
    assert "missing flags: quic_disabled" in summary


def test_parse_and_evaluate_webrtc_candidates_clean_session():
    raw = [
        "candidate:1 1 udp 2122260223 192.168.1.20 54321 typ host generation 0",
        "candidate:2 1 udp 2122260224 9f1c2.local 54322 typ host generation 0",
        "candidate:3 1 tcp 1518280447 192.168.1.20 9 typ host tcptype active generation 0",
    ]
    candidates = parse_webrtc_candidates(raw)
    assert len(candidates) == 3
    leaks = evaluate_webrtc_candidates(raw, tor_ip="185.220.101.5")
    assert leaks == []


def test_evaluate_webrtc_detects_public_ip_leak():
    raw = [
        "candidate:1 1 udp 1677729535 203.0.113.9 54321 typ srflx raddr 0.0.0.0 rport 0 generation 0",
        "candidate:2 1 udp 1677729535 2001:db8::9 54321 typ srflx raddr :: rport 0 generation 0",
    ]
    leaks = evaluate_webrtc_candidates(raw, tor_ip="185.220.101.5")
    assert "203.0.113.9" in leaks
    assert "2001:db8::9" in leaks


def test_evaluate_webrtc_allows_public_ip_only_when_it_is_the_tor_exit():
    raw = [
        "candidate:1 1 tcp 1518280447 185.220.101.5 443 typ srflx raddr 0.0.0.0 rport 0 generation 0",
    ]
    assert evaluate_webrtc_candidates(raw, tor_ip="185.220.101.5") == []
    assert evaluate_webrtc_candidates(raw, tor_ip=None) == ["185.220.101.5"]


def test_evaluate_webrtc_handles_garbage_and_mdns():
    raw = ["", "garbage", "candidate:1 1 udp 1 .local 1 typ host", "candidate:x bad"]
    assert evaluate_webrtc_candidates(raw, tor_ip=None) == []


def test_detect_browser_reads_version_from_candidate(tmp_path):
    fake = tmp_path / "fake-chrome"
    fake.write_text("#!/bin/sh\necho 'Google Chrome 158.0.8127.107'\n")
    fake.chmod(0o755)
    info = detect_browser(candidates=[str(fake)])
    assert isinstance(info, BrowserInfo)
    assert info.path == str(fake)
    assert info.version == "158.0.8127.107"
    assert info.name == "Google Chrome"
    assert info.available is True


def test_detect_browser_handles_chromium_and_missing(tmp_path):
    fake = tmp_path / "fake-chromium"
    fake.write_text("#!/bin/sh\necho 'Chromium 150.0.7871.181 built on Debian'\n")
    fake.chmod(0o755)
    info = detect_browser(candidates=[str(tmp_path / "missing"), str(fake)])
    assert info.name == "Chromium"
    assert info.version == "150.0.7871.181"
    assert detect_browser(candidates=[str(tmp_path / "missing")]) is None


def test_chrome_manager_reports_profile_and_builds_diagnostics(tmp_path):
    paths = AppPaths.from_roots(tmp_path / "cfg", tmp_path / "data")
    paths.ensure()
    fake = tmp_path / "fake-chrome"
    fake.write_text("#!/bin/sh\necho 'Google Chrome 158.0.0.0'\n")
    fake.chmod(0o755)
    manager = ChromeManager(paths, browser=detect_browser(candidates=[str(fake)]))
    assert manager.profile_dir == paths.chrome_profile_dir
    checks = {c.name: c for c in manager.build_diagnostics()}
    assert checks["Chrome"].status == "ok"
    assert "158.0.0.0" in checks["Chrome"].detail
    assert checks["Chrome profile"].status == "ok"
    assert str(paths.chrome_profile_dir) in checks["Chrome profile"].detail
    status = manager.status()
    assert status["available"] is True
    assert status["running"] is False
    assert stat.S_IMODE(paths.chrome_profile_dir.stat().st_mode) == 0o700


@pytest.mark.parametrize("probe", [False, True])
def test_browser_child_config_and_cache_do_not_use_normal_chrome(tmp_path, probe):
    """Catch Chromium crashpad silently using the normal config despite user-data-dir."""
    import json
    import time

    paths = AppPaths.from_roots(tmp_path / "cfg", tmp_path / "data")
    paths.ensure()
    captured = tmp_path / "child-env.json"
    browser = tmp_path / "fake-chrome"
    browser.write_text(
        "#!/usr/bin/python3\nimport os,json,time\n"
        f"with open({str(captured)!r}, 'w') as f: json.dump(dict(os.environ),f)\n"
        "time.sleep(10)\n"
    )
    browser.chmod(0o755)
    manager = ChromeManager(
        paths, browser=BrowserInfo(str(browser), "Test browser", "1.0", "chrome")
    )
    profile = paths.leak_profiles_dir / "probe" if probe else paths.chrome_profile_dir
    profile.mkdir(parents=True, exist_ok=True)
    proc = None
    try:
        if probe:
            proc = manager._launch_probe(profile, tmp_path / "probe.log", "about:blank")
        else:
            manager.launch("about:blank")
            proc = manager._process
        deadline = time.monotonic() + 3
        while not captured.exists() and time.monotonic() < deadline:
            time.sleep(.01)
        env = json.loads(captured.read_text())
        assert Path(env["XDG_CONFIG_HOME"]).is_relative_to(profile)
        assert Path(env["CHROME_CONFIG_HOME"]).is_relative_to(profile)
        assert Path(env["XDG_CACHE_HOME"]).is_relative_to(profile)
        assert Path(env["XDG_DATA_HOME"]).is_relative_to(profile)
    finally:
        if proc is not None:
            proc.terminate()
            proc.wait(timeout=5)
        manager._close_log()


@pytest.mark.parametrize("cmdline_kind", ["unsafe", "unreadable"])
def test_existing_browser_must_be_verified_before_reuse(tmp_path, monkeypatch, cmdline_kind):
    import ntd_ip_rotator.chrome_manager as module
    paths = AppPaths.from_roots(tmp_path / "cfg", tmp_path / "data")
    manager = ChromeManager(
        paths, browser=BrowserInfo("/bin/true", "Test", "1", "chrome")
    )
    monkeypatch.setattr(manager, "_matching_pids", lambda: [424242])
    cmdline = (
        ["chrome", f"--user-data-dir={paths.chrome_profile_dir}", "--proxy-server=direct://"]
        if cmdline_kind == "unsafe" else []
    )
    monkeypatch.setattr(module, "_read_cmdline", lambda pid: cmdline)
    with pytest.raises(RuntimeError, match="verif|unsafe|flags"):
        manager.launch("about:blank")
    checks = {check.name: check for check in manager.build_diagnostics()}
    assert checks["Chrome isolation"].status != "ok"


def test_existing_verified_browser_can_be_reused(tmp_path, monkeypatch):
    import ntd_ip_rotator.chrome_manager as module
    paths = AppPaths.from_roots(tmp_path / "cfg", tmp_path / "data")
    manager = ChromeManager(
        paths, browser=BrowserInfo("/bin/true", "Test", "1", "chrome")
    )
    monkeypatch.setattr(manager, "_matching_pids", lambda: [424242])
    cmdline = build_launch_args("chrome", paths.chrome_profile_dir, "about:blank")
    monkeypatch.setattr(module, "_read_cmdline", lambda pid: cmdline)
    assert manager.launch("about:blank")["reused"] is True
    checks = {check.name: check for check in manager.build_diagnostics()}
    assert checks["Chrome isolation"].status == "ok"


def test_udp_inspection_failure_is_not_reported_as_zero(tmp_path, monkeypatch):
    import psutil
    manager = ChromeManager(
        AppPaths.from_roots(tmp_path / "cfg", tmp_path / "data"),
        browser=BrowserInfo("/bin/true", "Test", "1", "chrome"),
    )
    def denied(*args, **kwargs):
        raise PermissionError("socket inspection denied")
    monkeypatch.setattr(psutil, "net_connections", denied)
    assert manager._count_udp53_sockets(424242) is None


@pytest.mark.parametrize("failure", ["timeout", "javascript"])
def test_failed_webrtc_measurement_cannot_pass_leak_check(tmp_path, monkeypatch, failure):
    import json
    from types import SimpleNamespace
    import ntd_ip_rotator.chrome_manager as module
    import websocket
    manager = ChromeManager(
        AppPaths.from_roots(tmp_path / "cfg", tmp_path / "data"),
        browser=BrowserInfo("/bin/true", "Test", "1", "chrome"),
    )
    profile = tmp_path / "probe"
    profile.mkdir()
    (profile / "DevToolsActivePort").write_text("12345\nunused\n")
    class Client:
        def __init__(self, *args, **kwargs):
            pass
        def call(self, method, params=None, **kwargs):
            if method == "Runtime.evaluate":
                if params.get("awaitPromise"):
                    if failure == "timeout":
                        raise TimeoutError("probe timed out")
                    return {"result": {"value": ["probe-error:RTCPeerConnection failed"]}}
                return {"result": {"value": json.dumps({"IP": "192.42.116.66", "IsTor": True})}}
            return {}
        def close(self):
            pass
    monkeypatch.setattr(module, "_CDPClient", Client)
    monkeypatch.setattr(websocket, "create_connection", lambda *a, **kw: object())
    monkeypatch.setattr(module, "_fetch_json_via_http", lambda *a: [
        {"type": "page", "url": "about:blank", "webSocketDebuggerUrl": "ws://127.0.0.1/test"}
    ])
    monkeypatch.setattr(module, "_read_cmdline", lambda pid: build_launch_args(
        "chrome", profile, "about:blank", headless=True
    ))
    monkeypatch.setattr(manager, "_count_udp53_sockets", lambda pid: 0)
    result = manager._run_cdp_probe(
        SimpleNamespace(pid=424242, poll=lambda: None), profile, tmp_path / "probe.log", None
    )
    assert result.passed is False
    assert "inconclusive" in result.summary.lower() or "incomplete" in result.summary.lower()


def test_shutdown_cancels_only_temporary_browser_and_removes_profile(tmp_path, monkeypatch):
    import threading
    import time
    paths = AppPaths.from_roots(tmp_path / "cfg", tmp_path / "data")
    browser = tmp_path / "probe-browser"
    browser.write_text("#!/usr/bin/python3\nimport time\ntime.sleep(30)\n")
    browser.chmod(0o755)
    manager = ChromeManager(paths, browser=BrowserInfo(str(browser), "Test", "1", "chrome"))
    started = threading.Event()
    processes = []
    def probe(proc, *args):
        processes.append(proc)
        started.set()
        while proc.poll() is None:
            time.sleep(.01)
        raise RuntimeError("probe cancelled")
    monkeypatch.setattr(manager, "_run_cdp_probe", probe)
    def worker():
        try:
            manager.run_leak_check()
        except RuntimeError:
            pass
    thread = threading.Thread(target=worker)
    thread.start()
    try:
        assert started.wait(3)
        manager.cancel_leak_checks()
        thread.join(4)
        assert not thread.is_alive()
        assert processes[0].poll() is not None
        assert list(paths.leak_profiles_dir.iterdir()) == []
    finally:
        for proc in processes:
            if proc.poll() is None:
                proc.terminate()
        thread.join(5)
