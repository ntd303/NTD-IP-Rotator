"""Exercise the real installer/uninstaller only inside temporary XDG roots."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]
APP_ID = "com.ntd.IpRotator"


@pytest.fixture
def sandbox(tmp_path):
    prefix = tmp_path / "local prefix"
    env = {
        **os.environ,
        "HOME": str(tmp_path / "home"),
        "XDG_DATA_HOME": str(tmp_path / "data"),
        "XDG_CONFIG_HOME": str(tmp_path / "config"),
        "XDG_CACHE_HOME": str(tmp_path / "cache"),
    }
    # Keep the host's existing Python-only dependencies available to the
    # isolated installer. No pip/network access is allowed in these tests.
    import site
    env["PYTHONPATH"] = os.pathsep.join(site.getsitepackages() + [site.getusersitepackages()])
    return prefix, env


def run_script(name, prefix, env, *args):
    return subprocess.run(
        ["bash", str(ROOT / name), "--prefix", str(prefix), *args],
        cwd="/",
        env=env,
        capture_output=True,
        text=True,
        timeout=90,
    )


def install(prefix, env):
    result = run_script("install.sh", prefix, env, "--no-deps")
    assert result.returncode == 0, result.stdout + result.stderr
    return prefix / "opt/ntd-ip-rotator"


def test_user_install_runs_outside_source_and_uninstall_keeps_data(sandbox):
    prefix, env = sandbox
    target = install(prefix, env)
    wrapper = prefix / "bin/ntd-ip-rotator"
    version = subprocess.run(
        [str(wrapper), "--version"], cwd="/", env=env,
        capture_output=True, text=True, timeout=15,
    )
    assert version.returncode == 0, version.stderr
    assert "NTD IP Rotator 1.0.0" in version.stdout
    assert (target / "ntd_ip_rotator/ui/style.css").is_file()
    desktop = Path(env["XDG_DATA_HOME"]) / f"applications/{APP_ID}.desktop"
    icon = Path(env["XDG_DATA_HOME"]) / f"icons/hicolor/scalable/apps/{APP_ID}.svg"
    assert desktop.is_file() and icon.is_file()
    validate = subprocess.run(
        ["desktop-file-validate", str(desktop)],
        capture_output=True, text=True,
    )
    assert validate.returncode == 0, validate.stderr

    data = Path(env["XDG_DATA_HOME"]) / "ntd-ip-rotator/history.json"
    data.parent.mkdir(parents=True, exist_ok=True)
    data.write_text("user history")
    system_like = prefix / "etc/tor/torrc"
    system_like.parent.mkdir(parents=True)
    system_like.write_text("unrelated tor configuration")
    result = run_script("uninstall.sh", prefix, env)
    assert result.returncode == 0, result.stdout + result.stderr
    assert not wrapper.exists() and not target.exists()
    assert not desktop.exists() and not icon.exists()
    assert data.read_text() == "user history"
    assert system_like.read_text() == "unrelated tor configuration"


def test_reinstall_retains_previous_app_backup(sandbox):
    prefix, env = sandbox
    target = install(prefix, env)
    (target / "keep-me.txt").write_text("old installation")
    install(prefix, env)
    backups = list((prefix / "opt").glob("ntd-ip-rotator.backup-*"))
    assert len(backups) == 1
    assert (backups[0] / "keep-me.txt").read_text() == "old installation"


def test_installer_refuses_to_overwrite_unrelated_directory(sandbox):
    prefix, env = sandbox
    target = prefix / "opt/ntd-ip-rotator"
    target.mkdir(parents=True)
    sentinel = target / "valuable"
    sentinel.write_text("not this application's files")
    result = run_script("install.sh", prefix, env, "--no-deps")
    assert result.returncode != 0
    assert sentinel.read_text() == "not this application's files"


def test_explicit_purge_removes_only_app_runtime_directories(sandbox):
    prefix, env = sandbox
    install(prefix, env)
    for variable in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
        root = Path(env[variable])
        own = root / "ntd-ip-rotator"
        own.mkdir(parents=True, exist_ok=True)
        (own / "private-data").write_text("remove with consent")
        other = root / "other-app"
        other.mkdir()
        (other / "keep").write_text("untouched")
    result = run_script("uninstall.sh", prefix, env, "--purge")
    assert result.returncode == 0, result.stdout + result.stderr
    for variable in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
        root = Path(env[variable])
        assert not (root / "ntd-ip-rotator").exists()
        assert (root / "other-app/keep").read_text() == "untouched"


def test_purge_rejects_symlinked_data(sandbox, tmp_path):
    prefix, env = sandbox
    install(prefix, env)
    other = tmp_path / "valuable"
    other.mkdir()
    (other / "keep").write_text("important")
    root = Path(env["XDG_DATA_HOME"])
    (root / "ntd-ip-rotator").symlink_to(other, target_is_directory=True)
    result = run_script("uninstall.sh", prefix, env, "--purge")
    assert result.returncode != 0
    assert (other / "keep").read_text() == "important"


def test_idle_guard_detects_rewritten_browser_command(tmp_path, monkeypatch):
    import importlib.util
    spec = importlib.util.spec_from_file_location("ntd_deploy_test", ROOT / "scripts/deploy.py")
    deploy = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(deploy)
    runtime = tuple(tmp_path / name / "ntd-ip-rotator" for name in ("config", "data", "cache"))
    proc = tmp_path / "proc/424242"
    proc.mkdir(parents=True)
    (proc / "cmdline").write_bytes(
        f"/opt/google/chrome/chrome --user-data-dir={runtime[1]}/chrome-profile --disable-quic\0".encode()
    )
    original = Path.iterdir
    monkeypatch.setattr(Path, "iterdir", lambda path: original(tmp_path / "proc")
                        if path == Path("/proc") else original(path))
    with pytest.raises(RuntimeError, match="Close NTD"):
        deploy.ensure_idle(tmp_path / "installed", runtime)
