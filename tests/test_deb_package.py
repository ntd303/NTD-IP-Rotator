"""Build, inspect, launch and remove a real Debian package in temporary roots."""

from __future__ import annotations

import hashlib
import io
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def package(tmp_path_factory):
    output = tmp_path_factory.mktemp("deb-build")
    built = subprocess.run(
        [sys.executable, str(ROOT / "scripts/build_deb.py"), "--output-dir", str(output)],
        capture_output=True, text=True, timeout=45,
    )
    assert built.returncode == 0, built.stdout + built.stderr
    path = output / "ntd-ip-rotator_1.1.0_all.deb"
    assert path.is_file()
    return path


def test_deb_declares_dependencies_and_contains_no_runtime_private_files(package):
    metadata = subprocess.check_output(["dpkg-deb", "-f", str(package)], text=True)
    assert "Package: ntd-ip-rotator" in metadata
    assert "Architecture: all" in metadata
    for dependency in (
        "python3-gi", "python3-gi-cairo", "gir1.2-adw-1", "tor", "python3-stem",
        "python3-requests", "python3-socks", "python3-websocket", "python3-babel", "python3-psutil",
        "openvpn", "iproute2", "util-linux",
    ):
        assert dependency in metadata
    dependencies = subprocess.check_output(
        ["dpkg-deb", "-f", str(package), "Depends"], text=True,
    )
    assert "chromium | google-chrome-stable" in dependencies
    raw = subprocess.check_output(["dpkg-deb", "--fsys-tarfile", str(package)])
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        names = archive.getnames()
        assert "./usr/bin/ntd-ip-rotator" in names
        assert "./usr/share/applications/com.ntd.IpRotator.desktop" in names
        assert "./usr/share/icons/hicolor/scalable/apps/com.ntd.IpRotator.svg" in names
        assert "./usr/lib/ntd-ip-rotator/ntd_ip_rotator/ui/style.css" in names
        assert "./usr/lib/ntd-ip-rotator/ntd_ip_rotator/vpn_worker.py" in names
        assert "./usr/lib/ntd-ip-rotator/ntd_ip_rotator/vpn_provider.py" in names
        assert "./usr/share/doc/ntd-ip-rotator/docs/NETWORK-COMPARISON-2026-12-29.md" in names
        assert "./usr/share/doc/ntd-ip-rotator/RELEASE-v1.1.0.md" in names
        for member in archive:
            assert member.uid == member.gid == 0
            assert not any(part in member.name for part in (
                "__pycache__", "control_auth_cookie", "history.json", "state.json", ".git/",
                "client.pem", "client.ovpn", "provider-ca.crt", "provider.json",
            ))
            if member.isfile():
                content = archive.extractfile(member).read()
                assert b"/home/" not in content
                assert b"/tmp/" not in content
    sums = package.with_name("SHA256SUMS").read_text()
    assert hashlib.sha256(package.read_bytes()).hexdigest() in sums


def test_extracted_package_launcher_works_outside_source(package, tmp_path):
    root = tmp_path / "installed"
    subprocess.run(["dpkg-deb", "-x", str(package), str(root)], check=True)
    version = subprocess.run(
        [str(root / "usr/bin/ntd-ip-rotator"), "--version"], cwd="/",
        capture_output=True, text=True,
    )
    assert version.returncode == 0, version.stderr
    assert version.stdout.strip() == "NTD IP Rotator 1.1.0"
    desktop = root / "usr/share/applications/com.ntd.IpRotator.desktop"
    subprocess.run(["desktop-file-validate", str(desktop)], check=True)


def test_dpkg_install_and_remove_in_user_namespace_preserves_user_data(package, tmp_path):
    if not shutil.which("unshare"):
        pytest.skip("unshare unavailable: real dpkg sandbox test requires user namespaces")
    available = subprocess.run(
        ["unshare", "--user", "--map-root-user", "true"], capture_output=True,
    )
    if available.returncode:
        pytest.skip("host disables unprivileged user namespaces")
    root = tmp_path / "root"
    (root / "var/lib/dpkg").mkdir(parents=True)
    (root / "var/lib/dpkg/status").touch()
    private = root / "home/example/.config/ntd-ip-rotator/settings.json"
    private.parent.mkdir(parents=True)
    private.write_text('{"interval_seconds": 120}')
    base = [
        "unshare", "--user", "--map-root-user", "dpkg", "--root", str(root),
        "--force-depends",
    ]
    install = subprocess.run(
        [*base, "--install", str(package)], capture_output=True, text=True, timeout=30,
    )
    assert install.returncode == 0, install.stdout + install.stderr
    assert (root / "usr/bin/ntd-ip-rotator").is_file()
    remove = subprocess.run(
        [*base, "--purge", "ntd-ip-rotator"], capture_output=True, text=True, timeout=30,
    )
    assert remove.returncode == 0, remove.stdout + remove.stderr
    assert not (root / "usr/bin/ntd-ip-rotator").exists()
    assert private.read_text() == '{"interval_seconds": 120}'
