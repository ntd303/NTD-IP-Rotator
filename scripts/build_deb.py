#!/usr/bin/env python3
"""Build a dependency-declaring Debian package without root or downloads."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import gzip
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
APP_ID = "com.ntd.IpRotator"
PACKAGE = "ntd-ip-rotator"
DEPENDENCIES = (
    "python3 (>= 3.11)", "python3-gi", "python3-gi-cairo", "python3-cairo",
    "gir1.2-gtk-4.0 (>= 4.12)", "gir1.2-adw-1 (>= 1.7)", "tor",
    "python3-stem", "python3-requests", "python3-socks", "python3-websocket",
    "python3-babel", "python3-psutil", "desktop-file-utils", "hicolor-icon-theme",
    "chromium | google-chrome-stable",
    "openvpn (>= 2.6)", "iproute2", "util-linux",
)


def build(output: Path) -> Path:
    if not shutil.which("dpkg-deb"):
        raise RuntimeError("dpkg-deb is required (Debian/Kali dpkg package).")
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    version = project["version"]
    epoch = int(os.environ.get(
        "SOURCE_DATE_EPOCH",
        str(int(datetime(2026, 12, 29, tzinfo=timezone.utc).timestamp())),
    ))
    output.mkdir(parents=True, exist_ok=True)
    destination = output / f"{PACKAGE}_{version}_all.deb"
    with tempfile.TemporaryDirectory(prefix="ntd-deb-") as temporary:
        stage = Path(temporary) / PACKAGE
        library = stage / "usr/lib" / PACKAGE
        library.mkdir(parents=True)
        shutil.copytree(
            ROOT / "ntd_ip_rotator", library / "ntd_ip_rotator",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
        )
        binary = stage / "usr/bin" / PACKAGE
        binary.parent.mkdir(parents=True)
        shutil.copyfile(ROOT / "packaging" / PACKAGE, binary)
        desktop = stage / "usr/share/applications" / f"{APP_ID}.desktop"
        desktop.parent.mkdir(parents=True)
        desktop.write_text(
            (ROOT / "assets" / f"{APP_ID}.desktop").read_text()
            .replace("@EXEC@", PACKAGE).replace("@TRYEXEC@", PACKAGE)
        )
        icon = stage / "usr/share/icons/hicolor/scalable/apps" / f"{APP_ID}.svg"
        icon.parent.mkdir(parents=True)
        shutil.copyfile(
            ROOT / "ntd_ip_rotator/resources/icons/hicolor/scalable/apps" / f"{APP_ID}.svg", icon,
        )
        documentation = stage / "usr/share/doc" / PACKAGE
        documentation.mkdir(parents=True)
        shutil.copyfile(ROOT / "README.md", documentation / "README.md")
        (documentation / "docs").mkdir()
        shutil.copyfile(ROOT / "docs/NETWORK-PERFORMANCE.md", documentation / "docs/NETWORK-PERFORMANCE.md")
        shutil.copyfile(
            ROOT / "docs/NETWORK-COMPARISON-2026-12-29.md",
            documentation / "docs/NETWORK-COMPARISON-2026-12-29.md",
        )
        shutil.copyfile(ROOT / f"RELEASE-v{version}.md", documentation / f"RELEASE-v{version}.md")
        shutil.copyfile(ROOT / "LICENSE", documentation / "LICENSE")
        (documentation / "copyright").write_text(
            "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n"
            "Upstream-Name: NTD IP Rotator\n"
            "Source: https://github.com/ntd303/NTD-IP-Rotator\n\n"
            "Files: *\nCopyright: 2026 ntd303\nLicense: MIT\n"
            + "\n".join(" " + line if line else " ." for line in
                        (ROOT / "LICENSE").read_text().splitlines()) + "\n"
        )
        changelog = (
            f"{PACKAGE} ({version}) unstable; urgency=medium\n\n"
            "  * Keep Tor as default; add explicit opt-in RiseupVPN with isolated\n"
            "    namespace routing, verified gateway rotation and fail-closed Chrome.\n"
            "  * Disclose provider visibility and connection interruption on switch.\n\n"
            " -- NTD IP Rotator contributors <noreply@users.noreply.github.com>  "
            "Tue, 29 Dec 2026 00:00:00 +0000\n"
        )
        (documentation / "changelog.gz").write_bytes(gzip.compress(changelog.encode(), mtime=0))
        control = stage / "DEBIAN"
        control.mkdir()
        size = sum(path.stat().st_size for path in (stage / "usr").rglob("*") if path.is_file())
        (control / "control").write_text(
            f"Package: {PACKAGE}\nVersion: {version}\nSection: net\nPriority: optional\n"
            "Architecture: all\n"
            "Maintainer: NTD IP Rotator contributors <noreply@users.noreply.github.com>\n"
            f"Installed-Size: {(size + 1023) // 1024}\n"
            f"Depends: {', '.join(DEPENDENCIES)}\n"
            "Homepage: https://github.com/ntd303/NTD-IP-Rotator\n"
            "Description: Native Tor and optional RiseupVPN exit rotator\n"
            " User-mode Tor, automatic and manual identity requests, verified exit\n"
            " changes, diagnostics and an isolated SOCKS5 browser profile.\n"
            " Optional RiseupVPN carries browser traffic in a fail-closed network\n"
            " namespace without changing host routes or DNS. The provider sees\n"
            " the connecting client address. This is not a system VPN or Tor Browser.\n"
        )
        (control / "md5sums").write_text("".join(
            f"{hashlib.md5(path.read_bytes()).hexdigest()}  {path.relative_to(stage)}\n"
            for path in sorted((stage / "usr").rglob("*")) if path.is_file()
        ))
        # No maintainer scripts, system services, conffiles, runtime data or credentials.
        for path in sorted(stage.rglob("*")):
            path.chmod(0o755 if path.is_dir() or path == binary else 0o644)
            os.utime(path, (epoch, epoch))
        stage.chmod(0o755)
        os.utime(stage, (epoch, epoch))
        environment = {**os.environ, "SOURCE_DATE_EPOCH": str(epoch)}
        subprocess.run(
            ["dpkg-deb", "--root-owner-group", "--build", str(stage), str(destination)],
            env=environment, check=True,
        )
    checksum = hashlib.sha256(destination.read_bytes()).hexdigest()
    (output / "SHA256SUMS").write_text(f"{checksum}  {destination.name}\n")
    print(f"Built {destination}")
    print(f"SHA256 {checksum}")
    return destination


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=ROOT / "dist")
    arguments = parser.parse_args()
    build(arguments.output_dir.resolve())
