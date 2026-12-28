"""User-local installation with ownership checks and scoped rollback/removal."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import time
import venv

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ntd_ip_rotator.process_args import parse_cmdline

APP_ID = "com.ntd.IpRotator"
APP_DIR = "ntd-ip-rotator"
MARKER = ".ntd-install.json"
REQUIREMENTS = {
    "stem": "stem>=1.8.2",
    "requests": "requests>=2.31",
    "socks": "PySocks>=1.7.1",
    "websocket": "websocket-client>=1.6",
    "babel": "Babel>=2.12",
    "psutil": "psutil>=5.9",
}


def xdg_home(variable: str, default: Path) -> Path:
    value = Path(os.environ.get(variable) or default).expanduser()
    if not value.is_absolute():
        raise RuntimeError(f"{variable} must be an absolute directory")
    return value


def locations(prefix: Path) -> tuple[Path, dict[str, Path], tuple[Path, ...]]:
    home = Path.home()
    data = xdg_home("XDG_DATA_HOME", home / ".local/share")
    config = xdg_home("XDG_CONFIG_HOME", home / ".config")
    cache = xdg_home("XDG_CACHE_HOME", home / ".cache")
    target = prefix / "opt" / APP_DIR
    external = {
        "wrapper": prefix / "bin" / APP_DIR,
        "desktop": data / "applications" / f"{APP_ID}.desktop",
        "icon": data / "icons/hicolor/scalable/apps" / f"{APP_ID}.svg",
    }
    return target, external, tuple(root / APP_DIR for root in (config, data, cache))


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_marker(target: Path) -> dict:
    marker = target / MARKER
    if target.is_symlink() or marker.is_symlink():
        raise RuntimeError(f"Refusing a symlinked installation: {target}")
    try:
        data = json.loads(marker.read_text())
    except (OSError, ValueError):
        raise RuntimeError(f"Refusing to overwrite/remove an unowned directory: {target}")
    if data.get("app_id") != APP_ID or data.get("target") != str(target):
        raise RuntimeError(f"Installation ownership marker is invalid: {target}")
    return data


def ensure_idle(target: Path, runtime: tuple[Path, ...]) -> None:
    """Only inspect process command lines, never signal another application."""
    own_torrc = str(runtime[0] / "torrc")
    own_profile = f"--user-data-dir={runtime[1] / 'chrome-profile'}"
    own_launcher = str(target / "scripts/launch.py")
    for proc in Path("/proc").iterdir():
        if not proc.name.isdigit() or int(proc.name) == os.getpid():
            continue
        try:
            args = parse_cmdline((proc / "cmdline").read_bytes())
        except OSError:
            continue
        if any(arg in args for arg in (own_torrc, own_profile, own_launcher)):
            raise RuntimeError(
                "Close NTD IP Rotator using its Quit menu and close its isolated "
                "Chrome window before installing or uninstalling."
            )


def check_native() -> None:
    code = (
        "import gi,cairo;"
        "gi.require_version('Gtk','4.0');gi.require_version('Adw','1');"
        "from gi.repository import Gtk,Adw;"
        "assert hasattr(Adw,'WrapBox') and hasattr(Adw,'PreferencesDialog')"
    )
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(
            "GTK prerequisites are missing. On Kali/Debian install python3-gi, "
            "python3-gi-cairo, python3-cairo, gir1.2-gtk-4.0, gir1.2-adw-1 "
            "(Libadwaita 1.7+), python3-venv, and tor.\n" + result.stderr.strip()
        )
    if not shutil.which("tor"):
        raise RuntimeError("Tor is missing. Install the distribution's tor package.")


def setup_python(target: Path, no_deps: bool) -> None:
    venv.EnvBuilder(with_pip=True, system_site_packages=True).create(target / "venv")
    python = str(target / "venv/bin/python")
    probe = (
        "import importlib.util,json;"
        f"print(json.dumps([m for m in {list(REQUIREMENTS)!r} "
        "if importlib.util.find_spec(m) is None]))"
    )
    missing = json.loads(subprocess.check_output([python, "-c", probe], text=True))
    if missing:
        if no_deps:
            raise RuntimeError("Missing Python packages: " + ", ".join(missing))
        subprocess.run(
            [python, "-m", "pip", "install", "--disable-pip-version-check",
             *[REQUIREMENTS[module] for module in missing]],
            check=True,
        )
    subprocess.run(
        [python, "-c", "import gi,cairo,stem,requests,socks,websocket,babel,psutil"],
        check=True,
    )


def desktop_quote(value: str) -> str:
    # Desktop Exec quoting differs from shell quoting.
    value = value.replace("%", "%%")
    for character in ("\\", '"', "`", "$"):
        value = value.replace(character, "\\" + character)
    return '"' + value + '"'


def refresh_desktop(external: dict[str, Path]) -> None:
    commands = (
        ("update-desktop-database", str(external["desktop"].parent)),
        ("gtk-update-icon-cache", "-f", "-t", str(external["icon"].parents[2])),
    )
    for command in commands:
        if shutil.which(command[0]):
            subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def install(source: Path, prefix: Path, no_deps: bool) -> None:
    target, external, runtime = locations(prefix)
    source = source.resolve()
    if target == source or source.is_relative_to(target):
        raise RuntimeError("Run installation from a separate source checkout, not the installed copy.")
    ensure_idle(target, runtime)
    check_native()
    previous = read_marker(target) if target.exists() or target.is_symlink() else {}
    for path in external.values():
        if path.is_symlink():
            raise RuntimeError(f"Refusing a symlinked launcher/icon: {path}")
        if path.exists() and previous.get("files", {}).get(str(path)) != digest(path):
            raise RuntimeError(f"Refusing to overwrite a modified/unowned file: {path}")

    old_files = {path: path.read_bytes() for path in external.values() if path.exists()}
    backup = None
    if previous:
        backup = target.with_name(f"{APP_DIR}.backup-{time.time_ns()}")
        target.rename(backup)
    try:
        target.mkdir(parents=True, mode=0o700)
        shutil.copytree(
            source / "ntd_ip_rotator", target / "ntd_ip_rotator",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        shutil.copytree(source / "scripts", target / "scripts",
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        for name in ("install.sh", "uninstall.sh", "README.md", "pyproject.toml"):
            shutil.copy2(source / name, target / name)
        shutil.copytree(source / "assets", target / "assets")
        setup_python(target, no_deps)

        for path in external.values():
            path.parent.mkdir(parents=True, exist_ok=True)
        wrapper = external["wrapper"]
        wrapper.write_text(
            "#!/bin/sh\n# NTD IP Rotator — user-local launcher\nexec "
            + shlex.quote(str(target / "venv/bin/python")) + " "
            + shlex.quote(str(target / "scripts/launch.py")) + ' "$@"\n'
        )
        wrapper.chmod(0o755)
        desktop = (source / "assets" / f"{APP_ID}.desktop").read_text()
        desktop = desktop.replace("@EXEC@", desktop_quote(str(wrapper)))
        desktop = desktop.replace("@TRYEXEC@", str(wrapper))
        external["desktop"].write_text(desktop)
        external["desktop"].chmod(0o644)
        icon = source / "ntd_ip_rotator/resources/icons/hicolor/scalable/apps" / f"{APP_ID}.svg"
        shutil.copyfile(icon, external["icon"])
        external["icon"].chmod(0o644)
        (target / MARKER).write_text(json.dumps({
            "app_id": APP_ID, "target": str(target),
            "files": {str(path): digest(path) for path in external.values()},
        }, indent=2) + "\n")
        if shutil.which("desktop-file-validate"):
            subprocess.run(["desktop-file-validate", str(external["desktop"])], check=True)
        subprocess.run([str(wrapper), "--version"], check=True)
    except BaseException:
        # target was created by this run; never remove an unowned preexisting path.
        if target.is_dir() and not target.is_symlink():
            shutil.rmtree(target)
        if backup is not None:
            backup.rename(target)
        for path in external.values():
            if path in old_files:
                path.write_bytes(old_files[path])
            else:
                path.unlink(missing_ok=True)
        raise
    refresh_desktop(external)
    print(f"Installed: {target}")
    print(f"Launcher:  {external['desktop']}")
    if backup:
        print(f"Previous app backup: {backup}")
    print("Open GNOME Applications → NTD IP Rotator, or run: " + str(wrapper))


def uninstall(prefix: Path, purge: bool) -> None:
    target, external, runtime = locations(prefix)
    ensure_idle(target, runtime)
    if purge:
        for path in runtime:
            if path.is_symlink():
                raise RuntimeError(f"Refusing to purge symlinked runtime data: {path}")
    marker = read_marker(target) if target.exists() or target.is_symlink() else {}
    for path in external.values():
        if path.is_file() and not path.is_symlink():
            if marker.get("files", {}).get(str(path)) == digest(path):
                path.unlink()
            else:
                print(f"Preserved modified/unowned file: {path}")
    if marker:
        shutil.rmtree(target)
    if purge:
        for path in runtime:
            if path.is_dir():
                shutil.rmtree(path)
        print("Removed this app's settings, history, isolated profile, logs, Tor data and cache.")
    else:
        print("Kept settings, history, Tor data and isolated Chrome profile. Use --purge to remove them.")
    refresh_desktop(external)
    print("Uninstalled NTD IP Rotator. Source files and previous installation backups were kept.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("install", "uninstall"))
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--prefix", type=Path, default=Path.home() / ".local")
    parser.add_argument("--no-deps", action="store_true", help="Do not download Python dependencies")
    parser.add_argument("--purge", action="store_true", help="Explicitly delete only this app's runtime data")
    args = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("Run as your normal desktop user, never root or sudo.")
    prefix = args.prefix.expanduser().absolute()
    try:
        if args.operation == "install":
            if args.purge:
                parser.error("--purge applies only to uninstall")
            install(args.source, prefix, args.no_deps)
        else:
            uninstall(prefix, args.purge)
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
