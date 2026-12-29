"""Application paths. Everything lives in the user's XDG directories."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

APP_DIR_NAME = "ntd-ip-rotator"


@dataclass(frozen=True)
class AppPaths:
    """All runtime paths for the per-user application."""

    config_dir: Path
    data_dir: Path
    cache_dir: Path
    torrc: Path
    tor_data_dir: Path
    cookie_file: Path
    tor_log: Path
    tor_pid_file: Path
    logs_dir: Path
    app_log: Path
    chrome_log: Path
    backups_dir: Path
    settings_file: Path
    state_file: Path
    history_file: Path
    chrome_profile_dir: Path
    leak_profiles_dir: Path
    vpn_dir: Path
    vpn_run_dir: Path
    vpn_ca_file: Path
    vpn_credential_file: Path
    vpn_provider_file: Path
    vpn_config_file: Path

    @classmethod
    def default(cls) -> "AppPaths":
        home = Path.home()
        config_home = Path(os.environ.get("XDG_CONFIG_HOME") or home / ".config")
        data_home = Path(os.environ.get("XDG_DATA_HOME") or home / ".local" / "share")
        cache_home = Path(os.environ.get("XDG_CACHE_HOME") or home / ".cache")
        return cls.from_roots(config_home, data_home, cache_home)

    @classmethod
    def from_roots(
       cls,
        config_root: Path | str,
        data_root: Path | str,
        cache_root: Path | str | None = None,
    ) -> "AppPaths":
        config_root = Path(config_root)
        data_root = Path(data_root)
        cache_root = Path(cache_root) if cache_root is not None else data_root.parent / "cache"
        config_dir = config_root / APP_DIR_NAME
        data_dir = data_root / APP_DIR_NAME
        cache_dir = cache_root / APP_DIR_NAME
        tor_data_dir = data_dir / "tor"
        logs_dir = data_dir / "logs"
        vpn_dir = config_dir / "vpn"
        vpn_run_dir = data_dir / "vpn-run"
        return cls(
            config_dir=config_dir,
            data_dir=data_dir,
            cache_dir=cache_dir,
            torrc=config_dir / "torrc",
            tor_data_dir=tor_data_dir,
            cookie_file=tor_data_dir / "control_auth_cookie",
            tor_log=logs_dir / "tor.log",
            tor_pid_file=tor_data_dir / "ntd-tor.pid",
            logs_dir=logs_dir,
            app_log=logs_dir / "rotator.log",
            chrome_log=logs_dir / "chrome.log",
            backups_dir=data_dir / "backups",
            settings_file=config_dir / "settings.json",
            state_file=data_dir / "state.json",
            history_file=data_dir / "history.json",
            chrome_profile_dir=data_dir / "chrome-profile",
            leak_profiles_dir=cache_dir / "leak-profiles",
            vpn_dir=vpn_dir,
            vpn_run_dir=vpn_run_dir,
            vpn_ca_file=vpn_dir / "provider-ca.crt",
            vpn_credential_file=vpn_dir / "client.pem",
            vpn_provider_file=vpn_dir / "provider.json",
            vpn_config_file=vpn_dir / "client.ovpn",
        )

    def ensure(self) -> None:
        """Create application-owned directories with private permissions."""
        for directory in (
            self.config_dir,
            self.data_dir,
            self.cache_dir,
            self.tor_data_dir,
            self.logs_dir,
            self.backups_dir,
            self.chrome_profile_dir,
            self.leak_profiles_dir,
            self.vpn_dir,
            self.vpn_run_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            try:
                os.chmod(directory, 0o700)
            except OSError:
                pass

    def all_directories(self) -> tuple[Path, ...]:
        return (
            self.config_dir,
            self.data_dir,
            self.cache_dir,
            self.tor_data_dir,
            self.logs_dir,
            self.backups_dir,
            self.chrome_profile_dir,
            self.leak_profiles_dir,
            self.vpn_dir,
            self.vpn_run_dir,
        )
