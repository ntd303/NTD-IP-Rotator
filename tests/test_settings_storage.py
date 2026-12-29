"""Settings, state and history persistence."""

from __future__ import annotations

import json
import stat

import pytest

from ntd_ip_rotator.models import HistoryEntry, IpInfo, PersistentState
from ntd_ip_rotator.paths import AppPaths
from ntd_ip_rotator.settings import (
    DEFAULT_BACKEND,
    DEFAULT_INTERVAL,
    VALID_BACKENDS,
    AppSettings,
    HistoryStore,
    PersistentStateStore,
    SettingsStore,
    validate_backend,
    validate_interval,
)


def test_paths_default_uses_xdg_and_isolated_layout(tmp_path, monkeypatch):
    cfg = tmp_path / "config"
    data = tmp_path / "data"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(cfg))
    monkeypatch.setenv("XDG_DATA_HOME", str(data))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))

    paths = AppPaths.default()
    assert paths.config_dir == cfg / "ntd-ip-rotator"
    assert paths.data_dir == data / "ntd-ip-rotator"
    assert paths.torrc == paths.config_dir / "torrc"
    assert paths.tor_data_dir == paths.data_dir / "tor"
    assert paths.cookie_file == paths.tor_data_dir / "control_auth_cookie"
    assert paths.chrome_profile_dir == paths.data_dir / "chrome-profile"
    assert str(paths.chrome_profile_dir).startswith(str(data))
    assert "google-chrome" not in str(paths.chrome_profile_dir)

    paths.ensure()
    for directory in (paths.config_dir, paths.data_dir, paths.tor_data_dir,
                      paths.backups_dir, paths.logs_dir, paths.chrome_profile_dir):
        assert directory.is_dir()
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700


def test_paths_ensure_keeps_existing_files_untouched(tmp_path):
    paths = AppPaths.from_roots(tmp_path / "cfg", tmp_path / "data")
    paths.ensure()
    marker = paths.settings_file
    marker.write_text("keep-me")
    paths.ensure()
    assert marker.read_text() == "keep-me"


def test_validate_interval_bounds_and_types():
    assert validate_interval(10) == 10
    assert validate_interval("45") == 45
    assert validate_interval(86400) == 86400
    for bad in (9, 0, -5, 86401, "abc", "9", "", None, True, False, 10.5):
        with pytest.raises(ValueError):
            validate_interval(bad)


def test_settings_defaults_and_roundtrip(tmp_path):
    store = SettingsStore(tmp_path / "settings.json")
    settings = store.load()
    assert isinstance(settings, AppSettings)
    assert settings.interval_seconds == DEFAULT_INTERVAL == 30
    assert settings.notifications is True
    assert settings.background_on_close is True
    assert settings.launch_url.startswith("https://check.torproject.org")

    settings.interval_seconds = 45
    settings.notifications = False
    store.save(settings)
    assert stat.S_IMODE((tmp_path / "settings.json").stat().st_mode) == 0o600

    loaded = store.load()
    assert loaded.interval_seconds == 45
    assert loaded.notifications is False


def test_settings_sanitizes_corrupt_or_invalid_files(tmp_path):
    path = tmp_path / "settings.json"
    path.write_text("{ not json")
    store = SettingsStore(path)
    assert store.load().interval_seconds == 30

    path.write_text(json.dumps({"interval_seconds": 2, "notifications": "yes"}))
    loaded = store.load()
    assert loaded.interval_seconds == 30
    assert loaded.notifications is True

    path.write_text(json.dumps({"interval_seconds": 600, "background_on_close": False}))
    loaded = store.load()
    assert loaded.interval_seconds == 600
    assert loaded.background_on_close is False


def test_history_store_newest_first_bounded_and_persistent(tmp_path):
    store = HistoryStore(tmp_path / "history.json", max_entries=3)
    for i in range(5):
        store.append(HistoryEntry(timestamp=float(i), ip=f"185.220.101.{i}",
                                  previous_ip="", changed=(i > 0), trigger="auto",
                                  identity_requested=True, is_tor=True,
                                  country_code="DE", country="Germany",
                                  city="Berlin", region="Berlin"))
    entries = store.load()
    assert [e.ip for e in entries] == ["185.220.101.4", "185.220.101.3", "185.220.101.2"]
    assert entries[0].changed is True
    assert entries[0].location == "Berlin, Germany"


def test_history_store_handles_missing_and_corrupt_file(tmp_path):
    store = HistoryStore(tmp_path / "history.json")
    assert store.load() == []
    (tmp_path / "history.json").write_text("garbage")
    assert store.load() == []


def test_state_store_roundtrip_with_ip_info(tmp_path):
    store = PersistentStateStore(tmp_path / "state.json")
    initial = store.load()
    assert isinstance(initial, PersistentState)
    assert initial.identity_requests == 0
    assert initial.successful_changes == 0
    assert initial.previous is None

    info = IpInfo(ip="185.220.101.5", is_tor=True, country_code="DE",
                  country="Germany", region="Berlin", city="Berlin",
                  org="Tor Exit", source="check.torproject.org")
    state = PersistentState(identity_requests=4, successful_changes=2,
                            previous=info, last_known=info,
                            leak_check={"passed": True, "summary": "ok"})
    store.save(state)
    loaded = store.load()
    assert loaded.identity_requests == 4
    assert loaded.successful_changes == 2
    assert loaded.previous.ip == "185.220.101.5"
    assert loaded.previous.is_tor is True
    assert loaded.leak_check["passed"] is True
    assert stat.S_IMODE((tmp_path / "state.json").stat().st_mode) == 0o600

    (tmp_path / "state.json").write_text("bad json")
    assert store.load().identity_requests == 0


def test_validate_backend_and_settings_default_roundtrip(tmp_path):
    assert VALID_BACKENDS == ("tor", "vpn")
    assert DEFAULT_BACKEND == "tor"
    assert validate_backend("tor") == "tor"
    assert validate_backend("vpn") == "vpn"
    for bad in ("", "wireguard", "VPN", None, 1, True):
        with pytest.raises(ValueError):
            validate_backend(bad)

    store = SettingsStore(tmp_path / "settings.json")
    settings = store.load()
    assert settings.backend == "tor"

    settings.backend = "vpn"
    store.save(settings)
    assert store.load().backend == "vpn"

    (tmp_path / "settings.json").write_text(json.dumps({"backend": "unknown"}))
    assert store.load().backend == "tor"
    (tmp_path / "settings.json").write_text(json.dumps({"backend": 5}))
    assert store.load().backend == "tor"


def test_paths_include_private_vpn_layout(tmp_path):
    paths = AppPaths.from_roots(tmp_path / "cfg", tmp_path / "data")
    assert paths.vpn_dir == paths.config_dir / "vpn"
    assert paths.vpn_run_dir == paths.data_dir / "vpn-run"
    assert paths.vpn_ca_file == paths.vpn_dir / "provider-ca.crt"
    assert paths.vpn_credential_file == paths.vpn_dir / "client.pem"
    assert paths.vpn_provider_file == paths.vpn_dir / "provider.json"
    assert paths.vpn_config_file == paths.vpn_dir / "client.ovpn"

    paths.ensure()
    for directory in (paths.vpn_dir, paths.vpn_run_dir):
        assert directory.is_dir()
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    assert paths.vpn_dir in paths.all_directories()
    assert paths.vpn_run_dir in paths.all_directories()


def test_history_entry_backend_roundtrip_default_and_invalid(tmp_path):
    plain = HistoryEntry(timestamp=1.0, ip="203.0.113.7")
    assert plain.backend == "tor"
    assert plain.to_dict()["backend"] == "tor"

    vpn_entry = HistoryEntry(
        timestamp=2.0, ip="198.51.100.9", backend="vpn", is_tor=False
    )
    raw = vpn_entry.to_dict()
    assert raw["backend"] == "vpn"
    restored = HistoryEntry.from_dict(raw)
    assert restored is not None
    assert restored.backend == "vpn"
    assert restored.is_tor is False

    legacy = HistoryEntry.from_dict({"timestamp": 3.0, "ip": "192.0.2.4"})
    assert legacy is not None
    assert legacy.backend == "tor"
    invalid = HistoryEntry.from_dict({"timestamp": 4.0, "ip": "192.0.2.5", "backend": "nope"})
    assert invalid is not None
    assert invalid.backend == "tor"

    store = HistoryStore(tmp_path / "history.json")
    store.append(vpn_entry)
    assert store.load()[0].backend == "vpn"


def test_ip_info_location_label_skips_blanks_and_duplicates():
    info = IpInfo(ip="1.2.3.4", city="Berlin", region="Berlin", country="Germany")
    assert info.location_label == "Berlin, Germany"
    info = IpInfo(ip="1.2.3.4", city="Amsterdam", region="North Holland", country="Netherlands")
    assert info.location_label == "Amsterdam, North Holland, Netherlands"
    info = IpInfo(ip="1.2.3.4", country="Sweden")
    assert info.location_label == "Sweden"
    assert IpInfo(ip="1.2.3.4").location_label == "Location unavailable"
    assert IpInfo(ip="1.2.3.4", country_code="NL").flag_emoji == "🇳🇱"
