"""Public exit-IP and geo lookup, always through the Tor SOCKS5 proxy."""

from __future__ import annotations

import bisect
import ipaddress
import logging
import threading
import time
from pathlib import Path
from typing import Any, Callable

import requests

from .models import IpInfo

LOG = logging.getLogger("ntd.ip")

TOR_CHECK_URL = "https://check.torproject.org/api/ip"
IPWHO_BASE = "https://ipwho.is/"
IFCONFIG_URL = "https://ifconfig.co/json"
IPIFY_URL = "https://api.ipify.org?format=json"
USER_AGENT = "NTD-IP-Rotator/1.0"
# "ifconfig" and "ipify" report the IP that connected, so they are only used as
# fallbacks when check.torproject.org could not establish a canonical exit IP.
# "tor-geoip" is an offline country lookup for a known exit IP using Tor's own
# GeoIP database shipped with the tor package.
# Country lookup is local and must not block rotation on an external geo API.
# Detailed online lookup remains a fallback when the bundled DB has no entry.
DEFAULT_GEO_PROVIDERS: tuple[str, ...] = ("tor-geoip", "ipwho", "ifconfig", "ipify")
VALID_PROVIDERS = {"ipwho", "ifconfig", "ipify", "tor-geoip"}
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
_TOR_GEOIP_FILES = {
    4: Path("/usr/share/tor/geoip"),
    6: Path("/usr/share/tor/geoip6"),
}
_GEOIP_CACHE: dict[tuple[str, int], tuple[list[int], list[int], list[str]]] = {}
_GEOIP_LOCK = threading.Lock()


def _load_geoip_ranges(path: Path) -> tuple[list[int], list[int], list[str]] | None:
    try:
        stat = path.stat()
    except OSError:
        return None
    key = (str(path), stat.st_mtime_ns)
    with _GEOIP_LOCK:
        cached = _GEOIP_CACHE.get(key)
        if cached is not None:
            return cached
        starts: list[int] = []
        ends: list[int] = []
        codes: list[str] = []
        try:
            with path.open("r", encoding="ascii", errors="ignore") as handle:
                for line in handle:
                    if not line or line.startswith("#"):
                        continue
                    parts = line.strip().split(",")
                    if len(parts) != 3:
                        continue
                    try:
                        start = int(parts[0])
                        end = int(parts[1])
                    except ValueError:
                        continue
                    starts.append(start)
                    ends.append(end)
                    codes.append(parts[2].strip().upper())
        except OSError:
            return None
        if not starts:
            return None
        loaded = (starts, ends, codes)
        _GEOIP_CACHE[key] = loaded
        return loaded


def _country_name(code: str) -> str:
    if not code:
        return ""
    try:
        from babel import Locale  # type: ignore

        name = Locale.parse("en").territories.get(code)
        if name:
            return str(name)
    except Exception:
        pass
    return code


def local_tor_geoip(ip: str) -> tuple[str, str]:
    """Return ``(country_code, country_name)`` from Tor's bundled GeoIP files."""
    try:
        parsed = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return "", ""
    path = _TOR_GEOIP_FILES.get(parsed.version)
    if path is None:
        return "", ""
    ranges = _load_geoip_ranges(path)
    if ranges is None:
        return "", ""
    starts, ends, codes = ranges
    value = int(parsed)
    index = bisect.bisect_right(starts, value) - 1
    if index < 0 or value > ends[index]:
        return "", ""
    code = codes[index]
    if len(code) != 2 or code == "??" or not code.isalpha():
        return "", ""
    return code, _country_name(code)


class IpCheckError(RuntimeError):
    """Could not verify a valid public exit IP through Tor."""


def _valid_ip(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    try:
        return ipaddress.ip_address(text).compressed
    except ValueError:
        return None


class IpChecker:
    """Resolve the current exit IP through ``socks5h`` only.

    No method in this class ever creates a direct connection. Environment proxy
    variables are ignored so a stray HTTP_PROXY or NO_PROXY cannot bypass Tor.
    """

    def __init__(
        self,
        *,
        socks_host: str = "127.0.0.1",
        socks_port: int = 9050,
        timeout: float = 12.0,
        session_factory: Callable[[float], Any] | None = None,
        geo_providers: tuple[str, ...] = DEFAULT_GEO_PROVIDERS,
    ) -> None:
        if socks_host not in LOOPBACK_HOSTS:
            raise ValueError("SOCKS proxy must be on a loopback address.")
        if isinstance(socks_port, bool) or not isinstance(socks_port, int) or not (1 <= socks_port <= 65535):
            raise ValueError("SOCKS port must be between 1 and 65535.")
        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or timeout <= 0:
            raise ValueError("Timeout must be positive.")
        providers = tuple(str(p).strip().lower() for p in geo_providers)
        unknown = [p for p in providers if p not in VALID_PROVIDERS]
        if unknown:
            raise ValueError(f"Unknown IP provider: {unknown[0]}")
        self.socks_host = socks_host
        self.socks_port = socks_port
        self.timeout = float(timeout)
        self._session_factory = session_factory
        self.geo_providers = providers

    @property
    def _proxy_url(self) -> str:
        host = f"[{self.socks_host}]" if ":" in self.socks_host else self.socks_host
        return f"socks5h://{host}:{self.socks_port}"

    def create_session(self) -> requests.Session:
        session = requests.Session()
        session.trust_env = False
        session.proxies = {
            "http": self._proxy_url,
            "https": self._proxy_url,
            "no_proxy": "",
        }
        session.headers.update(
            {
                "User-Agent": USER_AGENT,
                "Accept": "application/json",
                "Cache-Control": "no-cache",
            }
        )
        return session

    def _make_session(self):
        if self._session_factory is not None:
            return self._session_factory(self.timeout)
        return self.create_session()

    def _get_json(self, session, url: str, label: str) -> dict[str, Any] | None:
        try:
            response = session.get(url, timeout=self.timeout, headers={"Accept": "application/json"})
        except Exception as exc:
            LOG.warning("%s request failed through Tor: %s", label, exc)
            return None
        status = int(getattr(response, "status_code", 0) or 0)
        if not (200 <= status < 300):
            LOG.warning("%s returned HTTP %s; trying next provider.", label, status)
            return None
        try:
            payload = response.json()
        except Exception as exc:
            LOG.warning("%s returned invalid JSON: %s", label, exc)
            return None
        if not isinstance(payload, dict):
            LOG.warning("%s returned an unexpected JSON shape.", label)
            return None
        return payload

    def fetch(self) -> IpInfo:
        session = self._make_session()
        checked_at = time.time()
        try:
            known_ip: str | None = None
            is_tor: bool | None = None
            sources: list[str] = []

            payload = self._get_json(session, TOR_CHECK_URL, "check.torproject.org")
            if payload is not None:
                raw_ip = payload.get("IP")
                ip = _valid_ip(raw_ip)
                tor_flag = payload.get("IsTor")
                if tor_flag is False:
                    raise IpCheckError(
                        "Exit IP is not recognized as a Tor exit. Refusing to continue."
                    )
                if tor_flag is True and ip:
                    known_ip = ip
                    is_tor = True
                    sources.append("check.torproject.org")
                elif tor_flag is True and not ip:
                    LOG.warning("check.torproject.org returned IsTor=true without a valid IP.")
                elif ip and tor_flag is not True:
                    LOG.warning("check.torproject.org did not confirm IsTor; trying fallback.")

            info = IpInfo(ip=known_ip or "", is_tor=is_tor, checked_at=checked_at)

            for provider in self.geo_providers:
                if provider == "ipwho":
                    url = f"{IPWHO_BASE}{known_ip}" if known_ip else IPWHO_BASE
                    payload = self._get_json(session, url, "ipwho.is")
                    if payload is None:
                        continue
                    if payload.get("success") is False:
                        LOG.warning("ipwho.is reported failure; trying next provider.")
                        continue
                    ip = _valid_ip(payload.get("ip"))
                    if not ip:
                        LOG.warning("ipwho.is returned no valid IP.")
                        continue
                    if known_ip and ip != known_ip:
                        LOG.warning(
                            "ipwho.is reported %s while Tor check reported %s; ignoring geo.",
                            ip, known_ip,
                        )
                        continue
                    if not known_ip:
                        known_ip = ip
                        sources.append("ipwho.is")
                    else:
                        sources.append("ipwho.is")
                    connection = payload.get("connection")
                    org = ""
                    if isinstance(connection, dict):
                        org = str(connection.get("org") or connection.get("isp") or "").strip()
                    info = IpInfo(
                        ip=known_ip,
                        is_tor=is_tor,
                        country_code=str(payload.get("country_code") or "").strip(),
                        country=str(payload.get("country") or "").strip(),
                        region=str(payload.get("region") or "").strip(),
                        city=str(payload.get("city") or "").strip(),
                        org=org,
                        source=" · ".join(sources),
                        checked_at=checked_at,
                    )
                    break

                if provider == "ifconfig":
                    # This endpoint reports the IP of *its own* Tor circuit. That
                    # can differ from the canonical exit when another circuit was
                    # selected, so only use it when no exit IP is known yet.
                    if known_ip:
                        LOG.debug("Skipping ifconfig.co: canonical exit IP is already known.")
                        continue
                    payload = self._get_json(session, IFCONFIG_URL, "ifconfig.co")
                    if payload is None:
                        continue
                    ip = _valid_ip(payload.get("ip"))
                    if not ip:
                        LOG.warning("ifconfig.co returned no valid IP.")
                        continue
                    known_ip = ip
                    sources.append("ifconfig.co")
                    info = IpInfo(
                        ip=known_ip,
                        is_tor=is_tor,
                        country_code=str(payload.get("country_iso") or "").strip(),
                        country=str(payload.get("country") or "").strip(),
                        region=str(payload.get("region_name") or payload.get("region") or "").strip(),
                        city=str(payload.get("city") or "").strip(),
                        org=str(payload.get("asn_org") or payload.get("asn") or "").strip(),
                        source=" · ".join(sources),
                        checked_at=checked_at,
                    )
                    break

                if provider == "ipify":
                    if known_ip:
                        LOG.debug("Skipping api.ipify.org: canonical exit IP is already known.")
                        continue
                    payload = self._get_json(session, IPIFY_URL, "api.ipify.org")
                    if payload is None:
                        continue
                    ip = _valid_ip(payload.get("ip"))
                    if not ip:
                        LOG.warning("api.ipify.org returned no valid IP.")
                        continue
                    known_ip = ip
                    sources.append("api.ipify.org")
                    info = IpInfo(
                        ip=known_ip,
                        is_tor=is_tor,
                        source=" · ".join(sources),
                        checked_at=checked_at,
                    )
                    break

                if provider == "tor-geoip":
                    if not known_ip:
                        continue
                    code, country = local_tor_geoip(known_ip)
                    if not code:
                        LOG.warning("Tor GeoIP database has no country entry for %s.", known_ip)
                        continue
                    if not info.country_code:
                        info.country_code = code
                    if not info.country:
                        info.country = country
                    sources.append("Tor GeoIP")
                    if not info.source:
                        info.source = " · ".join(sources)
                    info.checked_at = checked_at
                    break

            if not known_ip:
                raise IpCheckError(
                    "Could not verify a public exit IP through the Tor SOCKS5 proxy. "
                    "All IP providers failed."
                )
            if not sources:
                info.source = "unknown"
            elif not info.source:
                info.source = " · ".join(sources)
            if info.ip != known_ip:
                info.ip = known_ip
            return info
        finally:
            try:
                session.close()
            except Exception:
                pass
