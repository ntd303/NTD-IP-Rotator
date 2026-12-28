"""Public IP verification through the Tor SOCKS5 proxy."""

from __future__ import annotations

import pytest
import requests

from ntd_ip_rotator.ip_service import IpCheckError, IpChecker


class FakeResponse:
    def __init__(self, status_code=200, payload=None, text=None):
        self.status_code = status_code
        self._payload = payload
        self.text = text if text is not None else ("" if payload is None else str(payload))

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


class FakeSession:
    def __init__(self, routes):
        self.routes = routes
        self.requested = []
        self.closed = False

    def get(self, url, timeout=None, headers=None):
        self.requested.append((url, timeout))
        route = self.routes.get(url)
        if route is None:
            raise requests.ConnectionError(f"unexpected URL {url}")
        if isinstance(route, Exception):
            raise route
        return route

    def close(self):
        self.closed = True


def make_checker(routes, **kwargs):
    session = FakeSession(routes)
    checker = IpChecker(session_factory=lambda timeout: session, timeout=7, **kwargs)
    return checker, session


def check_payload(ip="185.220.101.5", is_tor=True):
    return FakeResponse(payload={"IsTor": is_tor, "IP": ip})


def ipwho_payload(ip="185.220.101.5"):
    return FakeResponse(payload={
        "success": True,
        "ip": ip,
        "country": "Germany",
        "country_code": "DE",
        "region": "Berlin",
        "city": "Berlin",
        "connection": {"org": "Example Tor Exit"},
    })


def test_fetch_verifies_tor_then_resolves_geo_for_that_exact_ip():
    routes = {
        "https://check.torproject.org/api/ip": check_payload(),
        "https://ipwho.is/185.220.101.5": ipwho_payload(),
    }
    checker, session = make_checker(routes, geo_providers=("ipwho",))
    info = checker.fetch()

    assert info.ip == "185.220.101.5"
    assert info.is_tor is True
    assert info.country == "Germany"
    assert info.country_code == "DE"
    assert info.city == "Berlin"
    assert info.org == "Example Tor Exit"
    assert info.location_label == "Berlin, Germany"
    assert info.source == "check.torproject.org · ipwho.is"
    assert session.closed is True
    assert all(timeout == 7 for _, timeout in session.requested)


def test_fetch_rejects_exit_not_recognized_as_tor():
    routes = {
        "https://check.torproject.org/api/ip": check_payload(is_tor=False),
        "https://ipwho.is/1.2.3.4": ipwho_payload("1.2.3.4"),
    }
    checker, session = make_checker(routes)
    with pytest.raises(IpCheckError) as excinfo:
        checker.fetch()
    assert "tor" in str(excinfo.value).lower()
    # It must not silently continue with another provider after IsTor=false.
    assert len(session.requested) == 1


def test_fetch_falls_back_to_another_tor_proxied_provider_when_check_is_down():
    routes = {
        "https://check.torproject.org/api/ip": requests.Timeout("slow"),
        "https://ipwho.is/": requests.ConnectionError("reset"),
        "https://ifconfig.co/json": FakeResponse(payload={
            "ip": "185.220.101.31",
            "country": "Germany",
            "country_iso": "DE",
            "region_name": "Brandenburg",
            "city": "Brandenburg",
            "asn_org": "Example",
        }),
    }
    checker, session = make_checker(routes)
    info = checker.fetch()
    assert info.ip == "185.220.101.31"
    assert info.is_tor is None
    assert info.country_code == "DE"
    assert info.city == "Brandenburg"
    assert info.source == "ifconfig.co"
    assert [u for u, _ in session.requested] == [
        "https://check.torproject.org/api/ip",
        "https://ipwho.is/",
        "https://ifconfig.co/json",
    ]


def test_fetch_uses_ipify_last_resort_but_still_through_proxy_session():
    routes = {
        "https://check.torproject.org/api/ip": FakeResponse(502, text="bad gateway"),
        "https://ipwho.is/": FakeResponse(429, payload={"success": False}),
        "https://ifconfig.co/json": FakeResponse(503, text="down"),
        "https://api.ipify.org?format=json": FakeResponse(payload={"ip": "185.220.101.9"}),
    }
    checker, session = make_checker(routes)
    info = checker.fetch()
    assert info.ip == "185.220.101.9"
    assert info.is_tor is None
    assert info.source == "api.ipify.org"
    assert len(session.requested) == 4


def test_fetch_keeps_ip_when_all_geo_providers_fail():
    routes = {
        "https://check.torproject.org/api/ip": check_payload(),
        "https://ipwho.is/185.220.101.5": FakeResponse(500, text="oops"),
    }
    checker, session = make_checker(routes, geo_providers=("ipwho",))
    info = checker.fetch()
    assert info.ip == "185.220.101.5"
    assert info.is_tor is True
    assert info.country == ""
    assert info.location_label == "Location unavailable"


def test_fetch_fails_when_all_providers_fail_or_ip_invalid():
    routes = {
        "https://check.torproject.org/api/ip": requests.Timeout("slow"),
        "https://ipwho.is/": FakeResponse(payload={"success": True, "ip": "not-an-ip"}),
        "https://ifconfig.co/json": FakeResponse(payload={"ip": "999.1.1.1"}),
        "https://api.ipify.org?format=json": FakeResponse(payload={}),
    }
    checker, _ = make_checker(routes)
    with pytest.raises(IpCheckError):
        checker.fetch()


def test_geo_payload_with_mismatched_ip_is_rejected():
    routes = {
        "https://check.torproject.org/api/ip": check_payload("185.220.101.5"),
        "https://ipwho.is/185.220.101.5": ipwho_payload("203.0.113.9"),
    }
    checker, _ = make_checker(routes, geo_providers=("ipwho",))
    info = checker.fetch()
    assert info.ip == "185.220.101.5"
    assert info.city == ""
    assert info.country == ""


def test_tor_geoip_fallback_adds_country_when_online_geo_fails():
    routes = {
        "https://check.torproject.org/api/ip": check_payload("185.220.101.5"),
        "https://ipwho.is/185.220.101.5": FakeResponse(500, text="oops"),
    }
    checker, session = make_checker(routes, geo_providers=("ipwho", "tor-geoip"))
    info = checker.fetch()
    assert info.ip == "185.220.101.5"
    assert info.is_tor is True
    assert info.country_code == "DE"
    assert info.country == "Germany"
    assert info.source == "check.torproject.org · Tor GeoIP"
    assert [u for u, _ in session.requested] == [
        "https://check.torproject.org/api/ip",
        "https://ipwho.is/185.220.101.5",
    ]


def test_create_session_forces_socks5h_remote_dns_and_ignores_environment(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("NO_PROXY", "*")
    checker = IpChecker(socks_host="127.0.0.1", socks_port=9050, timeout=5)
    session = checker.create_session()
    try:
        assert session.trust_env is False
        assert session.proxies["http"] == "socks5h://127.0.0.1:9050"
        assert session.proxies["https"] == "socks5h://127.0.0.1:9050"
        assert "User-Agent" in session.headers
    finally:
        session.close()


def test_invalid_socks_port_is_rejected():
    with pytest.raises(ValueError):
        IpChecker(socks_port=0)


def test_default_country_lookup_does_not_wait_for_online_geolocation(monkeypatch):
    import ntd_ip_rotator.ip_service as module
    monkeypatch.setattr(module, "local_tor_geoip", lambda ip: ("DE", "Germany"))
    checker, session = make_checker({
        "https://check.torproject.org/api/ip": check_payload(),
        "https://ipwho.is/185.220.101.5": ipwho_payload(),
    })
    info = checker.fetch()
    assert info.is_tor is True
    assert info.country == "Germany"
    assert info.city == ""
    assert [url for url, _ in session.requested] == ["https://check.torproject.org/api/ip"]


def test_online_geolocation_is_still_available_when_local_country_is_missing(monkeypatch):
    import ntd_ip_rotator.ip_service as module
    monkeypatch.setattr(module, "local_tor_geoip", lambda ip: ("", ""))
    checker, session = make_checker({
        "https://check.torproject.org/api/ip": check_payload(),
        "https://ipwho.is/185.220.101.5": ipwho_payload(),
    })
    info = checker.fetch()
    assert info.country == "Germany" and info.city == "Berlin"
    assert len(session.requested) == 2
