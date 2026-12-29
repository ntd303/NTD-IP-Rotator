"""RiseupVPN provider bootstrap, pinning and private config generation."""

from __future__ import annotations

import base64
import hashlib
import json
import stat
import ssl
import re
import subprocess
import tempfile
from pathlib import Path

import pytest
import requests

from ntd_ip_rotator.paths import AppPaths
from ntd_ip_rotator.vpn_provider import (
    PROVIDER_API_BASE,
    PROVIDER_CA_SHA256,
    PROVIDER_CA_URL,
    ProviderGateway,
    VpnProviderError,
    build_openvpn_config,
    ensure_provider_config,
    load_provider_bundle,
    parse_anonymous_credential,
    parse_metadata,
    provider_summary,
    save_provider_bundle,
    validate_ca_pem,
)

CA_PEM = """-----BEGIN CERTIFICATE-----
MIIBYjCCAQigAwIBAgIBATAKBggqhkjOPQQDAjAXMRUwEwYDVQQDEwxMRUFQIFJv
b3QgQ0EwHhcNMjYxMTAzMTkwNDQ4WhcNMzExMTAzMTkwOTQ4WjAXMRUwEwYDVQQD
EwxMRUFQIFJvb3QgQ0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQxOXBGu+gf
pjHzVteGTWL6XnFxtEnKMFpKaJkA/VOHmESzoLsZRQxt88GssxaqC01J17idQiqv
zgNpedmtvFtyo0UwQzAOBgNVHQ8BAf8EBAMCAqQwEgYDVR0TAQH/BAgwBgEB/wIB
ATAdBgNVHQ4EFgQUZdoUlJrCIUNFrpffAq+LQjnwEz4wCgYIKoZIzj0EAwIDSAAw
RQIgAQj003fHNaIWVth97ldbW7RFHIlPBMOpzlnIAXGRGqsCIQDM0Jup2mwcolhm
4tgylCf58Z5pmt7bXAn6fBtoFbwjmA==
-----END CERTIFICATE-----
"""
def _test_credential():
    # Generate throwaway unit-test material, never a provider/user credential.
    with tempfile.TemporaryDirectory(prefix="ntd-test-credential-") as directory:
        key, cert = Path(directory) / "key.pem", Path(directory) / "cert.pem"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", str(key), "-out", str(cert), "-days", "1",
            "-subj", "/CN=ntd-unit-test.invalid",
        ], capture_output=True, check=True)
        return key.read_text() + cert.read_text()


CRED_PEM = _test_credential()
_KEY_B64 = re.search(r"BEGIN PRIVATE KEY-----\s*(.*?)\s*-----END", CRED_PEM, re.S)[1]
_CERT_B64 = re.search(r"BEGIN CERTIFICATE-----\s*(.*?)\s*-----END", CRED_PEM, re.S)[1]


def _gateway(host="vpn13-ams.riseup.net", ip="51.158.144.31", location="Amsterdam",
             transports=None):
    if transports is None:
        transports = [{
            "ports": ["53", "80", "1194"],
            "protocols": ["tcp", "udp"],
            "type": "openvpn",
        }]
    return {
        "host": host,
        "ip_address": ip,
        "location": location,
        "capabilities": {"transport": transports},
    }


def _metadata(gateways=None, options=None):
    if gateways is None:
        gateways = [
            _gateway(),
            _gateway("vpn02-par.riseup.net", "51.159.197.108", "Paris"),
        ]
    if options is None:
        options = {
            "auth": "SHA512",
            "cipher": "AES-256-GCM",
            "data-ciphers": "AES-256-GCM",
            "dev": "tun",
            "float": "",
            "keepalive": "10 30",
            "key-direction": "1",
            "nobind": True,
            "persist-key": True,
            "rcvbuf": "0",
            "sndbuf": "0",
            "tls-cipher": "TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384",
            "tls-version-min": "1.2",
            "verb": "3",
        }
    return {
        "gateways": gateways,
        "locations": {},
        "openvpn_configuration": options,
        "serial": 1,
        "version": 1,
    }


def _paths(tmp_path):
    paths = AppPaths.from_roots(tmp_path / "cfg", tmp_path / "data")
    paths.ensure()
    return paths


def _payload():
    gateways, options = parse_metadata(_metadata())
    return {
        "gateways": gateways,
        "openvpn_options": options,
        "ca_pem": CA_PEM,
        "credential_pem": CRED_PEM,
    }


class FakeResponse:
    def __init__(self, status_code=200, text="", json_data=None, headers=None):
        self.status_code = status_code
        self.text = text
        self._json = json_data
        self.headers = headers or {}

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")

    def json(self):
        if self._json is None:
            raise ValueError("not JSON")
        return self._json


class FakeSession:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def get(self, url, **kwargs):
        verify = kwargs.get("verify")
        verify_text = None
        if isinstance(verify, str) and Path(verify).is_file():
            verify_text = Path(verify).read_text(encoding="utf-8")
        self.calls.append({
            "url": url,
            "timeout": kwargs.get("timeout"),
            "verify": verify,
            "verify_text": verify_text,
        })
        if not self.responses:
            raise AssertionError(f"unexpected request to {url}")
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def test_provider_ca_validation_pins_der_sha256():
    assert PROVIDER_CA_SHA256 == (
        "825fe0695d0134e7b7c80dd624cf33780d8e5e7fbd782ca0c8a87e24e108b468"
    )
    expected = hashlib.sha256(ssl.PEM_cert_to_DER_cert(CA_PEM)).hexdigest()
    assert expected == PROVIDER_CA_SHA256
    validated = validate_ca_pem("  " + CA_PEM + "\n")
    assert validated == CA_PEM.strip() + "\n"

    wrong = CA_PEM.replace("MRUFQIFJv", "MRUFQIFJx")
    with pytest.raises(VpnProviderError):
        validate_ca_pem(wrong)
    with pytest.raises(VpnProviderError):
        validate_ca_pem("not a certificate")
    with pytest.raises(VpnProviderError):
        validate_ca_pem("")


def test_parse_anonymous_credential_extracts_combined_pem():
    parsed = parse_anonymous_credential(CRED_PEM)
    assert "BEGIN PRIVATE KEY" in parsed
    assert "BEGIN CERTIFICATE" in parsed
    assert parsed.index("PRIVATE KEY") < parsed.index("CERTIFICATE")

    reversed_text = (
        f"-----BEGIN CERTIFICATE-----\n{_CERT_B64}\n-----END CERTIFICATE-----\n"
        f"-----BEGIN PRIVATE KEY-----\n{_KEY_B64}\n-----END PRIVATE KEY-----\n"
    )
    parsed_reversed = parse_anonymous_credential(reversed_text)
    assert parsed_reversed.index("PRIVATE KEY") < parsed_reversed.index("CERTIFICATE")

    with pytest.raises(VpnProviderError):
        parse_anonymous_credential("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----")
    with pytest.raises(VpnProviderError):
        parse_anonymous_credential("-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----")
    with pytest.raises(VpnProviderError):
        parse_anonymous_credential(CRED_PEM + "\x00")
    with pytest.raises(VpnProviderError):
        parse_anonymous_credential("")


@pytest.mark.parametrize("kind", ["base64-junk", "mismatched-pair"])
def test_invalid_credentials_never_replace_a_valid_bundle(tmp_path, kind):
    paths = _paths(tmp_path)
    save_provider_bundle(paths, _payload())
    before = paths.vpn_credential_file.read_bytes()
    if kind == "base64-junk":
        body = base64.b64encode(b"not DER certificate or key data").decode()
        invalid = (
            f"-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n"
            f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n"
        )
    else:
        other = _test_credential()
        other_cert = re.search(
            r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", other, re.S
        )[0]
        invalid = CRED_PEM.split("-----BEGIN CERTIFICATE-----")[0] + other_cert
    with pytest.raises(VpnProviderError):
        save_provider_bundle(paths, {**_payload(), "credential_pem": invalid})
    assert paths.vpn_credential_file.read_bytes() == before
    assert load_provider_bundle(paths) is not None


def test_parse_metadata_accepts_udp_openvpn_gateways_and_deduplicates():
    metadata = _metadata()
    metadata["gateways"].append(_gateway())  # duplicate host
    gateways, options = parse_metadata(metadata)
    assert [g.host for g in gateways] == [
        "vpn13-ams.riseup.net",
        "vpn02-par.riseup.net",
    ]
    assert gateways[0] == ProviderGateway(
        host="vpn13-ams.riseup.net", ip_address="51.158.144.31", location="Amsterdam"
    )
    assert gateways[0].label == "Amsterdam (vpn13-ams.riseup.net)"
    assert options["auth"] == "SHA512"
    assert options["nobind"] is True
    assert "dev" not in options  # forced to ntdvpn0 by the builder
    assert "verb" in options


@pytest.mark.parametrize("payload", [
    None,
    [],
    {},
    {"gateways": []},
    {"gateways": ["bad"]},
])
def test_parse_metadata_rejects_invalid_top_level(payload):
    with pytest.raises(VpnProviderError):
        parse_metadata(payload)


@pytest.mark.parametrize("gateway", [
    _gateway(host="bad host"),
    _gateway(host="vpn.example\nup /bin/sh"),
    _gateway(host=""),
    _gateway(ip="not-an-ip"),
    _gateway(ip="10.0.0.5"),
    _gateway(ip="127.0.0.1"),
    _gateway(ip="192.0.2.10"),
    _gateway(ip="2001:db8::1"),
    _gateway(location=""),
    _gateway(location="Paris\nscript x"),
    _gateway(transports=[{"ports": ["443"], "protocols": ["udp"], "type": "openvpn"}]),
    _gateway(transports=[{"ports": ["1194"], "protocols": ["tcp"], "type": "openvpn"}]),
    _gateway(transports=[{"ports": ["1194"], "protocols": ["udp"], "type": "wireguard"}]),
    _gateway(transports=[]),
])
def test_parse_metadata_rejects_bad_gateway(gateway):
    with pytest.raises(VpnProviderError):
        parse_metadata(_metadata(gateways=[gateway]))


@pytest.mark.parametrize("options", [
    {"up": "/bin/sh"},
    {"down": "x"},
    {"script": "x"},
    {"plugin": "x"},
    {"route": "0.0.0.0 0.0.0.0"},
    {"remote": "1.2.3.4 1194"},
    {"setenv": "FOO bar"},
    {"ca": "/tmp/evil"},
    {"cert": "/tmp/evil"},
    {"key": "/tmp/evil"},
    {"management": "127.0.0.1 9999"},
    {"auth": "SHA512\nup /bin/sh"},
    {"auth": "SHA512\x00"},
    {"cipher": "AES-256-GCM\n"},
    {"cipher": True},
    {"nobind": "yes"},
    {"nobind": None},
    {"nobind": []},
    {"verb": 5},
    {"verb": 1.5},
    {"keepalive": "10 30\n"},
    {"dev": "tap"},
    {"dev": "ntdvpn0\n"},
    {"auth": 123},
])
def test_parse_metadata_rejects_unsafe_or_invalid_options(options):
    with pytest.raises(VpnProviderError):
        parse_metadata(_metadata(options=options))


def test_parse_metadata_accepts_int_numeric_options_and_false_booleans():
    gateways, options = parse_metadata(_metadata(options={
        "verb": 2,
        "rcvbuf": 0,
        "nobind": False,
        "float": True,
        "keepalive": "10 30",
    }))
    assert gateways
    assert options["verb"] == 2
    assert options["rcvbuf"] == 0
    assert options["nobind"] is False
    assert options["float"] is True


def test_build_openvpn_config_uses_fixed_client_options_and_whitelist(tmp_path):
    ca = tmp_path / "ca.crt"
    cred = tmp_path / "client.pem"
    config = build_openvpn_config(
        {
            "auth": "SHA512",
            "cipher": "AES-256-GCM",
            "data-ciphers": "AES-256-GCM",
            "nobind": True,
            "persist-key": True,
            "float": "",
            "keepalive": "10 30",
            "verb": "3",
        },
        ca,
        cred,
        relay_port=17001,
    )
    lines = config.splitlines()
    assert "client" in lines
    assert "dev ntdvpn0" in lines
    assert "proto udp4" in lines
    assert "remote 127.0.0.1 17001" in lines
    assert "remote-cert-tls server" in lines
    assert "script-security 1" in lines
    assert "allow-compression no" in lines
    assert f"ca {ca}" in lines
    assert f"cert {cred}" in lines
    assert f"key {cred}" in lines
    assert "auth SHA512" in lines
    assert "cipher AES-256-GCM" in lines
    assert "data-ciphers AES-256-GCM" in lines
    assert "nobind" in lines
    assert "persist-key" in lines
    assert "float" in lines
    assert "keepalive 10 30" in lines
    assert "verb 3" in lines
    assert not any(line.startswith(("up ", "down ", "script ", "plugin ", "route "))
                   for line in lines)

    with pytest.raises(VpnProviderError):
        build_openvpn_config({"up": "/bin/sh"}, ca, cred)
    with pytest.raises(VpnProviderError):
        build_openvpn_config({}, Path(str(ca) + "\n"), cred)
    with pytest.raises(VpnProviderError):
        build_openvpn_config({}, ca, cred, relay_port=0)
    with pytest.raises(VpnProviderError):
        build_openvpn_config({}, ca, cred, relay_port=70000)


def test_save_and_load_provider_bundle_privately(tmp_path):
    paths = _paths(tmp_path)
    assert load_provider_bundle(paths) is None

    bundle = save_provider_bundle(paths, _payload())
    assert isinstance(bundle.gateways, tuple)
    assert [g.host for g in bundle.gateways] == [
        "vpn13-ams.riseup.net",
        "vpn02-par.riseup.net",
    ]
    assert bundle.provider_name == "RiseupVPN"
    assert bundle.ca_file == paths.vpn_ca_file
    assert bundle.credential_file == paths.vpn_credential_file
    assert bundle.config_file == paths.vpn_config_file

    for path in (paths.vpn_ca_file, paths.vpn_credential_file,
                 paths.vpn_config_file, paths.vpn_provider_file):
        assert path.is_file()
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(paths.vpn_dir.stat().st_mode) == 0o700

    assert "BEGIN PRIVATE KEY" in paths.vpn_credential_file.read_text()
    stored = json.loads(paths.vpn_provider_file.read_text())
    stored_text = json.dumps(stored)
    assert "PRIVATE KEY" not in stored_text
    assert "BEGIN CERTIFICATE" not in stored_text
    assert _KEY_B64 not in stored_text
    assert stored["provider"] == "RiseupVPN"

    config = paths.vpn_config_file.read_text()
    assert "remote 127.0.0.1 16999" in config
    assert "dev ntdvpn0" in config
    assert f"ca {paths.vpn_ca_file}" in config
    assert f"cert {paths.vpn_credential_file}" in config

    loaded = load_provider_bundle(paths)
    assert loaded is not None
    assert loaded.gateways == bundle.gateways
    assert loaded.openvpn_options == bundle.openvpn_options

    summary = provider_summary(paths)
    assert summary["configured"] is True
    assert summary["provider"] == "RiseupVPN"
    assert summary["gateway_count"] == 2
    assert _KEY_B64 not in json.dumps(summary)
    assert "PRIVATE KEY" not in json.dumps(summary)


def test_load_provider_bundle_returns_none_when_incomplete_or_tampered(tmp_path):
    paths = _paths(tmp_path)
    assert provider_summary(paths)["configured"] is False
    save_provider_bundle(paths, _payload())
    paths.vpn_credential_file.unlink()
    assert load_provider_bundle(paths) is None

    paths2 = _paths(tmp_path / "second")
    save_provider_bundle(paths2, _payload())
    paths2.vpn_provider_file.write_text("{broken")
    assert load_provider_bundle(paths2) is None

    paths3 = _paths(tmp_path / "third")
    save_provider_bundle(paths3, _payload())
    paths3.vpn_ca_file.write_text(CA_PEM.replace("MRUFQIFJv", "MRUFQIFJx"))
    assert load_provider_bundle(paths3) is None


@pytest.mark.parametrize("extra", [
    "script-security 2\nup /bin/true\n",
    "plugin /nonexistent/plugin.so\n",
    "setenv UNSAFE yes\n",
    "remote 8.8.8.8 1194\n",
])
def test_cached_config_and_worker_reject_added_or_overriding_directives(tmp_path, extra):
    from ntd_ip_rotator.vpn_worker import WorkerError, _validate_config

    paths = _paths(tmp_path)
    save_provider_bundle(paths, _payload())
    with paths.vpn_config_file.open("a") as handle:
        handle.write(extra)
    assert load_provider_bundle(paths) is None
    with pytest.raises(WorkerError):
        _validate_config(paths.vpn_config_file)


def test_openvpn_accepts_quoted_config_paths_without_connecting(tmp_path):
    import shutil
    import subprocess

    binary = shutil.which("openvpn") or "/usr/sbin/openvpn"
    if not Path(binary).is_file():
        pytest.skip("OpenVPN unavailable")
    directory = tmp_path / 'a space "quoted"'
    directory.mkdir()
    config = directory / "client.ovpn"
    config.write_text(build_openvpn_config(
        {}, directory / "ca.crt", directory / "client.pem",
    ))
    result = subprocess.run(
        [binary, "--config", str(config), "--show-ciphers"],
        capture_output=True, text=True, timeout=5,
    )
    assert result.returncode == 0, result.stderr


def test_save_provider_bundle_rejects_unsafe_payload_and_keeps_previous(tmp_path):
    paths = _paths(tmp_path)
    save_provider_bundle(paths, _payload())
    before = {p: p.read_bytes() for p in (
        paths.vpn_ca_file, paths.vpn_credential_file,
        paths.vpn_config_file, paths.vpn_provider_file,
    )}
    bad = _payload()
    bad["openvpn_options"] = {"up": "/bin/sh"}
    with pytest.raises(VpnProviderError):
        save_provider_bundle(paths, bad)
    bad = _payload()
    bad["ca_pem"] = "not a cert"
    with pytest.raises(VpnProviderError):
        save_provider_bundle(paths, bad)
    bad = _payload()
    bad["credential_pem"] = "no key here"
    with pytest.raises(VpnProviderError):
        save_provider_bundle(paths, bad)
    for path, data in before.items():
        assert path.read_bytes() == data


def test_ensure_provider_config_fetches_through_given_session_in_order(tmp_path):
    paths = _paths(tmp_path)
    session = FakeSession([
        FakeResponse(text=CA_PEM),
        FakeResponse(text=json.dumps(_metadata()), json_data=_metadata()),
        FakeResponse(text=CRED_PEM),
    ])
    bundle = ensure_provider_config(paths, session, timeout=(3, 7))
    assert bundle.provider_name == "RiseupVPN"
    assert [call["url"] for call in session.calls] == [
        PROVIDER_CA_URL,
        PROVIDER_API_BASE + "/3/config/eip-service.json",
        PROVIDER_API_BASE + "/3/cert",
    ]
    assert all(call["timeout"] == (3, 7) for call in session.calls)
    # The CA request cannot use the not-yet-validated CA; the other two pin it.
    assert session.calls[0]["verify"] is True
    for call in session.calls[1:]:
        assert call["verify_text"] == CA_PEM
    assert load_provider_bundle(paths) is not None
    # The staged CA used for TLS validation is cleaned up.
    assert sorted(p.name for p in paths.vpn_dir.iterdir()) == sorted([
        paths.vpn_ca_file.name,
        paths.vpn_credential_file.name,
        paths.vpn_provider_file.name,
        paths.vpn_config_file.name,
    ])


def test_ensure_provider_config_accepts_json_wrapped_credential(tmp_path):
    paths = _paths(tmp_path)
    session = FakeSession([
        FakeResponse(text=CA_PEM),
        FakeResponse(text=json.dumps(_metadata()), json_data=_metadata()),
        FakeResponse(
            text=json.dumps(CRED_PEM),
            json_data=CRED_PEM,
            headers={"content-type": "application/json; charset=utf-8"},
        ),
    ])
    bundle = ensure_provider_config(paths, session)
    assert bundle.gateways
    assert "BEGIN PRIVATE KEY" in paths.vpn_credential_file.read_text()


def test_ensure_provider_config_failure_keeps_previous_bundle_and_never_falls_back(tmp_path):
    paths = _paths(tmp_path)
    save_provider_bundle(paths, _payload())
    before = {p: p.read_bytes() for p in (
        paths.vpn_ca_file, paths.vpn_credential_file,
        paths.vpn_config_file, paths.vpn_provider_file,
    )}
    session = FakeSession([
        FakeResponse(text=CA_PEM),
        FakeResponse(text=json.dumps(_metadata()), json_data=_metadata()),
        requests.ConnectionError("offline"),
    ])
    with pytest.raises(VpnProviderError):
        ensure_provider_config(paths, session)
    assert len(session.calls) == 3
    for path, data in before.items():
        assert path.read_bytes() == data
    assert sorted(p.name for p in paths.vpn_dir.iterdir()) == sorted(p.name for p in before)

    bad_pin_session = FakeSession([FakeResponse(text=CA_PEM.replace("MRUFQIFJv", "MRUFQIFJx"))])
    with pytest.raises(VpnProviderError):
        ensure_provider_config(_paths(tmp_path / "new"), bad_pin_session)
    assert len(bad_pin_session.calls) == 1

    err_session = FakeSession([
        FakeResponse(text=CA_PEM),
        FakeResponse(status_code=500, text="server error"),
    ])
    with pytest.raises(VpnProviderError):
        ensure_provider_config(_paths(tmp_path / "new2"), err_session)
