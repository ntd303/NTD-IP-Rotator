"""RiseupVPN provider bootstrap: pinned CA, gateway metadata and an anonymous
client credential obtained only through the caller's Tor-backed session.

Nothing here opens a network connection on its own. The caller supplies the
session (configured to use app-owned Tor), and all private files are written
with mode 0600 inside 0700 application-owned directories.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import re
import ssl
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import requests

from .paths import AppPaths

PROVIDER_NAME = "RiseupVPN"
PROVIDER_API_BASE = "https://api.black.riseup.net:4430"
PROVIDER_CA_URL = "https://black.riseup.net/ca.crt"
PROVIDER_METADATA_URL = PROVIDER_API_BASE + "/3/config/eip-service.json"
PROVIDER_CERT_URL = PROVIDER_API_BASE + "/3/cert"
PROVIDER_CA_SHA256 = (
    "825fe0695d0134e7b7c80dd624cf33780d8e5e7fbd782ca0c8a87e24e108b468"
)
PROVIDER_RELAY_PORT = 16999

_HOST_RE = re.compile(
    r"(?=.{1,253}\Z)"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
)
_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----\s*[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----"
)
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN ((?:RSA |EC )?PRIVATE KEY)-----\s*"
    r"([A-Za-z0-9+/=\s]+?)\s*-----END \1-----",
    re.S,
)
_CERT_BLOCK_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END CERTIFICATE-----",
    re.S,
)

# Provider metadata options that are safe to forward to our generated config.
# Everything else (up/down/script/plugin/route/setenv/remote/...) is rejected.
_STRING_OPTION_PATTERNS: dict[str, str] = {
    "auth": r"[A-Za-z0-9-]{1,40}",
    "cipher": r"[A-Za-z0-9-]{1,64}",
    "data-ciphers": r"[A-Za-z0-9:_.-]{1,200}",
    "keepalive": r"[0-9]{1,5} [0-9]{1,5}",
    "key-direction": r"[01]",
    "tls-cipher": r"[A-Za-z0-9_.:-]{1,240}",
    "tls-version-min": r"[0-9]\.[0-9](?:\.[0-9])?",
}
_BOOL_OPTIONS = {"float", "nobind", "persist-key"}
_NUMERIC_OPTIONS: dict[str, tuple[int, int]] = {
    "verb": (0, 4),
    "rcvbuf": (0, 2**31 - 1),
    "sndbuf": (0, 2**31 - 1),
}
_ALLOWED_OPTION_NAMES = (
    set(_STRING_OPTION_PATTERNS) | _BOOL_OPTIONS | set(_NUMERIC_OPTIONS) | {"dev"}
)


class VpnProviderError(RuntimeError):
    """Provider metadata, credential or configuration could not be trusted."""


@dataclass(frozen=True)
class ProviderGateway:
    host: str
    ip_address: str
    location: str

    @property
    def label(self) -> str:
        return f"{self.location} ({self.host})"


@dataclass(frozen=True)
class ProviderBundle:
    gateways: tuple[ProviderGateway, ...]
    openvpn_options: dict[str, Any]
    ca_file: Path
    credential_file: Path
    config_file: Path
    provider_name: str = PROVIDER_NAME


def _has_control(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _validate_gateway_fields(raw: Any) -> ProviderGateway:
    if not isinstance(raw, dict):
        raise VpnProviderError("Gateway entry is not an object.")
    host = raw.get("host")
    ip_address = raw.get("ip_address")
    location = raw.get("location")
    if not isinstance(host, str) or not _HOST_RE.fullmatch(host):
        raise VpnProviderError("Gateway hostname is invalid.")
    if not isinstance(ip_address, str):
        raise VpnProviderError("Gateway address is invalid.")
    try:
        addr = ipaddress.ip_address(ip_address.strip())
    except ValueError as exc:
        raise VpnProviderError("Gateway address is invalid.") from exc
    if addr.version != 4 or not addr.is_global or addr.is_multicast:
        raise VpnProviderError("Gateway address must be a global public IPv4 address.")
    if (
        not isinstance(location, str)
        or not location.strip()
        or len(location.strip()) > 120
        or _has_control(location)
    ):
        raise VpnProviderError("Gateway location is invalid.")
    return ProviderGateway(
        host=host, ip_address=str(addr), location=location.strip()
    )


def _supports_udp_openvpn_1194(raw: dict[str, Any]) -> bool:
    capabilities = raw.get("capabilities")
    if not isinstance(capabilities, dict):
        return False
    transports = capabilities.get("transport")
    if not isinstance(transports, list):
        return False
    for transport in transports:
        if not isinstance(transport, dict):
            continue
        if transport.get("type") != "openvpn":
            continue
        protocols = transport.get("protocols")
        ports = transport.get("ports")
        if not isinstance(protocols, list) or not isinstance(ports, list):
            continue
        if "udp" not in protocols:
            continue
        for port in ports:
            if isinstance(port, bool):
                continue
            if isinstance(port, int) and port == 1194:
                return True
            if isinstance(port, str) and port.strip() == "1194":
                return True
    return False


def _clean_options(raw: Any) -> dict[str, Any]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise VpnProviderError("OpenVPN options must be an object.")
    cleaned: dict[str, Any] = {}
    for name, value in raw.items():
        if not isinstance(name, str) or name not in _ALLOWED_OPTION_NAMES:
            raise VpnProviderError("Unsupported OpenVPN provider option.")
        if isinstance(value, str) and any(ch in value for ch in "\r\n\0"):
            raise VpnProviderError("OpenVPN provider option contains control characters.")
        if name == "dev":
            if value != "tun":
                raise VpnProviderError("Provider device must be tap-free 'tun'.")
            continue
        if name == "float":
            if isinstance(value, bool) or value == "":
                cleaned[name] = value
                continue
            raise VpnProviderError("Invalid value for OpenVPN option 'float'.")
        if name in _BOOL_OPTIONS:
            if not isinstance(value, bool):
                raise VpnProviderError(f"Option '{name}' must be a boolean.")
            cleaned[name] = value
            continue
        if name in _NUMERIC_OPTIONS:
            low, high = _NUMERIC_OPTIONS[name]
            if isinstance(value, bool):
                raise VpnProviderError(f"Option '{name}' must be numeric.")
            if isinstance(value, int):
                number = value
            elif isinstance(value, str) and re.fullmatch(r"[0-9]{1,10}", value):
                number = int(value)
            else:
                raise VpnProviderError(f"Option '{name}' must be numeric.")
            if number < low or number > high:
                raise VpnProviderError(f"Option '{name}' is out of range.")
            cleaned[name] = value
            continue
        pattern = _STRING_OPTION_PATTERNS[name]
        if not isinstance(value, str) or not re.fullmatch(pattern, value):
            raise VpnProviderError(f"Invalid value for OpenVPN option '{name}'.")
        cleaned[name] = value
    return cleaned


def parse_metadata(payload: Any) -> tuple[list[ProviderGateway], dict[str, Any]]:
    """Validate provider metadata and return usable gateways plus safe options."""
    if not isinstance(payload, dict):
        raise VpnProviderError("Provider metadata is not an object.")
    raw_gateways = payload.get("gateways")
    if not isinstance(raw_gateways, list) or not raw_gateways:
        raise VpnProviderError("Provider metadata has no gateways.")
    gateways: list[ProviderGateway] = []
    seen_hosts: set[str] = set()
    for raw in raw_gateways:
        gateway = _validate_gateway_fields(raw)
        if not _supports_udp_openvpn_1194(raw):
            raise VpnProviderError(
                "Gateway does not advertise UDP OpenVPN on port 1194."
            )
        if gateway.host in seen_hosts:
            continue
        seen_hosts.add(gateway.host)
        gateways.append(gateway)
    if not gateways:
        raise VpnProviderError("Provider metadata has no usable gateways.")
    options = _clean_options(payload.get("openvpn_configuration"))
    return gateways, options


def validate_ca_pem(pem: str) -> str:
    """Validate the pinned RiseupVPN CA certificate and return normalized PEM."""
    if not isinstance(pem, str) or "\0" in pem:
        raise VpnProviderError("Provider CA certificate is invalid.")
    stripped = pem.strip()
    if not _CERT_RE.fullmatch(stripped):
        raise VpnProviderError("Provider CA certificate is not a single PEM certificate.")
    try:
        der = ssl.PEM_cert_to_DER_cert(stripped)
    except ValueError as exc:
        raise VpnProviderError("Provider CA certificate could not be decoded.") from exc
    if not der or hashlib.sha256(der).hexdigest() != PROVIDER_CA_SHA256:
        raise VpnProviderError("Provider CA certificate does not match the pinned fingerprint.")
    return stripped + "\n"


def parse_anonymous_credential(text: str) -> str:
    """Extract a combined private-key + certificate PEM from provider output."""
    if not isinstance(text, str) or "\0" in text:
        raise VpnProviderError("Provider credential is invalid.")
    keys = list(_PRIVATE_KEY_RE.finditer(text))
    certs = list(_CERT_BLOCK_RE.finditer(text))
    if len(keys) != 1 or len(certs) != 1:
        raise VpnProviderError("Provider credential must contain one key and one certificate.")
    key_match = keys[0]
    cert_match = certs[0]
    key_body = re.sub(r"\s+", "", key_match.group(2))
    cert_body = re.sub(r"\s+", "", cert_match.group(1))
    for body in (key_body, cert_body):
        if not body:
            raise VpnProviderError("Provider credential PEM block is empty.")
        try:
            decoded = base64.b64decode(body, validate=True)
        except Exception as exc:
            raise VpnProviderError("Provider credential PEM block is invalid.") from exc
        if not decoded:
            raise VpnProviderError("Provider credential PEM block is empty.")
    key_pem = key_match.group(0).strip()
    cert_pem = cert_match.group(0).strip()
    combined = key_pem + "\n" + cert_pem + "\n"
    try:
        # Use the established SSL parser to validate DER and the key/cert pair.
        # NamedTemporaryFile is mode 0600 and always removed, even on failure.
        with tempfile.NamedTemporaryFile(mode="w+", encoding="utf-8",
                                         prefix="ntd-vpn-credential-") as handle:
            handle.write(combined)
            handle.flush()
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.load_cert_chain(handle.name, password="")
    except (OSError, ValueError) as exc:
        raise VpnProviderError(
            "Provider credential does not contain a valid matching certificate and private key."
        ) from exc
    return combined


def _validate_config_path(path: Any) -> str:
    text = str(path)
    if not text or any(ch in text for ch in "\r\n\0"):
        raise VpnProviderError("OpenVPN file path is invalid.")
    if any(ch.isspace() or ch in '"\\#;' for ch in text):
        return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return text


def build_openvpn_config(
    options: dict[str, Any],
    ca_path: Path | str,
    credential_path: Path | str,
    relay_port: int = PROVIDER_RELAY_PORT,
) -> str:
    """Build the fixed client config pointing OpenVPN at the loopback relay."""
    if isinstance(relay_port, bool) or not isinstance(relay_port, int):
        raise VpnProviderError("Relay port must be an integer.")
    if relay_port < 1 or relay_port > 65535:
        raise VpnProviderError("Relay port is out of range.")
    cleaned = _clean_options(options)
    ca_text = _validate_config_path(ca_path)
    cred_text = _validate_config_path(credential_path)
    lines = [
        "client",
        "dev ntdvpn0",
        "proto udp4",
        f"remote 127.0.0.1 {relay_port}",
        "remote-cert-tls server",
        "resolv-retry 2",
        "connect-retry 2 5",
        "connect-timeout 10",
        "script-security 1",
        "allow-compression no",
        f"ca {ca_text}",
        f"cert {cred_text}",
        f"key {cred_text}",
    ]
    for name in sorted(cleaned):
        value = cleaned[name]
        if value is False:
            continue
        if value is True or value == "":
            lines.append(name)
        else:
            lines.append(f"{name} {value}")
    if "verb" not in cleaned:
        lines.append("verb 3")
    return "\n".join(lines) + "\n"


def _ensure_private_dir(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(directory, 0o700)
    except OSError:
        pass


def _stage_private(path: Path, text: str) -> Path:
    _ensure_private_dir(path.parent)
    fd, temp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    temp_path = Path(temp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        temp_path.unlink(missing_ok=True)
        raise
    return temp_path


def save_provider_bundle(paths: AppPaths, payload: dict[str, Any]) -> ProviderBundle:
    """Validate and atomically save provider files, all private to the user."""
    if not isinstance(payload, dict):
        raise VpnProviderError("Provider payload is invalid.")
    raw_gateways = payload.get("gateways")
    if not isinstance(raw_gateways, (list, tuple)) or not raw_gateways:
        raise VpnProviderError("Provider payload has no gateways.")
    gateways: list[ProviderGateway] = []
    seen: set[str] = set()
    for item in raw_gateways:
        if isinstance(item, ProviderGateway):
            gateway = _validate_gateway_fields({
                "host": item.host,
                "ip_address": item.ip_address,
                "location": item.location,
            })
        elif isinstance(item, dict):
            gateway = _validate_gateway_fields(item)
        else:
            raise VpnProviderError("Provider gateway entry is invalid.")
        if gateway.host not in seen:
            seen.add(gateway.host)
            gateways.append(gateway)
    options = _clean_options(payload.get("openvpn_options"))
    ca_pem = validate_ca_pem(payload.get("ca_pem", ""))
    credential_pem = parse_anonymous_credential(payload.get("credential_pem", ""))
    config_text = build_openvpn_config(
        options,
        paths.vpn_ca_file,
        paths.vpn_credential_file,
        PROVIDER_RELAY_PORT,
    )
    provider_text = json.dumps(
        {
            "schema": 1,
            "provider": PROVIDER_NAME,
            "gateways": [
                {
                    "host": g.host,
                    "ip_address": g.ip_address,
                    "location": g.location,
                }
                for g in gateways
            ],
            "openvpn_options": options,
        },
        ensure_ascii=False,
        indent=2,
        sort_keys=True,
    ) + "\n"

    files = (
        (paths.vpn_ca_file, ca_pem),
        (paths.vpn_credential_file, credential_pem),
        (paths.vpn_config_file, config_text),
        (paths.vpn_provider_file, provider_text),
    )
    staged: list[tuple[Path, Path]] = []
    try:
        for path, text in files:
            staged.append((path, _stage_private(path, text)))
        for path, temp_path in staged:
            os.replace(temp_path, path)
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
        staged.clear()
    except VpnProviderError:
        raise
    except OSError as exc:
        raise VpnProviderError("Could not save provider files.") from exc
    finally:
        for _path, temp_path in staged:
            temp_path.unlink(missing_ok=True)

    return ProviderBundle(
        gateways=tuple(gateways),
        openvpn_options=options,
        ca_file=paths.vpn_ca_file,
        credential_file=paths.vpn_credential_file,
        config_file=paths.vpn_config_file,
        provider_name=PROVIDER_NAME,
    )


def load_provider_bundle(paths: AppPaths) -> ProviderBundle | None:
    """Load a previously saved bundle, returning None if missing or invalid."""
    try:
        if not all(
            path.is_file()
            for path in (
                paths.vpn_ca_file,
                paths.vpn_credential_file,
                paths.vpn_config_file,
                paths.vpn_provider_file,
            )
        ):
            return None
        stored = json.loads(paths.vpn_provider_file.read_text(encoding="utf-8"))
        if not isinstance(stored, dict):
            return None
        provider_name = stored.get("provider")
        if not isinstance(provider_name, str) or not provider_name.strip():
            return None
        raw_gateways = stored.get("gateways")
        if not isinstance(raw_gateways, list) or not raw_gateways:
            return None
        gateways: list[ProviderGateway] = []
        seen: set[str] = set()
        for item in raw_gateways:
            gateway = _validate_gateway_fields(item)
            if gateway.host not in seen:
                seen.add(gateway.host)
                gateways.append(gateway)
        options = _clean_options(stored.get("openvpn_options"))
        validate_ca_pem(paths.vpn_ca_file.read_text(encoding="utf-8"))
        parse_anonymous_credential(
            paths.vpn_credential_file.read_text(encoding="utf-8")
        )
        config_text = paths.vpn_config_file.read_text(encoding="utf-8")
        expected = build_openvpn_config(
            options, paths.vpn_ca_file, paths.vpn_credential_file
        )
        if config_text != expected:
            return None
        return ProviderBundle(
            gateways=tuple(gateways),
            openvpn_options=options,
            ca_file=paths.vpn_ca_file,
            credential_file=paths.vpn_credential_file,
            config_file=paths.vpn_config_file,
            provider_name=provider_name.strip(),
        )
    except (OSError, ValueError, TypeError, VpnProviderError):
        return None


def provider_summary(paths: AppPaths) -> dict[str, Any]:
    """Non-secret provider summary suitable for diagnostics and UI."""
    bundle = load_provider_bundle(paths)
    if bundle is None:
        return {
            "configured": False,
            "provider": PROVIDER_NAME,
            "gateway_count": 0,
            "gateways": [],
        }
    return {
        "configured": True,
        "provider": bundle.provider_name,
        "gateway_count": len(bundle.gateways),
        "gateways": [
            {"host": g.host, "location": g.location} for g in bundle.gateways
        ],
    }


def _request(session: Any, url: str, timeout: Any, verify: Any) -> Any:
    try:
        response = session.get(url, timeout=timeout, verify=verify)
    except requests.RequestException as exc:
        raise VpnProviderError(f"Provider request failed: {url}") from exc
    except (OSError, ValueError) as exc:
        raise VpnProviderError(f"Provider request failed: {url}") from exc
    status = getattr(response, "status_code", 200)
    if not isinstance(status, int) or status < 200 or status >= 300:
        raise VpnProviderError(f"Provider returned HTTP {status} for {url}.")
    return response


def _response_text(response: Any) -> str:
    text = getattr(response, "text", None)
    if not isinstance(text, str):
        raise VpnProviderError("Provider returned an unreadable response.")
    return text


def _credential_text(response: Any) -> str:
    headers = getattr(response, "headers", None)
    content_type = ""
    if hasattr(headers, "get"):
        content_type = headers.get("content-type", "")
    if isinstance(content_type, str) and content_type.lower().startswith("application/json"):
        try:
            data = response.json()
        except (AttributeError, ValueError):
            data = None
        if isinstance(data, str):
            return data
    return _response_text(response)


def ensure_provider_config(
    paths: AppPaths,
    session: Any,
    *,
    timeout: tuple[float, float] = (15, 25),
) -> ProviderBundle:
    """Fetch CA, metadata and credential through ``session`` and save privately.

    ``session`` must already be configured to route through app-owned Tor.
    Any failure raises VpnProviderError and leaves an existing bundle untouched.
    """
    _ensure_private_dir(paths.vpn_dir)
    ca_response = _request(session, PROVIDER_CA_URL, timeout, True)
    ca_pem = validate_ca_pem(_response_text(ca_response))

    staged_ca = _stage_private(paths.vpn_dir / ".provider-ca.verify.tmp", ca_pem)
    try:
        verify_path = str(staged_ca)
        metadata_response = _request(
            session, PROVIDER_METADATA_URL, timeout, verify_path
        )
        try:
            metadata = metadata_response.json()
        except (AttributeError, ValueError) as exc:
            try:
                metadata = json.loads(_response_text(metadata_response))
            except (TypeError, ValueError) as nested:
                raise VpnProviderError("Provider metadata is not valid JSON.") from nested
        gateways, options = parse_metadata(metadata)

        cert_response = _request(session, PROVIDER_CERT_URL, timeout, verify_path)
        credential_pem = parse_anonymous_credential(_credential_text(cert_response))
    finally:
        staged_ca.unlink(missing_ok=True)

    return save_provider_bundle(
        paths,
        {
            "gateways": gateways,
            "openvpn_options": options,
            "ca_pem": ca_pem,
            "credential_pem": credential_pem,
        },
    )
