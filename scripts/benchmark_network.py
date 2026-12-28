#!/usr/bin/env python3
"""Opt-in paired Tor-only measurements; never makes direct internet requests."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import socket
import statistics
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ntd_ip_rotator.ip_service import IpChecker
from ntd_ip_rotator.paths import AppPaths
from ntd_ip_rotator.tor_manager import TorManager

OLD_ORDER = ("ipwho", "ifconfig", "ipify", "tor-geoip")
OFFLINE_FIRST = ("tor-geoip", "ipwho", "ifconfig", "ipify")


def transfer():
    command = [
        "curl", "--silent", "--show-error",
        "--proxy", "socks5h://127.0.0.1:9050", "--noproxy", "",
        "--connect-timeout", "15", "--max-time", "35",
        "--output", "/dev/null", "--write-out", "%{json}",
        "--max-filesize", "131072",
        "https://httpbingo.org/bytes/65536",
    ]
    result = subprocess.run(command, capture_output=True, text=True, timeout=40)
    try:
        raw = json.loads(result.stdout)
    except ValueError:
        raw = {}
    output = {key: raw.get(key) for key in (
        "http_code", "size_download", "time_connect", "time_appconnect",
        "time_starttransfer", "time_total", "speed_download",
    )}
    output["success"] = (result.returncode == 0 and raw.get("http_code") == 200
                         and raw.get("size_download") == 65536)
    output["endpoint"] = "https://httpbingo.org/bytes/65536"
    output["effective_mbps"] = (
        round(float(raw.get("speed_download", 0)) * 8 / 1e6, 3)
        if output["success"] else None
    )
    # Do not store response bodies, user/exit IPs, cookies, or process paths.
    return output


def udp_associate():
    with socket.create_connection(("127.0.0.1", 9050), timeout=5) as client:
        client.sendall(b"\x05\x01\x00")
        if client.recv(2) != b"\x05\x00":
            raise RuntimeError("Unexpected SOCKS handshake")
        client.sendall(b"\x05\x03\x00\x01\x7f\x00\x00\x01\x00\x00")
        response = client.recv(10)
        return {
            "socks_reply_code": response[1] if len(response) > 1 else None,
            "udp_supported": len(response) > 1 and response[1] == 0,
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--rounds", type=int, default=3, choices=range(1, 6))
    parser.add_argument("--confirm-network", action="store_true", required=True)
    args = parser.parse_args()
    report = {
        "transport": "Tor SOCKS5 with remote DNS; no direct comparison",
        "method": "Paired online-geo-first vs offline-geo-first on the same Tor process; no NEWNYM between samples",
        "rounds": args.rounds,
        "samples": [],
    }
    with tempfile.TemporaryDirectory(prefix="ntd-network-") as temporary:
        root = Path(temporary)
        paths = AppPaths.from_roots(root / "config", root / "data", root / "cache")
        paths.ensure()
        tor = TorManager(paths)
        try:
            began = time.perf_counter()
            tor.start(timeout=100)
            report["bootstrap_seconds"] = round(time.perf_counter() - began, 3)
            report["udp_probe"] = udp_associate()
            report["transfer_before"] = transfer()
            for index in range(args.rounds):
                # Alternate order to reduce warm-up/order bias.
                modes = [("before", OLD_ORDER), ("after", OFFLINE_FIRST)]
                if index % 2:
                    modes.reverse()
                for label, providers in modes:
                    began = time.perf_counter()
                    try:
                        info = IpChecker(geo_providers=providers).fetch()
                        sample = {
                            "mode": label,
                            "round": index + 1,
                            "seconds": round(time.perf_counter() - began, 3),
                            "tor_verified": info.is_tor is True,
                            "has_country": bool(info.country),
                            "success": info.is_tor is True,
                        }
                    except Exception as exc:
                        sample = {"mode": label, "round": index + 1, "success": False,
                                  "seconds": round(time.perf_counter() - began, 3),
                                  "error_type": type(exc).__name__}
                    report["samples"].append(sample)
                    print(json.dumps(sample), flush=True)
            report["transfer_after"] = transfer()
            report["health"] = tor.health().healthy
        finally:
            tor.stop()
    for label in ("before", "after"):
        values = [item["seconds"] for item in report["samples"]
                  if item["mode"] == label and item["success"]]
        report[label] = {
            "successful_samples": len(values),
            "median_exit_verification_seconds": round(statistics.median(values), 3) if values else None,
            "min_seconds": min(values) if values else None,
            "max_seconds": max(values) if values else None,
        }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
