# NTD IP Rotator v1.0.0

Native GTK4/Libadwaita Tor exit rotator for Kali Linux Rolling and compatible
recent Debian-based desktops.

## Included

- App-managed, user-mode Tor with loopback SOCKS5/control ports and cookie authentication.
- Automatic/manual NEWNYM, independent request/change counters and verified exit history.
- An isolated Chrome/Chromium profile with remote DNS, restricted WebRTC UDP and no direct proxy fallback.
- Offline-first country lookup, avoiding an unnecessary online geolocation request.
- Browser flag verification, honest incomplete leak checks, lifecycle-safe health checks,
  temporary-probe shutdown cleanup and safe installer process detection.
- A portable `.deb` with the icon, desktop launcher and declared distribution dependencies.

## Install

Download `ntd-ip-rotator_1.0.0_all.deb` and `SHA256SUMS`, then:

```sh
sha256sum --check SHA256SUMS
sudo apt install ./ntd-ip-rotator_1.0.0_all.deb
ntd-ip-rotator
```

Install Google Chrome or Chromium separately to use the browser-launch feature.
The app never edits system Tor configuration or disables another Tor service.

## Known limits

- **Not a VPN or Tor Browser.** Tor does not support UDP and cannot guarantee
  usable real-time video chat/OmeTV. Direct WebRTC remains blocked.
- The measured exit/location-verification median improved from 3.680s to 1.826s
  in three paired samples; this is **not** a media-bandwidth speedup.
- Network latency, TLS failures, reused exits and site blocking remain possible.
- A leak check is a limited point-in-time observation, not proof of anonymity.
- Existing browser sockets may retain an earlier circuit after rotation.
- Distribution dependencies are resolved by APT; this is not a self-contained
  offline bundle for every Linux release.

See `docs/NETWORK-PERFORMANCE.md` for measurements, methodology and investigated
free VPN alternatives.
