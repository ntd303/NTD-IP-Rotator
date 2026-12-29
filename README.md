# NTD IP Rotator

A native, user-local Linux desktop app for Tor exit-IP rotation and a separate Chrome/Chromium session, with an optional **RiseupVPN** backend. Python 3, GTK4 and Libadwaita; no Electron, VPN subscription or paid API.

**This is not a system VPN or Tor Browser.** Tor is the default; only traffic explicitly using its SOCKS proxy goes through Tor. Optional RiseupVPN carries the isolated browser's traffic instead. Other applications and normal Chrome are unchanged. Fingerprinting, sign-ins and browsing habits can still identify you.

## Install

### Debian package (Kali Rolling / recent Debian-compatible desktops)

Build or obtain `ntd-ip-rotator_1.1.0_all.deb` and install with APT so its declared GTK,
Tor, OpenVPN, namespace-tooling and Python dependencies are resolved:

```sh
sudo apt install ./ntd-ip-rotator_1.1.0_all.deb
ntd-ip-rotator
```

The package contains the application, icon and GNOME launcher. It uses the
distribution's dependencies rather than embedding machine-specific virtual
environments or downloading code at launch. Its browser dependency is satisfied
by an installed Google Chrome or by Chromium; APT installs Chromium if neither
is available.

Remove the Debian package with `sudo apt remove ntd-ip-rotator`. It does not
remove user settings/history or modify system Tor configuration. If a
distribution-managed Tor already occupies ports 9050/9051, resolve that conflict
with your administrator; the app never disables another service automatically.

### User-local source installation

On Kali Linux Rolling, the system prerequisites are Python 3.11+, `python3-gi`, `python3-gi-cairo`, `python3-cairo`, GTK4, Libadwaita **1.7+**, `python3-venv` and Tor. An administrator can install distribution packages if they are missing:

```sh
sudo apt install python3-gi python3-gi-cairo python3-cairo gir1.2-gtk-4.0 gir1.2-adw-1 python3-venv tor
```

For the optional VPN backend, also install `openvpn` (2.6+), `iproute2` and
`util-linux`. Unprivileged user, network and mount namespaces and `/dev/net/tun`
must be available; the app reports an error instead of requesting elevated
host networking permissions or falling back to direct traffic.

Run the installer **without sudo**:

```sh
cd ~/ntd-ip-rotator
bash install.sh
```

It creates `~/.local/opt/ntd-ip-rotator`, a private virtual environment using system GTK packages, `~/.local/bin/ntd-ip-rotator`, an app icon, and a GNOME app-menu launcher. Only missing Python dependencies are downloaded. For an offline install when all dependencies are already available, use `bash install.sh --no-deps`. Reinstalling keeps a timestamped backup of the previous app copy.

Google Chrome or Chromium must already be installed. The app detects it automatically.

## Use

1. Open **NTD IP Rotator** from GNOME Applications.
2. Choose **10s, 30s (default), 1m, 2m, 5m**, or a custom interval from 10 seconds to 24 hours.
3. Press **Start Protection** and wait for Tor bootstrap and exit verification.
4. Press **Launch Chrome** to open the dedicated Tor-proxied profile.
5. Use **Change IP Now**, **Run Leak Check**, **Diagnostics**, **History**, or **Logs** as needed.

Closing the app window keeps rotation running while protection is active, unless disabled in Settings. Reopen the app from the menu; **Quit** stops Tor. **Stop Protection** stops Tor but does not close Chrome. Chrome then loses proxy connectivity rather than falling back to direct browsing.

Keyboard: `Ctrl+1/2/3` switches pages, `Ctrl+R` requests rotation, `Ctrl+L` launches Chrome, `Ctrl+,` opens Settings, `Ctrl+Q` quits.

### Optional RiseupVPN

1. **Stop Protection**, then open **Settings → Rotation → Protection backend**.
2. Read the provider disclosure and explicitly select **RiseupVPN**. Tor remains
   the default for new installations. Changing backend is refused while active.
3. Choose an interval appropriate for your session, then start protection. First
   setup fetches pinned provider configuration and an anonymous client credential
   through app-owned Tor; the VPN itself does **not** route through Tor.
4. Launch the isolated Chrome session and run its leak check. The app verifies
   its public exit from inside the VPN namespace, not from the host.

**RiseupVPN carries the traffic and sees your connecting IP. It is not Tor and
provides no onion routing.** The browser can use UDP/WebRTC inside the tunnel;
that does not establish anonymity, site access or live video quality.

**Switching VPN gateway or stopping protection closes the VPN browser and
interrupts calls/downloads.** Changing a public IP cannot preserve an existing
network connection unchanged. A short interval is unsuitable during a call;
choose a long interval and finish the call before rotating. Seamless IP changes,
long-duration stability and live OmeTV/camera/microphone quality are not verified.
No website restriction or ban bypass is provided.

VPN failures stop protection with an error: there is **no automatic fallback**
to Tor or direct host routing. To change back, stop protection and select Tor.

## What rotation means

- Tor's `NEWNYM` request is rate-limited. A request is **not a guarantee of a different IP**.
- Identity requests and verified IP changes have separate counters. History records unchanged exits too.
- The interval schedules the next request **after verification completes**. Network delays and rate limits can make actual changes slower.
- Tor chooses circuits per connection. Chrome and the app may show different, valid Tor exits.
- Existing Chrome sockets may stay on an older circuit after rotation. A new tab or reload may still reuse a connection; fully restarting the isolated Chrome session is the clearest way to discard old connections.
- IP/location services can fail or rate-limit Tor exits. Country lookup now uses Tor's offline GeoIP database first; city accuracy is not guaranteed.
- A leak check probes a temporary headless browser's Tor exit, WebRTC behavior, DNS-related launch policies and observable UDP DNS sockets. It is a **point-in-time diagnostic, not proof of anonymity or a complete packet-capture audit**. Local socket visibility may be restricted.
- Settings/history/logs are stored locally and may contain IP addresses.
- With RiseupVPN selected, rotation switches provider gateways and verifies a
  genuinely different exit before counting a successful change. An unchanged
  exit retries other gateways a bounded number of times, then reports unchanged.
  It never uses Tor's NEWNYM cooldown. Counters/history include both backends.

## Isolation and storage

The app owns a separate user-mode Tor process. SOCKS listens only on `127.0.0.1:9050`; control listens only on `127.0.0.1:9051`, with cookie authentication. Configuration is backed up before app-owned torrc changes. **`/etc/tor/torrc`, system proxy settings and your normal Chrome profile are never edited by the app.**

Chrome uses a separate profile, SOCKS5 with remote DNS, no direct proxy fallback, disabled QUIC/background networking, and restricted non-proxied WebRTC UDP. Browser flags are mitigations, not a firewall or Tor Browser's anti-fingerprinting protections.

In VPN mode, OpenVPN and Chrome run inside an isolated user/network/mount
namespace containing only loopback and `ntdvpn0`. A host-side Unix-socket relay
carries encrypted OpenVPN UDP to the selected Riseup gateway. The namespace
uses VPN DNS and has no host-network interface or direct fallback route. Chrome
runs non-root with its sandbox enabled, without Tor proxy flags. Host routes,
DNS and firewall rules are never changed.

Default paths (standard `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_CACHE_HOME` overrides are honored):

| Item | Path |
|---|---|
| Settings and torrc | `~/.config/ntd-ip-rotator/` |
| State, history, backups and Tor data | `~/.local/share/ntd-ip-rotator/` |
| Isolated Chrome profile | `~/.local/share/ntd-ip-rotator/chrome-profile/` |
| Logs | `~/.local/share/ntd-ip-rotator/logs/` |
| Temporary leak-check profiles | `~/.cache/ntd-ip-rotator/leak-profiles/` |
| Private VPN provider configuration/credential | `~/.config/ntd-ip-rotator/vpn/` |
| VPN worker sockets/logs | `~/.local/share/ntd-ip-rotator/vpn-run/` |

Provider files use mode `0600`, inside `0700` directories. Do not share the
credential or browser profile. Credentials and runtime data are not packaged.

If ports 9050/9051 are occupied by another Tor service, the app reports a conflict. It will not stop another service or silently change system settings. Use **Diagnostics**, check **Logs**, then retry once the conflict is resolved.

## Uninstall

Quit the app and close its isolated Chrome window first:

```sh
bash ~/ntd-ip-rotator/uninstall.sh
# Or, if the source directory is no longer present:
bash ~/.local/opt/ntd-ip-rotator/uninstall.sh
```

This removes the installed app, launcher and icon but keeps runtime data. To explicitly remove this app's settings, history, logs, Tor data, isolated browser profile and cache:

```sh
bash ~/ntd-ip-rotator/uninstall.sh --purge
```

Source files, previous installation backups, system Tor files, unrelated application data and the normal Chrome profile are preserved. Modified/unowned launcher files and symlinked purge targets are protected.

## Development

```sh
python3 -m ntd_ip_rotator --version
python3 -m ntd_ip_rotator
python3 -m pytest -o addopts='' -q
python3 scripts/build_deb.py
```

The tests cover Tor/VPN lifecycle and fail-closed behavior, provider pinning,
Chrome policies, namespace relay/RPC, rotation/state/persistence, presentation,
GTK regressions and sandboxed install/uninstall. GTK and real-namespace tests
skip where the host lacks the relevant support. Unit/package tests do not need
a live Tor or VPN connection; live evidence is reported separately.
Provider tests use the local `openssl` command to generate disposable test
certificates; no real provider key is committed.

Core modules are in `ntd_ip_rotator/`; GTK pages and CSS are in `ntd_ip_rotator/ui/`; deployment helpers are in `scripts/`; the desktop template is in `assets/`.

See [network measurements and video-chat limitations](docs/NETWORK-PERFORMANCE.md).
Tor does not support UDP. The optional VPN path supports UDP inside its tunnel,
not a direct WebRTC bypass. This app does not claim to make OmeTV or other
real-time video-chat services work reliably. See the
[comparison and scoped evidence](docs/NETWORK-COMPARISON-2026-12-29.md) and
[1.1.0 notes](RELEASE-v1.1.0.md).

## License

[MIT](LICENSE).
