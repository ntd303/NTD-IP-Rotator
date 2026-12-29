# NTD IP Rotator v1.1.0

Optional RiseupVPN networking for the existing GTK4/Libadwaita app. **Tor remains
the default.** This is not a system-wide VPN or Tor Browser.

## Added

- Explicit opt-in RiseupVPN selection in Settings, available only while stopped.
- Pinned provider bootstrap through app-owned Tor; private anonymous credential.
- OpenVPN and sandboxed, non-root Chrome in a fail-closed network namespace,
  without host route/DNS/firewall changes or automatic Tor/direct fallback.
- Gateway switching that counts a change only after verifying a different exit.
- Backend-aware Chrome/leak checks, diagnostics, history and provider disclosure.
- Debian dependencies for OpenVPN, iproute2 and util-linux.
- Review-driven checks for current tunnel/relay health, stale asynchronous
  results, prompt cancellation, canonical cached configs, valid certificate/key
  pairs and verified new browser launches; quoted XDG paths.
- Tor runtime verification requires the behaviorally effective WebRTC policy
  flag; ordinary Tor launch flags remain unchanged.

## Verified locally

Actual app modules connected through Amsterdam, switched to Paris with a
different public exit, completed Chrome leak checks on both and verified browser
namespace/flags. Killing the app-owned OpenVPN blocked direct TCP, cleared the
exit and entered error without Tor fallback. Host routes/DNS stayed unchanged.
See [scoped evidence and limitations](docs/NETWORK-COMPARISON-2026-12-29.md).

## Important limits

**RiseupVPN carries the traffic and sees your connecting IP. It is not Tor and
provides no onion routing.** Fingerprinting, accounts and camera content can
still identify a user.

**VPN gateway rotation closes the VPN browser and interrupts active calls and
downloads.** Use a long interval and rotate between calls. Seamless IP changes,
sustained stability and live OmeTV/camera/microphone quality are unverified.
The short synthetic media test is not a live video-call guarantee.

Expired credentials, unavailable gateways, disabled user namespaces or missing
tunnel support may prevent connection; the app reports failure, not fallback.
Leak checks are limited point-in-time measurements, not exhaustive audits.

## Install

```sh
sha256sum --check SHA256SUMS
sudo apt install ./ntd-ip-rotator_1.1.0_all.deb
ntd-ip-rotator
```

Select **Settings → Rotation → Protection backend → RiseupVPN** only after
reading the disclosure. The default Tor path and its restrictions are retained.
