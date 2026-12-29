# Network performance and video-chat compatibility

For the supplied legacy terminal command versus application comparison, see
[the 2026-12-29 investigation](NETWORK-COMPARISON-2026-12-29.md). It separates
measured browser throughput, application overhead and the confirmed WebRTC
proxy-bypass difference. Version 1.1.0 adds an explicit optional VPN path, not
a proven fix for every slowdown or an uninterrupted-call guarantee.

## Finding

**Tor is not a suitable replacement for a low-latency, UDP-capable VPN for video chat.** In default Tor mode, the browser proxy cannot carry ordinary UDP WebRTC media. Direct non-proxied UDP remains blocked. Optional RiseupVPN confines UDP/WebRTC inside an isolated VPN namespace instead of exposing the host network.

Tor's [official SOCKS specification](https://spec.torproject.org/socks-extensions.html#extent-of-support) explicitly excludes `UDP ASSOCIATE`. A real local SOCKS test returned reply **7: command not supported**. No UDP packet was sent directly to an internet server.

Some sites can relay WebRTC over TURN/TCP or TURN/TLS if they provide and correctly configure such servers. The app cannot manufacture that support, guarantee OmeTV compatibility, or make Tor's multi-hop latency disappear. No live camera/microphone session with another person was conducted.

## Measured bottleneck and safe optimization

The previous rotation-verification path queried an online geolocation API after verifying the Tor exit. During the paired test, that API returned HTTP **429** every time. The app waited for the response before using Tor's local GeoIP database.

The default now checks the bundled local country database first. This removes an unnecessary external request from the usual critical path. Online lookup remains available when the local database has no entry; city-level location is not guaranteed. Tor exit verification, remote DNS, rate limits, rotation controls and the UI are unchanged.

Three paired samples used the same Tor process, no intervening NEWNYM, fresh HTTP sessions, and alternating sample order:

| Exit verification plus location | Before | Offline-first |
|---|---:|---:|
| Sample 1 | 3.908 s | 1.698 s |
| Sample 2 | 3.017 s | 1.826 s |
| Sample 3 | 3.680 s | 2.024 s |
| **Median** | **3.680 s** | **1.826 s** |

All six samples confirmed a Tor exit. Median completion time fell by about **50%** in this small experiment. Initial Tor bootstrap took **13.594 s**. Tor's control health check was healthy afterward.

**This improves the app's verification/rotation delay, not the underlying media bandwidth.** It is not evidence that Tor browsing or video chat is twice as fast. Results vary by circuit, congestion, exit policy and destination.

The initial small-transfer endpoint returned HTTP **403** through the tested exit. Its timings measure a blocked response, not valid download throughput; they are excluded from speed claims.

A second circuit successfully downloaded two **64 KiB** responses from `https://httpbingo.org/bytes/65536`:

| Small-transfer observation | Earlier | Later |
|---|---:|---:|
| HTTP status / received bytes | 200 / 65,536 | 200 / 65,536 |
| Time to first byte | 2.060 s | 2.018 s |
| Total time | 2.923 s | 2.843 s |
| Effective rate including setup | 0.179 Mbit/s | 0.184 Mbit/s |

These tiny transfers include connection/TLS overhead and do **not** establish sustained bandwidth or a meaningful throughput improvement. On this second run, one Tor-verification request also failed with a TLS EOF; a subsequent request succeeded in 5.327 s. This variability remains unresolved and is consistent with why real-time media cannot be promised. No direct-connection baseline was used.

## Stability and privacy

- Keep Tor's normal multi-hop path selection and congestion-control defaults. No single-hop circuits, arbitrary “fast exit” lists, public open proxies, DNS bypasses or direct WebRTC exceptions were added.
- Frequent NEWNYM requests create circuit/connection churn. Prefer a longer existing preset, such as **2–5 minutes**, when stability matters. Rotation remains available, and existing sockets do not automatically move to the new exit.
- QUIC remains disabled because it requires UDP. HTTP(S) continues over Tor-compatible TCP.
- A VPN provider or internet access provider may still see the client's connecting address. Neither Tor nor a VPN guarantees anonymity, site acceptance, or protection from account/camera/browser fingerprinting.
- Leak-check timeouts, JavaScript failures and unavailable socket inspection are now reported as **inconclusive**, not as clean results.

## Legitimate free VPN alternatives investigated

Provider pages were checked in December 2026. The following remain candidates,
not installed integrations or locally benchmarked recommendations. They require
separate account/setup decisions; none were created automatically.

| Candidate | Free-plan evidence | Important limits |
|---|---|---|
| [Proton VPN Free](https://protonvpn.com/free-vpn) | Advertises unlimited data, no speed cap and one device. Its [Linux page](https://protonvpn.com/free-vpn/linux) lists a desktop/CLI client, DNS leak protection and a kill switch. | Free server/feature selection is restricted; Kali is not among its explicitly guaranteed distributions. No promise that OmeTV accepts an exit or that the free plan handles every peer/relay configuration. |
| [Windscribe Free](https://windscribe.com/features/use-for-free/) | Advertises Linux support, ten free countries, 2 GB/month without email or 10 GB/month with a confirmed email, plus firewall/leak protection. | Video can consume the data allowance quickly. Account, tunnel setup and site compatibility must be tested separately. |

A full-device UDP-capable VPN tunnel is technically a better fit than Tor SOCKS for real-time media. It must have an enabled kill switch, DNS and IPv6 coverage, and verified fail-closed behavior before relaxing any WebRTC policy. A browser-only proxy/extension is not an equivalent substitute.

### Optional account-free RiseupVPN backend (1.1.0)

RiseupVPN is donation-funded and requires no account. It is an explicit,
default-off alternative in Settings. Provider configuration and an anonymous
client credential are fetched through app-owned Tor with pinned CA validation.
The provider carrying VPN traffic sees the connecting client address; this is
not Tor or onion routing.

The app runs OpenVPN and non-root, sandboxed Chrome inside a namespace with only
loopback and the VPN interface. Host routes/DNS/firewall settings are unchanged.
VPN startup, rotation and health failures never trigger a Tor/direct fallback.
App-module live checks verified two different gateway exits, complete Chrome
leak checks on each, and blocked direct TCP after OpenVPN termination.

A separate pre-integration 20-second synthetic 640×360/15fps WebRTC video test
between Amsterdam/Paris VPN exits connected with 0 observed lost packets,
0 dropped frames and 5–7 ms inbound RTP jitter. This was synthetic video, no
camera/microphone or OmeTV. Short 512 KiB downloads measured 3.269/3.649 Mbit/s;
256 KiB POSTs measured 1.735/2.031 Mbit/s including request/response overhead.
They are finite-transfer observations, not sustained link capacity or a matched
Tor-versus-VPN speedup.

**Switching VPN gateways closes the VPN browser and interrupts active calls.**
Use a long interval and rotate between calls, not during them. Seamless public-IP
changes, sustained tunnel stability and live camera/OmeTV quality remain
unverified. No VPN speed, anonymity or universally leak-free guarantee is made.

## Reproduce

Quit the app and its isolated Chrome first so ports 9050/9051 are free:

```sh
python3 scripts/benchmark_network.py --confirm-network --rounds 3 --output network-results.json
```

The opt-in script creates temporary Tor state, sends only Tor-proxied HTTPS requests, tests UDP support only against loopback, and stops its own Tor process afterward. It records no public IP addresses, cookies or profile paths. It never tests the direct connection.
