# Legacy terminal setup versus the application — 2026-12-29

## Status

**Local 1.1.0 implementation and scoped verification, not a universal
performance fix.** The app now offers explicit, default-off RiseupVPN alongside
unchanged default Tor behavior. Provider disclosure and namespace isolation are
implemented; app-module live gateway/Chrome/disconnect checks passed below.
The owner subsequently approved local installation and publication of 1.1.0
to the existing repository. The original v1.0.0 release assets are preserved.

The supplied legacy Chrome command has a reproducible privacy difference:
WebRTC can send UDP without using the SOCKS proxy. The application blocks that
path. This establishes a possible explanation for better legacy video usability,
**not proof of what happened in an earlier OmeTV session**, and not a diagnosis
of every reported internet slowdown.

## Comparison method and boundaries

- Installed versions: Google Chrome **158.0.8127.107**, Tor **0.4.9.12**.
- Reproduced the supplied proxy/QUIC arguments and the application's
  `build_launch_args()` arguments with fresh, separate temporary profiles.
- Both sides used identical headless/GPU-disabled measurement instrumentation,
  temporary loopback-only DevTools access and isolated storage. Chrome ran
  non-root, without disabling its sandbox.
- Each internet comparison used one app-managed Tor process. Both sides used
  that same SOCKS listener through the same local relay; neither was allowed a
  direct internet route. No NEWNYM was requested during those comparisons.
- Browser network namespaces contained only loopback and a synthetic dummy
  interface. A private filesystem Unix-socket relay to host-side Tor was their
  only internet path. No host routes, DNS settings or firewall rules were
  changed.
- STUN testing used a local responder returning **203.0.113.77**, a
  documentation-only address. It did not query a public STUN server, discover
  the real public IP, enable a camera/microphone or contact a video-chat peer.
- The valid throughput sequences were legacy/application/application/legacy
  (ABBA) and application/legacy/legacy/application (BAAB), each using a separate
  Tor process for that run.
- A shared Tor process does **not** by itself prove that every connection used
  the same circuit. The first run's stream-event instrumentation did not
  produce a log. Check-service exits changed during the valid ABBA run despite
  there being no NEWNYM; destination-specific circuit selection remains a
  confounder. In the BAAB repeat, working stream-event capture confirmed
  circuit **16** for the first application trial and circuit **19** for both
  legacy trials and the last application trial, for both the check service and
  transfer destination. No forced circuit selection was used.
- These are current, controlled reproductions of launch configurations, not an
  exact recreation of historical browser versions, cached profiles, Tor guard
  state or network conditions. The original Stem script/schedule and historical
  Tor configuration have not been supplied.

## Browser arguments, proxy settings and WebRTC

| Property | Supplied legacy command | Application |
|---|---|---|
| Explicit SOCKS5 proxy | `127.0.0.1:9050` | Same |
| QUIC | Disabled | Disabled |
| DNS for ordinary SOCKS5 URL requests | Proxy-side resolution in Chrome | Proxy-side resolution, plus resolver restrictions |
| Direct loopback URL bypass | Chrome's implicit bypass remains | Closed with `--proxy-bypass-list=<-loopback>` |
| Non-proxied WebRTC UDP | Not restricted by the supplied flags | Restricted |
| Browser background traffic | Not explicitly disabled | Background networking, sync and component-update traffic disabled |
| Profile | Existing `~/.chrome-tor` in the supplied command | Dedicated app-owned profile |

Chrome's [proxy documentation](https://chromium.googlesource.com/chromium/src/+/main/net/docs/proxy.md)
confirms proxy-side hostname resolution for ordinary SOCKS5 requests. It is
incorrect to infer that the legacy command leaked all browsing DNS merely
because it lacked the application's resolver rule.

### Authorized local recovery

The owner subsequently authorized read-only inspection of histories, home
scripts, Tor backups and the legacy profile. Findings:

| Evidence | Recovered facts |
|---|---|
| `~/.zsh_history`, line 1921 at inspection time | Exact supplied Chrome command: `.chrome-tor`, SOCKS5 `127.0.0.1:9050`, disabled QUIC |
| `~/.zsh_history`, line 280 | One-shot netcat control sequence: `AUTHENTICATE` without an argument, `SIGNAL NEWNYM`, `QUIT`, directed to `127.0.0.1:9051` |
| `~/.zsh_history`, line 284 | An invocation of an editor on `/etc/tor/torrc`; the history does not preserve what was edited |
| Bash and Zsh histories | No whole-word `stem` reference; no recoverable Tor-associated periodic loop or interval |
| 5,078 Python files under home, excluding cache/dependency trees | No separate original Stem rotator found; matching project files and unrelated library/test matches are not historical evidence |
| Shell/text backups, extensionless launch scripts, user systemd units and available Trash/editor locations | No additional legacy rotator recovered; no user crontab entries were available |
| `/etc/tor/torrc` | All directives currently commented; file matches the distribution package's default configuration |
| `/etc`, `/var/backups`, home and common temporary/editor backup locations | No separate historical torrc backup recovered |
| `~/.chrome-tor/Default/Preferences` and `Secure Preferences` | No saved WebRTC handling override or network-related extension found |
| `~/.chrome-tor/Last Version` | `158.0.8127.107`, the same browser version used for the controlled flag tests |
| System Chrome policy directories and launch files | No managed WebRTC/QUIC/proxy policy found that explains a safer legacy UDP route |

Line numbers describe the inspected history snapshot, not immutable timestamps.
The saved control operation is **netcat, not Stem**, and contains no periodic
schedule. It must not be presented as recovery of the owner's remembered Python
script. The previous interval remains unknown; substituting the application's
120-second setting or its 30-second default would be guessing.

For connection semantics, a separate temporary Tor was started with
`DisableNetwork=1`. The recovered empty-authentication control sequence returned
**515**, rejecting authentication under the application's cookie-authenticated
configuration. The application's authenticated `signal_newnym()` succeeded.
This is a local protocol test, **not** an internet performance test. It does
not prove that the old command failed historically: the old active control
configuration is unavailable.

No recovered command or script was executed from history. Recovered credentials
were not printed. Contents, sizes and modification times of **661** inspected
original files were verified unchanged. Inaccessible Android application-data
directories and excluded dependency/cache trees mean this is not a forensic
claim that the script never existed anywhere on disk.

The recovered Chrome arguments and current profile settings therefore match
the browser-policy comparison already measured below. The unknown periodic
script prevents an exact historical rotation-schedule comparison.

### Local WebRTC flag isolation

Every row below used a fresh profile and the same synthetic local STUN test:

| Arguments | STUN UDP requests observed | Synthetic server-reflexive candidate |
|---|---:|---|
| Supplied legacy flags | 1 | Yes |
| Legacy + only `--force-webrtc-ip-handling-policy=disable_non_proxied_udp` | 1 | Yes |
| Legacy + only `--webrtc-ip-handling-policy=disable_non_proxied_udp` | 0 | No |
| All application flags | 0 | No |
| Application flags with both WebRTC switches removed, separate isolation run | 1 | Yes |

This isolates the effective WebRTC switch from the other application flags.
On this installed Chrome version, the older `--force-...` switch alone did
**not** enforce the desired behavior. The application's normal launch includes
both switches and blocked the tested UDP path.

The local HTTP responder also received one direct loopback request from each
legacy variant and none from the application variants. This proves an implicit
localhost bypass difference; it is **not** evidence of a public-IP leak.

The original runtime verifier accepted either WebRTC switch. The 1.1.0 safety
pass now requires the tested effective `--webrtc-ip-handling-policy` switch.
Normal Tor launch flags are unchanged; reuse/diagnostics reject the ineffective
force-only variant. This is a narrow verification correction, not a speedup or
an anonymity guarantee.

No experiment demonstrates whether the real IP was exposed historically.
It does show that the original command permits a path that can expose the
connecting network's public address to a public STUN server or peer.
Restoring that direct path is not an acceptable performance fix.

## Valid ABBA HTTPS observations

These are **finite-transfer effective rates**, not sustained link capacity or
live-video results. Downloads required HTTP 200 and exactly **524,288 bytes**.
Uploads sent a synthetic **262,144-byte** body and required the server to echo
the complete body. The upload rate includes the request/response round trip,
server processing and response transfer; it is not an isolated upstream rate.

| Measurement | Legacy flags | Application flags |
|---|---:|---:|
| 512 KiB download, first trial | 4.278 Mbit/s | 3.931 Mbit/s |
| 512 KiB download, second trial | 3.925 Mbit/s | 3.642 Mbit/s |
| Successful download trials | 2/2 | 2/2 |
| Successful 256 KiB POST trials | 2/2 | 1/2 |
| Successful POST effective rates | 1.396, 0.910 Mbit/s | 1.908 Mbit/s |
| Median HTTPS response completion, 12 small requests | 625.600 ms | 436.900 ms |
| Median excluding each browser's first request, 10 requests | 578.100 ms | 423.550 ms |
| Mean absolute consecutive warm-response difference | 462.525 ms | 84.325 ms |

All four browsers independently confirmed Tor HTTP egress. The failed
application POST returned HTTP 400 with a server-side request-body read timeout.
The earlier exploratory run also had legacy POST failures. The small sample
does not establish a repeatable application-specific upload defect.

The variability statistic concerns HTTPS request completion, **not RTP jitter
or network RTT**. An HTTP failure is **not a packet-loss measurement**.
No end-to-end Tor packet-loss, live WebRTC jitter, actual camera conversation
or sustained-bandwidth result is claimed.

An initial 1 MiB download attempt exceeded this server's reported **512 KiB**
limit and returned HTTP 400. Those rejected downloads are excluded completely
from throughput conclusions, including their misleading calculated rates.

The application downloads were slightly lower in this small run while its
response timings were lower. Neither result establishes a general regression
or a causal speedup.

### Reverse-order BAAB repeat

The same byte-count and body-echo checks were enforced:

| Measurement | Legacy flags | Application flags |
|---|---:|---:|
| 512 KiB download, first trial | 0.944 Mbit/s | 2.149 Mbit/s |
| 512 KiB download, second trial | 2.443 Mbit/s | 1.441 Mbit/s |
| Successful download trials | 2/2 | 2/2 |
| Successful 256 KiB POST trials | 2/2 | 2/2 |
| Successful POST effective rates | 1.220, 1.262 Mbit/s | 1.118, 0.954 Mbit/s |
| Median HTTPS response completion, 12 small requests | 698.100 ms | 867.000 ms |
| Median excluding each browser's first request, 10 requests | 685.500 ms | 683.150 ms |
| Mean absolute consecutive warm-response difference | 288.950 ms | 97.488 ms |

All four browsers confirmed Tor HTTP egress. The throughput ranking changed
between runs, and the reverse run's warm response medians were almost equal.
Even on confirmed circuit 19, the legacy downloads varied from 0.944 to
2.443 Mbit/s and the final application download was between those values.
These observations do not isolate a repeatable application transport penalty.

Across the two valid runs there were four successful downloads per
configuration, four successful legacy POSTs and three successful application
POSTs. These counts are too small to estimate a reliable upload-failure rate.
No comparison with the old 64 KiB experiment is a valid application speedup
claim: transfer sizes, circuits and conditions differ.

## Tor configuration, circuit management and application overhead

Relevant implementation: `torrc_content()` and `signal_newnym()` in
`ntd_ip_rotator/tor_manager.py`; `_rotation_worker()`,
`_verify_after_newnym()` and `_scheduler_iteration()` in
`ntd_ip_rotator/engine.py`.

- The application adds loopback binding, cookie control authentication, client
  mode, private storage and conservative logging. The inspected system torrc
  has no explicit performance overrides. That does not reconstruct an unknown
  historical torrc or service command line.
- Effective test Tor settings included `BandwidthRate=1073741824` and
  `BandwidthBurst=1073741824` bytes/s, `MaxCircuitDirtiness=600`,
  `NewCircuitPeriod=30`, `LearnCircuitBuildTimeout=1` and
  `CircuitBuildTimeout=0` (automatic). No restrictive application bandwidth
  cap, forced exit list or shortened circuit lifetime was found.
- The saved application rotation interval is **120 seconds**. It is scheduled
  after verification completes, unlike a simple fixed-period Stem loop.
  The old script's actual interval and additional actions remain unknown.
- Each rotation requests NEWNYM once, then verifies the exit. An unchanged exit
  can cause additional IP checks, not extra identity signals. Rotation does not
  restart Tor or Chrome or deliberately close browser sockets.
- Health checks every 15 seconds query the local control port, not an external
  speed/IP service. The ordinary healthy idle path does not repeatedly fetch
  the public IP. Twenty real `TorManager.health()` calls on the BAAB test Tor
  measured **0.638 ms** median and **1.033 ms** maximum wall time.
- A deterministic engine simulation (external services replaced with test
  doubles, **not a live network measurement**) covered 119 idle seconds:
  **0** additional IP fetches, **7** local health calls, **0** identity signals.
  At the 120-second rotation it made **1** identity request and **2** verification
  fetches for an unchanged exit, with no Tor/Chrome restart. Production retry
  counts can be higher on unchanged or failed results.
- Twenty real `ChromeManager.status()` process-list scans measured a median
  **49.869 ms** wall time and **49.862 ms** CPU time; maximum wall time was
  **93.446 ms**. The visible window requests status about every three seconds.
  `status()` scans the process list twice. This is measurable local CPU/UI
  overhead, not internet traffic or evidence of a Tor bandwidth cap.
- The UI timers and status scans were not included in the headless transport
  comparison. A full GUI/video CPU-contention benchmark remains unperformed.

## Local Wi-Fi observation

A separate local-router ICMP sample received **20/20** replies: 0% observed
loss, **2.333/51.880/127.313 ms** minimum/average/maximum RTT and **33.916 ms**
RTT deviation. Wi-Fi signal was -59 dBm and power saving was enabled.

This identifies local-link variability worth testing. It does **not** prove
that power saving caused it, establish internet/Tor packet loss, or justify
silently changing system Wi-Fi settings. No such settings were changed.

## What is and is not ready to fix

1. Preserve the tested effective WebRTC restriction, remote DNS and explicit
   proxy behavior. Do not restore the legacy UDP bypass.
2. Read-only local recovery found the launch and manual control commands, but
   not the remembered periodic Stem script or historical active torrc. Match
   recovered behavior where possible and keep the unknown interval explicit.
3. If ordinary browsing still regresses, repeat matched-path tests and measure
   the full app/Chrome CPU load before changing transport settings.
4. A site-supported TURN/TCP or TURN/TLS route may work over Tor, but no such
   working OmeTV route was established. No site restriction or ban bypass was
   attempted.
5. The account-free RiseupVPN route below is now implemented as an isolated
   optional backend, without privileged host networking or NetworkManager
   changes. This does not reconstruct the unknown legacy setup.
6. Short synthetic media and fail-closed observations are available, but no
   claim of restored live camera/OmeTV performance or uninterrupted rotation is
   warranted. Gateway rotation interrupts the current browser/call.

### Additional free VPN candidate: RiseupVPN

[Riseup's official service page](https://riseup.net/en/vpn) describes a
donation-funded VPN requiring no account registration. Its
[Linux instructions](https://riseup.net/en/vpn/linux) direct Debian users to
the distribution package and warn that its old Snap package is unsupported.
Those are provider statements, not independently verified privacy guarantees.

The current Kali APT cache offers `riseup-vpn 0.25.8+ds3-6+b1`. Its **10,660,700**
byte package was downloaded, SHA256-checked against APT metadata, and extracted
only in a temporary inspection directory; it was **not installed**. Sandboxed, offscreen
`--help` succeeded without network access or a visible window. The shipped
helper supports OpenVPN and firewall management, including UDP configuration.
It was inspected, not executed against the host firewall.

Public provider metadata was then fetched **through a dedicated Tor SOCKS5h
session**, with no direct HTTP fallback. The provider's private-CA chain was
checked using its public CA and the SHA256 fingerprint published over HTTPS;
TLS verification was not disabled. Both the current gateway listing and legacy
EIP service endpoint returned HTTP 200 and listed **16** gateways. The service
advertises normal OpenVPN **UDP and TCP** transports. No obfuscation or website
restriction bypass was attempted.

This removes the earlier assumption that every free alternative necessarily
requires an account. The initial discovery alone established no performance or
integration result; the subsequent tests are separated below. No host-wide VPN
route or installation has been applied.

### Pre-integration finite transfer and synthetic media tests

Two isolated browsers used the supported Amsterdam and Paris UDP gateways.
Their independently observed HTTPS exits matched STUN, with distinct redacted
exit labels `0276bc2416e8` / `d3bb1ac34565`.

| Observation | Amsterdam | Paris |
|---|---:|---:|
| STUN replies | 20/20 | 20/20 |
| STUN median request RTT | 179.861 ms | 160.453 ms |
| 512 KiB exact successful download | 3.269 Mbit/s | 3.649 Mbit/s |
| 256 KiB POST, complete body received | 1.735 Mbit/s | 2.031 Mbit/s |

These are short effective request/response rates, not isolated upstream
bandwidth, sustained capacity or a controlled speedup against the Tor tests.
STUN loss/RTT is not an RTP measurement.

A separate controlled peer exchange connected for 20 seconds using
640×360/15fps synthetic canvas video and a datachannel. Inbound observations
reported 0 lost packets, 0 dropped frames and 5–7 ms jitter; selected-pair RTT
was roughly 338–349 ms. There was no camera, microphone, other person or OmeTV.
Both namespaces lost HTTP/STUN connectivity after their tunnels stopped.
Initial standalone ICE gathering remained incomplete at its short cutoff;
this was not called a complete clean leak check.

### Live checks using the actual app modules

The engine, provider loader, VpnManager, worker, ChromeManager and VPN browser
probe were exercised with private temporary app paths and the existing
anonymous provider credential:

- Started `vpn13-ams.riseup.net` in **2.519 seconds**, verified tunnel exit label
  `0276bc2416e8`, with no visible Tor session.
- The controlled Chrome leak check completed: HTTP exit matched the VPN exit,
  runtime flags verified, VPN DNS policy passed, 0 non-VPN UDP/53 sockets,
  server-reflexive WebRTC candidate observed and all measurements complete.
- Launched the normal isolated Chrome path; its flags and network-namespace
  equality with the active VPN worker were checked from the host.
- A real engine rotation switched to `vpn02-par.riseup.net`, verified distinct
  exit label `d3bb1ac34565`, and counted 1 accepted switch / 1 verified change.
  A second complete leak check and browser namespace verification passed.
- The old VPN browser stopped during rotation. **This architecture does not
  preserve an active call or download across a public-IP change.**
- Terminated only the app-owned OpenVPN child while an observer retained the
  old namespace. It contained only `lo`; direct TCP to a public address failed.
  The engine cleared its exit, entered error and did not start Tor.
- Host routes and resolver bytes were identical before/after the test. Cleanup
  left the test's Tor/VPN managers stopped.

The first two app leak checks were correctly reported inconclusive: Chrome's
STUN hostname gathering had an IPv6-related timeout on the IPv4-only tunnel.
A diagnostic observed an IPv4 candidate after 437 ms but complete ICE only at
40.098 s following STUN error 701. Resolving the STUN server's IPv4 address
through **VPN namespace DNS** completed gathering at 248 ms. The app now uses
that bounded IPv4 probe and still fails incomplete/error measurements.
No host DNS/public-IP check or direct WebRTC fallback was introduced.

These checks establish scoped connectivity, distinct exits and fail-closed
behavior on this machine, not durable service availability, credential renewal,
all possible leak classes, live OmeTV access or real camera/microphone quality.

The final review also reproduced missing-tunnel health, stale asynchronous
results, cancellation lock ordering, permissive cached configurations,
unverified newly launched browser PIDs and malformed credential acceptance.
Regression tests now cover these cases. Cached configurations must match the
canonical isolated config, credentials must parse as a matching key/certificate,
health checks inspect current namespace/relay state, obsolete checks are
discarded and a new VPN browser is verified before success is reported.

## Local diagnostic evidence

Diagnostic helpers and raw results are outside Git and are not shipped:

- `ntd_transport_comparison.py`
- `ntd-policy-ablation-lab/browser-results.json`
- `ntd-policy-switch-isolation-lab/browser-results.json`
- `ntd-legacy-app-transport-valid-abba/{browser-results,summary}.json`
- `ntd-legacy-app-transport-baab-circuits/{browser-results,summary}.json`
- `ntd-legacy-app-transport-baab-circuits/tor-streams.jsonl`
- `ntd-riseup-peer-amsterdam-paris-a/{offer,answer}/result.json`
- `ntd-app-vpn-live-mfffwxiw/results.json`
- `ntd-ice-diagnostic-9ry_6uf0/ice-results.jsonl`

The existing `scripts/benchmark_network.py` reproduces the earlier lookup
experiment, **not** the browser comparison described here.

## Verification caveat

The initial non-packaging test run passed **133 tests**, with 18 upstream
deprecation warnings. A later unchanged-source run passed 132 and failed
`test_rotation_fetch_failure_keeps_identity_count_and_enters_error`: it observes
the error state before checking whether a subsequently dispatched toast already
arrived. A deterministic notification gate reproduced that ordering and
confirmed the toast is eventually dispatched. The later engine integration
delivers its error toast under the same state lock; the failure was reproduced
before that change and the full suite was rerun afterward. This is a
notification-order fix, not a networking speedup. The initial investigation
deliberately excluded packaging; local 1.1.0 packaging/install tests were
subsequently authorized and run separately.

After the internet experiments, no test Tor/Chrome processes or test SOCKS/control
listeners remained. The retained v1.0.0 package still had 64,308 bytes and SHA256
`18214da0cfc6d98edf5ca3b8c6b2c1a48005a05eb0cf2666dc3061670bcdcb22`.
