# Explicit RiseupVPN Backend Implementation Plan

**Execution status:** All seven tasks completed, followed by the regression-tested
final review fixes. Final suite: 292 passing tests. Real app-module checks
verified distinct gateway exits, both browser probes and fail-closed disconnect.
Checkboxes below retain the original implementation sequence; execution
evidence and limits are summarized in `docs/NETWORK-COMPARISON-2026-12-29.md`.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add an explicit, default-off RiseupVPN network backend that rotates the public exit IP while keeping existing Tor behavior unchanged and refusing any silent fallback.

**Architecture:** Tor remains the default backend. When the user explicitly selects `vpn`, `RotatorEngine` uses `VpnManager` instead of `TorManager`. `VpnManager` obtains RiseupVPN gateway metadata and an anonymous client credential through app-owned Tor, writes provider files privately, starts a Python worker in an unprivileged user/network/mount namespace that runs OpenVPN over a host-side AF_UNIX UDP relay, verifies the exit IP through the worker, and launches Chrome inside the same network namespace. The namespace has only `lo` and `ntdvpn0`; the host never changes routes or DNS.

**Tech Stack:** Python 3.11+, requests, PySocks (via requests socks5h), OpenVPN 2.7, Linux user/net/mount namespaces (`unshare`, `ip`), Chrome/Chromium + CDP, existing GTK4/Libadwaita UI and pytest suite.

**Spec:** This plan implements the explicit-VPN decision recorded in `PROGRESS.md` and `docs/NETWORK-COMPARISON-2026-12-29.md`; requirements are repeated in Global Constraints.

## Global Constraints

- Tor stays the default backend; existing Tor behavior, flags, UI strings and tests stay unchanged when `backend == "tor"`.
- VPN is explicit opt-in, default-off, discloses RiseupVPN as the provider carrying traffic, and fails closed. No silent fallback to Tor or direct host routing on any VPN failure.
- Provider CA pin: SHA256 `825fe0695d0134e7b7c80dd624cf33780d8e5e7fbd782ca0c8a87e24e108b468`; provider API `https://api.black.riseup.net:4430`; metadata `/3/config/eip-service.json`; anonymous credential `/3/cert`; CA `https://black.riseup.net/ca.crt`.
- Provider config/credentials are fetched only through app-owned Tor (SOCKS5h, loopback only) and written mode `0600` in `0700` directories; option values are whitelisted and newline/NUL-free; keys are never logged.
- Namespaces contain only `lo` and `ntdvpn0`; host routes/DNS are never modified. Worker is spawned with `unshare --user --map-root-user --net --mount --propagation private`; Chrome runs non-root inside the namespace via nested `unshare --user --map-user=<uid> --map-group=<gid>`.
- VPN Chrome launch drops all Tor proxy/DNS/WebRTC flags and uses `--no-proxy-server --webrtc-ip-handling-policy=default_public_interface_only`; runtime verification rejects Tor/VPN flag mixing.
- Gateway rotation switches to a different gateway and counts success only when a different public exit IP is verified. Backend changes are allowed only while stopped/error.
- Never claim live OmeTV/camera quality or sustained throughput from synthetic or short tests. Provider sees the connecting client IP; VPN is not Tor.

## Review Focus

- A VPN start/rotation/health failure must never keep an old tunnel or query the real host IP from host context; every public IP check runs inside the worker namespace.
- An existing Chrome process from an older VPN namespace or Tor must not be reused or trusted; reuse requires both VPN flags and the current worker netns.
- Provider metadata with extra OpenVPN directives (e.g. `up`, `script`, `plugin`, `route`, `setenv`) or malformed credentials must be rejected rather than written.
- Switching backend while running/starting/rotating/stopping must be refused without altering saved settings or the active session.
- Gateway switch where the new exit IP equals the old one must retry another gateway, then report unchanged (not success) without incrementing verified changes.

---

### Task 1: Persist explicit backend, VPN paths, and history backend

**Files:**
- Modify: `ntd_ip_rotator/settings.py`
- Modify: `ntd_ip_rotator/paths.py`
- Modify: `ntd_ip_rotator/models.py`
- Test: `tests/test_settings_storage.py`

**Interfaces:**
- `settings.VALID_BACKENDS = ("tor", "vpn")`, `settings.DEFAULT_BACKEND = "tor"`, `validate_backend(value) -> str` raising `ValueError` for unknown values.
- `AppSettings.backend: str = "tor"`; `from_dict` ignores unknown saved values and uses `"tor"`.
- `AppPaths` adds `vpn_dir`, `vpn_run_dir`, `vpn_ca_file`, `vpn_credential_file`, `vpn_provider_file`, `vpn_config_file`; `ensure()` creates `vpn_dir` and `vpn_run_dir` mode `0700`.
- `HistoryEntry.backend: str = "tor"` serialized/deserialized with fallback `"tor"`.

- [ ] **Step 1: Write failing tests** in `tests/test_settings_storage.py` for default `tor`, round-trip `vpn`, invalid value rejected by `validate_backend` and ignored by `from_dict`, private VPN paths in `AppPaths.from_roots`, and `HistoryEntry` backend round-trip/default.
- [ ] **Step 2: Run `pytest tests/test_settings_storage.py -q` and verify failures are missing backend/paths fields.**
- [ ] **Step 3: Implement the fields, validation and ensure paths.**
- [ ] **Step 4: Run the test file; verify green.**
- [ ] **Step 5: Commit** `feat: persist explicit network backend choice`.

### Task 2: Provider bootstrap and private config generation

**Files:**
- Create: `ntd_ip_rotator/vpn_provider.py`
- Test: `tests/test_vpn_provider.py`

**Interfaces:**
- `VpnProviderError(RuntimeError)`.
- `ProviderGateway(host: str, ip_address: str, location: str)` frozen dataclass with `label` property (`"<location> (<host>)"`).
- `parse_metadata(payload: Any) -> tuple[list[ProviderGateway], dict[str, Any]]`.
- `validate_ca_pem(pem: str) -> str`; `parse_anonymous_credential(text: str) -> str`; `build_openvpn_config(options, ca_path, credential_path, relay_port=16999) -> str`.
- `ProviderBundle(gateways, openvpn_options, ca_file, credential_file, config_file, provider_name)`; `load_provider_bundle(paths) -> ProviderBundle | None`; `save_provider_bundle(paths, payload) -> ProviderBundle`.
- `ensure_provider_config(paths, session, *, timeout=(15, 25)) -> ProviderBundle` performing CA fetch+pin, metadata fetch, credential fetch with `verify=<ca file>`, then private atomic save; raises `VpnProviderError` on any failure without replacing an existing valid bundle.
- `provider_summary(paths) -> dict[str, Any]`.

- [ ] **Step 1: Write failing tests** covering: metadata requires UDP OpenVPN gateway on port 1194, rejects non-dict/bad IP/non-global/bad port, deduplicates; rejects non-whitelisted or newline/NUL option values and non-str/bool/int values; CA pin accepts expected and rejects mismatch; credential parser extracts combined PEM and rejects missing key/cert; generated config includes safe fixed client options and no unsafe provider directives; `ensure_provider_config` calls session URLs in order, uses injected session, saves files 0600 in 0700 dir with no key material in JSON summary, and leaves prior bundle intact on failure; `load_provider_bundle` returns None when missing/incomplete.
- [ ] **Step 2: Run `pytest tests/test_vpn_provider.py -q`; verify import failure/missing behavior.**
- [ ] **Step 3: Implement `vpn_provider.py`.**
- [ ] **Step 4: Run test file; verify green.**
- [ ] **Step 5: Commit** `feat: add pinned RiseupVPN provider bootstrap`.

### Task 3: VPN browser policy and leak evaluation

**Files:**
- Create: `ntd_ip_rotator/vpn_browser.py`
- Modify: `ntd_ip_rotator/chrome_manager.py` (reuse/export `_validate_isolated_profile`, `_CDPClient`, `_fetch_json_via_http`, `_read_cmdline`, `_terminate_process`, `evaluate_webrtc_candidates`, `parse_webrtc_candidates`; add `LeakCheckResult` usage)
- Test: `tests/test_vpn_browser.py`

**Interfaces:**
- `build_vpn_launch_args(executable, profile_dir, url, *, headless=False) -> list[str]`: same isolation/background flags as Tor launch, `--no-proxy-server`, `--webrtc-ip-handling-policy=default_public_interface_only`, and none of `--proxy-server`, `--proxy-bypass-list`, `--host-resolver-rules`, `--force-webrtc-ip-handling-policy`, `disable_non_proxied_udp`.
- `verify_vpn_runtime_flags(args, profile_dir) -> dict[str, bool]` keys: `isolated_profile`, `no_proxy_server`, `no_tor_proxy_flags`, `webrtc_vpn_policy`, `quic_disabled`, `background_networking_disabled`.
- `evaluate_vpn_leak_check(*, flag_map, runtime_flags_ok, chrome_ip, expected_exit_ip, webrtc_leaks, dns_policy_ok, namespace_ok, udp53_non_vpn, measurement_errors=()) -> tuple[bool, str, bool | None, list[str]]` requiring flags ok, namespace ok, non-empty public chrome_ip equal to expected_exit_ip, no WebRTC leaks, dns policy ok, and `udp53_non_vpn == 0`; `None` is inconclusive/fail.
- `run_vpn_browser_probe(browser: BrowserInfo, profile_dir: Path, expected_exit_ip: str, timeout: float = 45.0, cancel_event=None) -> LeakCheckResult`: launches headless Chrome via nested unshare inside the worker netns, waits for CDP, verifies VPN runtime flags, loads an IP-echo endpoint (`https://api.ipify.org?format=json` fallback `https://ifconfig.co/json`), gathers WebRTC candidates, checks `/etc/resolv.conf` nameserver and UDP/53 sockets, returns `LeakCheckResult` with `is_tor=False`.

- [ ] **Step 1: Write failing tests** for launch args containing VPN flags and no Tor flags, runtime verifier rejecting mixed Tor/VPN args/missing flags, and leak evaluation pass/fail/inconclusive cases (mismatch exit, WebRTC leak, namespace not ok, non-VPN UDP53, missing measurements).
- [ ] **Step 2: Run `pytest tests/test_vpn_browser.py -q`; verify failures.**
- [ ] **Step 3: Implement pure helpers and probe runner (shared CDP logic factored where practical without changing Tor behavior).**
- [ ] **Step 4: Run `tests/test_vpn_browser.py tests/test_chrome_manager.py -q`; verify green.**
- [ ] **Step 5: Commit** `feat: add VPN namespace browser policy and leak checks`.

### Task 4: Host UDP relay, worker RPC and VPN manager

**Files:**
- Create: `ntd_ip_rotator/vpn_manager.py`
- Create: `ntd_ip_rotator/vpn_worker.py`
- Test: `tests/test_vpn_manager.py`, `tests/test_vpn_namespace.py`

**Interfaces:**
- `VpnError(RuntimeError)`, `VpnHealth(alive: bool, tunnel_ready: bool, detail: str = "")` with `healthy` property.
- `UnixUdpRelay(run_dir: Path, target: tuple[str, int], *, provider_io=None, ...)`: binds AF_UNIX datagram `host.sock` (0600), sends datagrams received only from `run_dir/worker.sock` to UDP `target`, forwards UDP replies to `worker.sock`, counts `to_provider_datagrams`/`from_provider_datagrams`, `close()` stops thread and unlinks sockets.
- `VpnManager(paths, *, tor=None, openvpn_binary=None, unshare_binary=None, python_executable=None, spawn=None)`:
  - `start(progress_cb=None, cancel_event=None, timeout=90.0)`: ensures provider config via app-owned Tor only when missing, starts host relay + worker for a gateway, waits for worker status ready; stops Tor before worker starts; raises `VpnError` on failure with cleanup.
  - `stop()`, `is_running`, `gateway`, `provider_name = "RiseupVPN"`.
  - `switch_gateway()` / `signal_newnym()`: switches to a different gateway from the bundle; fails closed/cleans up on error.
  - `fetch_exit_info() -> IpInfo` via worker `exit_ip` RPC validated as global public IP, `is_tor=False`, source `"RiseupVPN tunnel exit · ..."`.
  - `health() -> VpnHealth` via worker process + `status` RPC; tunnel not ready/worker dead both return `healthy=False` with `alive=False` when tunnel unavailable so engine errors immediately.
  - `launch_browser(args, env, log_path) -> dict`, `run_browser_probe(...) -> dict`, `cancel_browser_probe()`, `current_netns() -> str`, `process_in_current_netns(pid) -> bool`.
  - `status() -> dict` snapshot with provider, running, gateway, location, configured.
  - `build_diagnostics() -> list[DiagnosticCheck]`.
- `VpnExitChecker(manager)` with `.fetch()` delegating to `fetch_exit_info()`.
- `vpn_worker.worker_main(argv) -> int`: in namespace sets `lo` up, pins `/etc/resolv.conf` via bind mount to `nameserver 10.42.0.1`, runs worker-side loopback UDP relay (127.0.0.1:16999 <-> `worker.sock`), starts OpenVPN (`--config ... --dev-type tun --disable-dco`), waits for `Initialization Sequence Completed`, verifies links are exactly `lo` + `ntdvpn0`, replaces default route via `ntdvpn0`, verifies route for public/DNS via `ntdvpn0`, serves AF_UNIX control JSON (`status`, `exit_ip`, `launch_browser`, `probe_browser`, `cancel_probe`, `shutdown`), exits on OpenVPN exit, cleans up on shutdown.

- [ ] **Step 1: Write failing tests** for relay forwarding/reply/counter/sender restriction/cleanup; exit-info parsing rejecting private/non-JSON; gateway selection skipping current gateway and requiring >=2 on switch; health failing closed when status RPC fails or worker exits; provider bootstrap via fake Tor session and that Tor is stopped before worker spawn; provider files absent + no Tor => start fails and never spawns worker/direct fetch; worker command includes unshare flags and fixed loopback relay config.
- [ ] **Step 2: Write a real namespace integration test** using a fake OpenVPN executable that creates a dummy `ntdvpn0`, echoes a UDP datagram through 127.0.0.1:16999 and verifies receipt through the host relay to a test UDP provider server, prints `Initialization Sequence Completed`, and responds to status; assert host routes/DNS unchanged, only `lo`+`ntdvpn0` inside namespace, worker control status ready, stop cleans relay sockets/process; skip only if unshare/user namespaces unavailable.
- [ ] **Step 3: Run tests and verify expected failures.**
- [ ] **Step 4: Implement `vpn_manager.py` and `vpn_worker.py`; run unit + integration tests.**
- [ ] **Step 5: Commit** `feat: add isolated RiseupVPN namespace worker and relay manager`.

### Task 5: Engine VPN backend lifecycle, rotation, health, Chrome and diagnostics

**Files:**
- Modify: `ntd_ip_rotator/engine.py`
- Modify: `ntd_ip_rotator/chrome_manager.py`
- Test: `tests/test_engine_vpn.py`, `tests/test_chrome_manager.py`

**Interfaces:**
- `RotatorEngine(..., vpn: Any | None = None, vpn_ipex: Any | None = None)`; default `VpnManager(paths, tor=self.tor)` and `VpnExitChecker(self.vpn)`; `self.ip_checker` remains Tor checker.
- `set_backend(value: str) -> str`: validates, refuses unless state in `("stopped", "error")`, stops both managers in error, persists, clears transient current/error/leak/diagnostics, emits update.
- Snapshot adds `backend`, `vpn` status dict; `settings` includes `backend`; VPN cooldown remaining 0.
- VPN start uses `vpn.start`, `fetch_exit_info`; produces VPN-specific bootstrap/success/error toasts; does not start Tor visible session; failure stops VPN and never falls back.
- VPN rotation calls `switch_gateway`, verifies different exit IP, retries another gateway on unchanged up to `len(unchanged_retry_delays)+1` switches, counts success only on change, never applies Tor NEWNYM cooldown.
- VPN health calls `vpn.health`; unhealthy immediately stops VPN and enters error with VPN-specific message.
- `ChromeManager(..., vpn=None)`: `launch(url, via_vpn=False)` and `run_leak_check(tor_exit_ip=None, via_vpn=False, expected_exit_ip=None)`; VPN launch uses worker RPC + VPN flags + netns equality check for reuse; VPN leak check runs worker probe; cancel calls `vpn.cancel_browser_probe`; diagnostics distinguish VPN/Tor isolation. Tor calls unchanged.
- Engine Chrome/leak messages backend-aware; diagnostics sources `(vpn, chrome)` for VPN and exit/control/counter text backend-aware; shutdown stops VPN and Tor.

- [ ] **Step 1: Write failing tests** in `tests/test_engine_vpn.py` using fake Tor, fake VPN manager, fake VPN IP checker, fake Chrome: default Tor unchanged; `set_backend` persistence and refusal while starting/connected/rotating/stopping; VPN start success/failure (no Tor fallback); VPN rotation success, unchanged retry, all-unchanged warning not counted, switch failure fail-closed; VPN health failure; Chrome launch/leak messages and calls; diagnostics contain RiseupVPN provider/disclosure and no "Tor verified" claim; snapshot backend/vpn. Add `tests/test_chrome_manager.py` tests for VPN reuse rejection when process not in current netns/runtime flags wrong and VPN launch success using fake vpn controller.
- [ ] **Step 2: Run `pytest tests/test_engine_vpn.py tests/test_chrome_manager.py tests/test_engine.py -q`; verify new tests fail and old ones pass before implementation.**
- [ ] **Step 3: Implement engine and ChromeManager changes preserving Tor paths.**
- [ ] **Step 4: Run those tests; verify green.**
- [ ] **Step 5: Commit** `feat: integrate explicit VPN backend into engine and Chrome`.

### Task 6: Backend-aware UI, settings disclosure and history

**Files:**
- Modify: `ntd_ip_rotator/ui/formatting.py`
- Modify: `ntd_ip_rotator/ui/overview.py`
- Modify: `ntd_ip_rotator/ui/settings_dialog.py`
- Modify: `ntd_ip_rotator/ui/history.py`
- Test: `tests/test_ui_formatting.py`, `tests/test_ui_runtime.py`

**Interfaces:**
- `provider_disclosure_text() -> str` (or module constant `VPN_DISCLOSURE_TEXT`) used by settings dialog with explicit facts: RiseupVPN carries traffic and sees connecting IP; VPN is not Tor/no onion routing; config/credential fetched anonymously through app-owned Tor; namespace isolation and fail-closed; no auto fallback; Tor remains default.
- Formatting helpers accept backend from snapshot (default `"tor"`): `build_state_view` VPN-specific pill (`Protected through RiseupVPN`), verified chip (`RiseupVPN verified` for `is_tor is False` in VPN), location/connected/starting/stopping/error text, Chrome tooltips; `chrome_summary(chrome, backend="tor")`, `leak_summary(leak, running, backend="tor")`, `next_rotation_display(snapshot)` caption `"Automatic VPN gateway switch"`; Overlay overview dynamic labels (rotate tooltip, requests caption, footer disclosure, recovery hint, ring caption, interval hint) backend-aware; settings dialog adds backend combo (Tor default / RiseupVPN opt-in) disabled while protection active, calling `engine.set_backend` and reverting + toast on refusal; displays provider disclosure and VPN-specific proxy/browser text. History heading/empty copy backend-aware and VPN entries badge `"VPN · not Tor"` using `entry.backend`/`is_tor`.
- Tor defaults keep exact existing strings asserted by current tests.

- [ ] **Step 1: Write failing tests** in `test_ui_formatting.py` for VPN state view connected/starting/error/rotating, verified chip, chrome/leak summaries, next-rotation caption, disclosure text containing provider visibility/not-Tor/fail-closed/no-fallback; and in `test_ui_runtime.py` (if display) for backend combo refusal/revert maybe; at minimum pure `build_state_view` and `provider_disclosure_text`.
- [ ] **Step 2: Run test file; verify failures.**
- [ ] **Step 3: Implement formatting/UI changes keeping Tor strings identical.**
- [ ] **Step 4: Run formatting/runtime tests; verify green.**
- [ ] **Step 5: Commit** `feat: disclose and surface optional RiseupVPN backend in UI`.

### Task 7: Live evidence, packaging, docs and verification

**Files:**
- Modify: `scripts/build_deb.py`, `tests/test_deb_package.py`, `tests/test_installation.py`, `pyproject.toml`, `ntd_ip_rotator/__init__.py`, `README.md`, `RELEASE-v1.0.0.md` (or new release notes), `docs/NETWORK-COMPARISON-2026-12-29.md`, `PROGRESS.md`
- Test: full `pytest`; live harness under `/tmp/opencode/` (not committed) using existing `/tmp/opencode/ntd-riseup-trial` provider config.

- [ ] **Step 1: Run a live VPN-backend verification** with real provider config and app modules: start `VpnManager` via engine or direct manager, verify exit IP via worker, switch gateway via rotation and verify distinct public IP, launch Chrome inside namespace? At minimum namespace Chrome launch + leak check through VPN and fail-closed after stop/disconnect; record scoped results in docs. Do not print credentials.
- [ ] **Step 2: Add package dependencies `openvpn`, `iproute2` (and keep util-linux implied/declared if needed); update package description; bump version to 1.1.0 consistently (`pyproject.toml`, `__init__.py`, tests, README download names); add release notes for 1.1.0.**
- [ ] **Step 3: Update README/docs** with explicit opt-in backend instructions, provider disclosure, anonymity limits, namespace design, measured VPN evidence and unmeasured live video/OmeTV caveat; update comparison doc status from "no app VPN backend" to implementation + evidence.
- [ ] **Step 4: Run full test suite and package build/tests; verify `.deb` checksum, private-file exclusion, desktop validation and install test.**
- [ ] **Step 5: Commit final changes** (publication/push/release only per explicit authorization; otherwise report local state).

## Self-Review Notes

- Coverage: settings, provider pinning, browser policy, namespace worker/relay, engine lifecycle/rotation/fail-closed, Chrome netns, UI disclosure, tests, live evidence, package docs all have tasks.
- Type consistency: backend values `"tor"`/`"vpn"`; provider `ProviderGateway`/`ProviderBundle`; `VpnHealth.healthy`; `LeakCheckResult` reused with `is_tor=False` and `exit_matches_tor` representing match to app's exit for VPN (UI words it as VPN exit).
- Credential renewal/expiry, long-duration VPN stability and real OmeTV/camera/microphone quality remain unverified; docs state these limits. RiseupVPN requires no account login.
