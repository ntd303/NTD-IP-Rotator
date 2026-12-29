"""Threaded rotation engine and state machine for NTD IP Rotator."""

from __future__ import annotations

import logging
import math
import threading
import time
from typing import Any, Callable

from . import __version__
from .chrome_manager import ChromeManager, LeakCheckResult
from .diagnostics import DiagnosticCheck, build_diagnostics_report
from .ip_service import IpChecker, IpCheckError
from .models import HistoryEntry, IpInfo, PersistentState
from .paths import AppPaths
from .settings import (
    AppSettings,
    HistoryStore,
    PersistentStateStore,
    SettingsStore,
    validate_backend,
    validate_interval,
)
from .tor_manager import BootstrapStatus, TorCancelled, TorError, TorHealth, TorManager
from .vpn_manager import VpnExitChecker, VpnHealth, VpnManager

LOG = logging.getLogger("ntd.engine")


class _OpCancelled(Exception):
    """Internal signal that the active lifecycle operation was cancelled."""


class RotatorEngine:
    """Owns Tor, IP verification, history, Chrome helpers and all timers.

    Long operations run on daemon threads; all shared state is guarded by an
    RLock and published through ``update``/``toast``/``notify`` events. The UI
    never touches Tor or Chrome directly.
    """

    def __init__(
        self,
        paths: AppPaths | None = None,
        tor: Any | None = None,
        ipex: Any | None = None,
        chrome: Any | None = None,
        *,
        vpn: Any | None = None,
        vpn_ipex: Any | None = None,
        start_scheduler: bool = True,
        clock: Callable[[], float] = time.time,
        sleep_func: Callable[[float], Any] = time.sleep,
        rotation_delay: float = 2.0,
        unchanged_retry_delays: tuple[float, ...] = (4.0, 6.0),
        fetch_error_retries: int = 2,
        fetch_error_delay: float = 2.0,
        cooldown_seconds: float = 10.0,
        health_interval: float = 15.0,
        scheduler_tick: float = 0.25,
    ) -> None:
        self.paths = paths or AppPaths.default()
        self.paths.ensure()
        self.tor = tor if tor is not None else TorManager(self.paths)
        self.ip_checker = ipex if ipex is not None else IpChecker(
            socks_host=getattr(self.tor, "socks_host", "127.0.0.1"),
            socks_port=getattr(self.tor, "socks_port", 9050),
        )
        self.vpn = vpn if vpn is not None else VpnManager(self.paths, tor=self.tor)
        self.vpn_ipex = (
            vpn_ipex if vpn_ipex is not None else VpnExitChecker(self.vpn)
        )
        self.chrome = (
            chrome if chrome is not None else ChromeManager(self.paths, vpn=self.vpn)
        )

        self._settings_store = SettingsStore(self.paths.settings_file)
        self._history_store = HistoryStore(self.paths.history_file)
        self._state_store = PersistentStateStore(self.paths.state_file)
        self.settings: AppSettings = self._settings_store.load()
        self._sync_chrome_backend()

        persisted = self._state_store.load()
        self._history: list[HistoryEntry] = self._history_store.load()
        self._identity_requests = persisted.identity_requests
        self._successful_changes = persisted.successful_changes
        self._previous: IpInfo | None = persisted.previous
        self._last_known: IpInfo | None = persisted.last_known
        self._last_rotation_at: float | None = persisted.last_rotation_at
        self._leak_check: dict[str, Any] | None = dict(persisted.leak_check) if persisted.leak_check else None

        self._clock = clock
        self._sleep_func = sleep_func
        self.rotation_delay = max(0.0, float(rotation_delay))
        self.unchanged_retry_delays = tuple(max(0.0, float(d)) for d in unchanged_retry_delays)
        self.fetch_error_retries = max(0, int(fetch_error_retries))
        self.fetch_error_delay = max(0.0, float(fetch_error_delay))
        self.cooldown_seconds = max(0.0, float(cooldown_seconds))
        self.health_interval = max(0.0, float(health_interval))
        self.scheduler_tick = max(0.005, float(scheduler_tick))

        self._lock = threading.RLock()
        self._op_lock = threading.Lock()
        self._listeners: list[Callable[[str, Any], None]] = []

        self._state = "stopped"
        self._error: str | None = None
        self._bootstrap: dict[str, Any] | None = None
        self._current: IpInfo | None = None
        self._next_rotation_at: float | None = None
        self._last_identity_at: float | None = None
        self._last_health_check: float | None = None
        self._unhealthy_checks = 0
        self._health_inflight = False
        self._rotation_inflight = False
        self._cancel_event = threading.Event()

        self._chrome_op_running = False
        self._leak_check_running = False
        self._leak_thread: threading.Thread | None = None
        self._diagnostics: dict[str, Any] | None = None
        self._diagnostics_running = False
        try:
            self._chrome_status = dict(self.chrome.status())
        except Exception:
            self._chrome_status = {
                "available": False, "name": "", "version": "", "path": "",
                "running": False, "pid_count": 0,
            }

        self._shutdown = False
        self._shutdown_event = threading.Event()
        self._scheduler_thread: threading.Thread | None = None
        if start_scheduler:
            self._scheduler_thread = threading.Thread(
                target=self._scheduler_loop, name="ntd-scheduler", daemon=True
            )
            self._scheduler_thread.start()

    def _sync_chrome_backend(self) -> None:
        setter = getattr(self.chrome, "set_backend", None)
        if setter is None:
            return
        try:
            setter(self.settings.backend)
        except Exception as exc:
            LOG.warning("Could not update Chrome backend context: %s", exc)

    def _context_current(self, backend: str, generation: threading.Event) -> bool:
        return (
            not self._shutdown and self.settings.backend == backend
            and generation is self._cancel_event
        )

    def _vpn_status(self) -> dict[str, Any]:
        try:
            raw = self.vpn.status()
        except Exception as exc:
            LOG.debug("Could not read VPN status: %s", exc)
            raw = None
        if isinstance(raw, dict):
            return {
                "provider": str(raw.get("provider") or "RiseupVPN"),
                "running": bool(raw.get("running", False)),
                "gateway": str(raw.get("gateway") or ""),
                "location": str(raw.get("location") or ""),
                "configured": bool(raw.get("configured", False)),
            }
        return {
            "provider": "RiseupVPN",
            "running": False,
            "gateway": "",
            "location": "",
            "configured": False,
        }

    # ------------------------------------------------------------------ events
    def add_listener(self, listener: Callable[[str, Any], None]) -> None:
        with self._lock:
            if listener not in self._listeners:
                self._listeners.append(listener)

    def remove_listener(self, listener: Callable[[str, Any], None]) -> None:
        with self._lock:
            if listener in self._listeners:
                self._listeners.remove(listener)

    def _emit(self, event: str, payload: Any = None) -> None:
        with self._lock:
            if self._shutdown:
                return
            listeners = list(self._listeners)
        for listener in listeners:
            try:
                listener(event, payload)
            except Exception:
                LOG.exception("Event listener failed for %s", event)

    def _emit_update(self) -> None:
        try:
            snap = self.snapshot()
        except Exception:
            LOG.exception("Could not build engine snapshot")
            return
        self._emit("update", snap)

    def _toast(self, message: str, kind: str = "info") -> None:
        self._emit("toast", {"message": message, "kind": kind})

    def _notify(self, title: str, body: str) -> None:
        self._emit("notify", {"title": title, "body": body})

    # ---------------------------------------------------------------- snapshot
    def snapshot(self) -> dict[str, Any]:
        """Return a consistent copy of all UI-facing state."""
        with self._lock:
            try:
                tor_running = bool(self.tor.is_running)
            except Exception:
                tor_running = False
            now = self._clock()
            backend = self.settings.backend
            cooldown_remaining = 0.0
            if backend != "vpn" and self._last_identity_at is not None:
                cooldown_remaining = max(
                    0.0, self.cooldown_seconds - max(0.0, now - self._last_identity_at)
                )
            return {
                "state": self._state,
                "error": self._error,
                "backend": backend,
                "vpn": self._vpn_status(),
                "bootstrap": dict(self._bootstrap) if self._bootstrap else None,
                "current": self._current,
                "previous": self._previous,
                "history": list(self._history),
                "interval_seconds": int(self.settings.interval_seconds),
                "next_rotation_at": self._next_rotation_at,
                "last_rotation_at": self._last_rotation_at,
                "last_identity_at": self._last_identity_at,
                "cooldown_remaining": cooldown_remaining,
                "identity_requests": self._identity_requests,
                "successful_changes": self._successful_changes,
                "settings": self.settings.to_dict(),
                "chrome": dict(self._chrome_status),
                "chrome_op_running": self._chrome_op_running,
                "leak_check": dict(self._leak_check) if self._leak_check else None,
                "leak_check_running": self._leak_check_running,
                "diagnostics": (
                    {
                        "checks": [dict(c) for c in self._diagnostics["checks"]],
                        "report": self._diagnostics["report"],
                        "generated_at": self._diagnostics["generated_at"],
                    }
                    if self._diagnostics
                    else None
                ),
                "diagnostics_running": self._diagnostics_running,
                "tor_running": tor_running,
                "now": now,
            }

    def state(self) -> str:
        with self._lock:
            return self._state

    def refresh_chrome_status(self) -> dict[str, Any]:
        try:
            status = dict(self.chrome.status())
        except Exception:
            return dict(self._chrome_status)
        with self._lock:
            changed = status != self._chrome_status
            self._chrome_status = status
        if changed:
            self._emit_update()
        return status

    # ------------------------------------------------------------- persistence
    def _save_state_locked(self) -> None:
        state = PersistentState(
            identity_requests=self._identity_requests,
            successful_changes=self._successful_changes,
            previous=self._previous,
            last_known=self._current or self._last_known,
            last_rotation_at=self._last_rotation_at,
            leak_check=dict(self._leak_check) if self._leak_check else None,
        )
        try:
            self._state_store.save(state)
        except Exception as exc:
            LOG.warning("Could not persist state: %s", exc)

    def _append_history(self, entry: HistoryEntry) -> None:
        try:
            self._history = self._history_store.append(entry)
        except Exception as exc:
            LOG.warning("Could not persist history: %s", exc)
            self._history = [entry, *self._history][: self._history_store.max_entries]

    # --------------------------------------------------------------- lifecycle
    def set_backend(self, value: str) -> str:
        """Persist an explicit backend choice only while protection is stopped."""
        backend = validate_backend(value)
        refusal = (
            "Stop protection before changing the network backend; "
            "the backend can only be changed while protection is stopped."
        )
        with self._lock:
            if self._state not in ("stopped", "error"):
                raise RuntimeError(refusal)
        with self._op_lock:
            with self._lock:
                if self._state not in ("stopped", "error"):
                    raise RuntimeError(refusal)
                was_error = self._state == "error"
                if was_error:
                    self._state = "stopping"
            if was_error:
                try:
                    self.tor.stop()
                except Exception as exc:
                    LOG.warning("Could not stop Tor while switching backend: %s", exc)
                try:
                    self.vpn.stop()
                except Exception as exc:
                    LOG.warning("Could not stop RiseupVPN while switching backend: %s", exc)
            with self._lock:
                self.settings.backend = backend
                self._cancel_event.set()
                self._cancel_event = threading.Event()
                try:
                    self._settings_store.save(self.settings)
                except Exception as exc:
                    LOG.warning("Could not persist network backend: %s", exc)
                self._current = None
                self._error = None
                self._leak_check = None
                self._diagnostics = None
                self._bootstrap = None
                self._next_rotation_at = None
                self._rotation_inflight = False
                self._unhealthy_checks = 0
                self._last_identity_at = None
                self._state = "stopped"
                self._save_state_locked()
        self._sync_chrome_backend()
        LOG.info(
            "Network backend set to %s.",
            "RiseupVPN" if backend == "vpn" else "Tor",
        )
        self._emit_update()
        return backend

    def start(self) -> bool:
        with self._lock:
            if self._shutdown or self._state not in ("stopped", "error"):
                return False
            stop_first = self._state == "error"
            backend = self.settings.backend
            cancel = threading.Event()
            self._cancel_event = cancel
            self._state = "starting"
            self._error = None
            self._next_rotation_at = None
            self._rotation_inflight = False
            self._unhealthy_checks = 0
            self._bootstrap = {
                "progress": 0,
                "tag": "starting",
                "summary": (
                    "Starting RiseupVPN" if backend == "vpn" else "Starting Tor"
                ),
                "done": False,
            }
        LOG.info("Starting protection.")
        self._emit_update()
        threading.Thread(
            target=self._start_worker, args=(cancel, stop_first),
            name="ntd-start", daemon=True,
        ).start()
        return True

    def restart(self) -> bool:
        with self._lock:
            if self._shutdown or self._state in ("starting", "stopping", "rotating"):
                return False
            old_cancel = self._cancel_event
            if old_cancel is not None:
                old_cancel.set()
            cancel = threading.Event()
            self._cancel_event = cancel
            backend = self.settings.backend
            self._state = "starting"
            self._error = None
            self._current = None
            self._next_rotation_at = None
            self._rotation_inflight = False
            self._unhealthy_checks = 0
            self._bootstrap = {
                "progress": 0,
                "tag": "starting",
                "summary": (
                    "Restarting RiseupVPN" if backend == "vpn" else "Restarting Tor"
                ),
                "done": False,
            }
        LOG.info(
            "Restarting %s connection.",
            "RiseupVPN" if backend == "vpn" else "Tor",
        )
        self._emit_update()
        threading.Thread(
            target=self._start_worker, args=(cancel, True),
            name="ntd-restart", daemon=True,
        ).start()
        return True

    def _on_bootstrap(self, status: BootstrapStatus) -> None:
        with self._lock:
            if self._state != "starting":
                return
            self._bootstrap = status.to_dict()
        self._emit_update()

    def _sleep(self, seconds: float, cancel: threading.Event) -> bool:
        if seconds <= 0:
            return not (cancel.is_set() or self._shutdown)
        if cancel.is_set() or self._shutdown:
            return False
        if self._sleep_func is time.sleep:
            end = time.monotonic() + seconds
            while True:
                remaining = end - time.monotonic()
                if remaining <= 0:
                    break
                if cancel.wait(min(0.1, remaining)) or self._shutdown:
                    return False
            return not (cancel.is_set() or self._shutdown)
        # Injected clocks (tests) advance instantly.
        self._sleep_func(seconds)
        return not (cancel.is_set() or self._shutdown)

    def _fetch_with_retries(
        self, cancel: threading.Event, checker: Any | None = None
    ) -> IpInfo:
        attempts = self.fetch_error_retries + 1
        source = self.ip_checker if checker is None else checker
        last_exc: Exception | None = None
        for index in range(attempts):
            if cancel.is_set() or self._shutdown:
                raise _OpCancelled()
            try:
                return source.fetch()
            except Exception as exc:
                last_exc = exc
                LOG.warning(
                    "Exit IP check failed (attempt %s/%s): %s",
                    index + 1, attempts, exc,
                )
                if index + 1 < attempts:
                    if self.fetch_error_delay > 0:
                        if not self._sleep(self.fetch_error_delay, cancel):
                            raise _OpCancelled()
        if isinstance(last_exc, IpCheckError):
            raise last_exc
        if last_exc is not None:
            raise IpCheckError(str(last_exc) or "Exit IP verification failed.")
        raise IpCheckError("Exit IP verification failed.")

    def _set_error_state(self, message: str, *, toast: str | None = None,
                         toast_kind: str = "error", stop_tor: bool = True,
                         stop_vpn: bool = False) -> None:
        if stop_tor:
            try:
                self.tor.stop()
            except Exception as exc:
                LOG.warning("Error stopping Tor after failure: %s", exc)
        if stop_vpn:
            try:
                self.vpn.stop()
            except Exception as exc:
                LOG.warning("Error stopping RiseupVPN after failure: %s", exc)
        with self._lock:
            if self._state == "stopping" or self._shutdown:
                return
            self._state = "error"
            self._error = message
            self._current = None
            self._next_rotation_at = None
            self._rotation_inflight = False
            self._bootstrap = None
            self._save_state_locked()
            LOG.error("%s", message)
            if toast:
                self._toast(toast, toast_kind)
        self._emit_update()

    def _start_worker_vpn_locked(
        self, cancel: threading.Event, stop_first: bool
    ) -> None:
        """Start the VPN backend while ``_op_lock`` is held; never use Tor."""
        try:
            if stop_first:
                self.vpn.stop()
            if cancel.is_set() or self._shutdown:
                return
            self.vpn.start(
                progress_cb=self._on_bootstrap,
                cancel_event=cancel,
                timeout=90.0,
            )
            if cancel.is_set() or self._shutdown:
                self.vpn.stop()
                return
            info = self._fetch_with_retries(cancel, self.vpn_ipex)
            if cancel.is_set() or self._shutdown:
                self.vpn.stop()
                return
        except _OpCancelled:
            try:
                self.vpn.stop()
            except Exception:
                pass
            return
        except Exception as exc:
            try:
                self.vpn.stop()
            except Exception:
                pass
            if cancel.is_set() or self._shutdown:
                return
            detail = str(exc) or "Could not connect through RiseupVPN."
            message = f"RiseupVPN connection failed: {detail}"
            self._set_error_state(
                message, toast=message, stop_tor=False
            )
            return

        cancelled = False
        with self._lock:
            if cancel.is_set() or self._state == "stopping" or self._shutdown:
                cancelled = True
            else:
                now = self._clock()
                self._current = info
                self._last_known = info
                self._state = "connected"
                self._error = None
                self._bootstrap = {
                    "progress": 100,
                    "tag": "done",
                    "summary": "Connected through RiseupVPN",
                    "done": True,
                }
                self._next_rotation_at = now + float(self.settings.interval_seconds)
                self._last_health_check = now
                self._unhealthy_checks = 0
                self._rotation_inflight = False
                entry = HistoryEntry(
                    timestamp=now,
                    ip=info.ip,
                    previous_ip="",
                    changed=False,
                    trigger="initial",
                    identity_requested=False,
                    is_tor=info.is_tor,
                    country_code=info.country_code,
                    country=info.country,
                    city=info.city,
                    region=info.region,
                    backend="vpn",
                )
                self._append_history(entry)
                self._save_state_locked()
                LOG.info(
                    "Protection active. RiseupVPN exit IP %s (%s).",
                    info.ip,
                    info.location_label,
                )
                self._toast(
                    "Connected through RiseupVPN. "
                    f"Exit IP {info.ip} · {info.location_label}.",
                    "success",
                )
        if cancelled:
            try:
                self.vpn.stop()
            except Exception:
                pass
            return
        self._emit_update()

    def _start_worker(self, cancel: threading.Event, stop_first: bool) -> None:
        with self._op_lock:
            if cancel.is_set() or self._shutdown:
                return
            with self._lock:
                backend = self.settings.backend
            if backend == "vpn":
                self._start_worker_vpn_locked(cancel, stop_first)
                return
            try:
                if stop_first:
                    self.tor.stop()
                if cancel.is_set() or self._shutdown:
                    return
                self.tor.start(
                    progress_cb=self._on_bootstrap,
                    cancel_event=cancel,
                    timeout=90.0,
                )
                if cancel.is_set() or self._shutdown:
                    self.tor.stop()
                    return
                info = self._fetch_with_retries(cancel)
                if cancel.is_set() or self._shutdown:
                    self.tor.stop()
                    return
            except _OpCancelled:
                try:
                    self.tor.stop()
                except Exception:
                    pass
                return
            except TorCancelled as exc:
                LOG.info("Tor start cancelled: %s", exc)
                try:
                    self.tor.stop()
                except Exception:
                    pass
                return
            except Exception as exc:
                try:
                    self.tor.stop()
                except Exception:
                    pass
                if cancel.is_set() or self._shutdown:
                    return
                message = str(exc) or "Could not connect to Tor."
                self._set_error_state(
                    message, toast=f"Could not connect to Tor. {message}", stop_tor=False
                )
                return

            cancelled = False
            with self._lock:
                if cancel.is_set() or self._state == "stopping" or self._shutdown:
                    cancelled = True
                else:
                    now = self._clock()
                    self._current = info
                    self._last_known = info
                    self._state = "connected"
                    self._error = None
                    self._bootstrap = {
                        "progress": 100,
                        "tag": "done",
                        "summary": "Connected through Tor",
                        "done": True,
                    }
                    self._next_rotation_at = now + float(self.settings.interval_seconds)
                    self._last_health_check = now
                    self._unhealthy_checks = 0
                    self._rotation_inflight = False
                    entry = HistoryEntry(
                        timestamp=now,
                        ip=info.ip,
                        previous_ip="",
                        changed=False,
                        trigger="initial",
                        identity_requested=False,
                        is_tor=info.is_tor,
                        country_code=info.country_code,
                        country=info.country,
                        city=info.city,
                        region=info.region,
                        backend="tor",
                    )
                    self._append_history(entry)
                    self._save_state_locked()
                    LOG.info(
                        "Protection active. Tor exit IP %s (%s).",
                        info.ip, info.location_label,
                    )
                    # Emit the toast while still holding the state lock so
                    # observers that wait for state == "connected" can rely on
                    # the matching toast already having been delivered.
                    self._toast(
                        f"Connected through Tor. Exit IP {info.ip} · {info.location_label}.",
                        "success",
                    )
            if cancelled:
                try:
                    self.tor.stop()
                except Exception:
                    pass
                return
            self._emit_update()

    def stop(self) -> bool:
        with self._lock:
            if self._state == "stopped":
                return False
            if self._state == "stopping":
                return True
            self._cancel_event.set()
            self._cancel_event = threading.Event()
            self._state = "stopping"
            self._next_rotation_at = None
            LOG.info("Stopping protection.")
        self._emit_update()
        threading.Thread(
            target=self._stop_worker, name="ntd-stop", daemon=True
        ).start()
        return True

    def _stop_active_backend(self, *, report: bool = False) -> None:
        with self._lock:
            backend = self.settings.backend
        if backend == "vpn":
            try:
                self.vpn.stop()
            except Exception as exc:
                if report:
                    LOG.warning("RiseupVPN stop reported: %s", exc)
        else:
            try:
                self.tor.stop()
            except Exception as exc:
                if report:
                    LOG.warning("Tor stop reported: %s", exc)

    def _stop_worker(self) -> None:
        self._stop_active_backend(report=True)
        acquired = self._op_lock.acquire(timeout=6.0)
        try:
            if self._state in ("stopping", "error"):
                self._stop_active_backend()
            with self._lock:
                self._current = None
                self._next_rotation_at = None
                self._rotation_inflight = False
                self._state = "stopped"
                self._error = None
                self._bootstrap = None
                self._unhealthy_checks = 0
            LOG.info("Protection stopped.")
            self._emit_update()
        finally:
            if acquired:
                self._op_lock.release()

    # ---------------------------------------------------------------- rotation
    def request_rotation(self, trigger: str = "manual") -> bool:
        if trigger not in ("manual", "auto"):
            trigger = "manual"
        cooldown_wait: float | None = None
        should_return = False
        with self._lock:
            if self._state != "connected" or self._current is None or self._rotation_inflight:
                if self._state not in ("starting", "rotating", "stopping"):
                    if trigger == "manual":
                        self._emit(
                            "toast",
                            {"message": "Start protection before changing identity.", "kind": "warning"},
                        )
                return False
            now = self._clock()
            backend = self.settings.backend
            if backend != "vpn" and self._last_identity_at is not None:
                elapsed = now - self._last_identity_at
                if elapsed < self.cooldown_seconds:
                    remaining = self.cooldown_seconds - elapsed
                    if trigger == "auto":
                        self._next_rotation_at = now + remaining
                        cooldown_wait = remaining
                        should_return = True
                    else:
                        self._toast(
                            f"NEWNYM rate limit: wait {math.ceil(remaining)}s before changing identity again.",
                            "warning",
                        )
                        should_return = True
                        cooldown_wait = None
            if not should_return:
                cancel = threading.Event()
                self._cancel_event = cancel
                self._state = "rotating"
                self._rotation_inflight = True
                self._error = None
                self._next_rotation_at = None
        if should_return:
            if cooldown_wait is not None:
                LOG.info("Automatic rotation deferred for %.1fs by NEWNYM cooldown.", cooldown_wait)
                self._emit_update()
            return False
        if trigger == "auto":
            LOG.info("Automatic rotation interval reached.")
        else:
            LOG.info("Manual rotation requested.")
        self._emit_update()
        threading.Thread(
            target=self._rotation_worker, args=(trigger, cancel),
            name="ntd-rotation", daemon=True,
        ).start()
        return True

    def _verify_after_newnym(self, old_ip: str, cancel: threading.Event) -> tuple[IpInfo, bool]:
        delays = self.unchanged_retry_delays
        checks = max(2, len(delays) + 1)
        last_info: IpInfo | None = None
        for index in range(checks):
            if cancel.is_set() or self._shutdown:
                raise _OpCancelled()
            info = self._fetch_with_retries(cancel)
            last_info = info
            if info.ip != old_ip:
                return info, True
            if index < checks - 1:
                delay = delays[index] if index < len(delays) else 0.0
                if delay > 0 and not self._sleep(delay, cancel):
                    raise _OpCancelled()
        if last_info is None:
            raise IpCheckError("No exit IP verification result.")
        return last_info, False

    def _rotation_worker_vpn_locked(
        self, trigger: str, cancel: threading.Event
    ) -> None:
        """Switch RiseupVPN gateways and verify a different exit; no Tor fallback."""
        with self._lock:
            old_info = self._current
            if old_info is None:
                message = "RiseupVPN rotation failed: no current exit IP is available."
                self._set_error_state(
                    message, toast=message, stop_tor=False, stop_vpn=True
                )
                return
            old_ip = old_info.ip

        delays = self.unchanged_retry_delays
        attempts = len(delays) + 1
        info: IpInfo | None = None
        changed = False
        for index in range(attempts):
            if cancel.is_set() or self._shutdown:
                return
            if index > 0:
                if self._state == "stopping":
                    return
            try:
                self.vpn.switch_gateway(cancel_event=cancel)
            except Exception as exc:
                if cancel.is_set() or self._shutdown:
                    return
                message = f"RiseupVPN gateway switch failed: {exc}"
                self._set_error_state(
                    message, toast=message, stop_tor=False, stop_vpn=True
                )
                return

            with self._lock:
                if cancel.is_set() or self._state == "stopping" or self._shutdown:
                    return
                self._identity_requests += 1
                self._save_state_locked()
            LOG.info(
                "RiseupVPN gateway switched (identity request #%s).",
                self._identity_requests,
            )
            self._emit_update()

            try:
                current_info = self._fetch_with_retries(cancel, self.vpn_ipex)
            except _OpCancelled:
                return
            except Exception as exc:
                if cancel.is_set() or self._shutdown:
                    return
                message = f"RiseupVPN rotation failed: {exc}"
                self._set_error_state(
                    message, toast=message, stop_tor=False, stop_vpn=True
                )
                return

            info = current_info
            if info.ip != old_ip:
                changed = True
                break
            changed = False
            if index < attempts - 1:
                delay = delays[index] if index < len(delays) else 0.0
                if delay > 0 and not self._sleep(delay, cancel):
                    return
            if cancel.is_set() or self._state == "stopping" or self._shutdown:
                return

        if info is None:
            message = "RiseupVPN rotation failed: no exit IP verification result."
            self._set_error_state(
                message, toast=message, stop_tor=False, stop_vpn=True
            )
            return

        cancelled = False
        with self._lock:
            if cancel.is_set() or self._state == "stopping" or self._shutdown:
                cancelled = True
            else:
                now = self._clock()
                self._current = info
                self._last_known = info
                self._previous = old_info
                if changed:
                    self._successful_changes += 1
                self._last_rotation_at = now
                self._next_rotation_at = now + float(self.settings.interval_seconds)
                entry = HistoryEntry(
                    timestamp=now,
                    ip=info.ip,
                    previous_ip=old_ip,
                    changed=changed,
                    trigger=trigger,
                    identity_requested=True,
                    is_tor=info.is_tor,
                    country_code=info.country_code,
                    country=info.country,
                    city=info.city,
                    region=info.region,
                    backend="vpn",
                )
                self._append_history(entry)
                self._state = "connected"
                self._error = None
                self._rotation_inflight = False
                self._last_health_check = now
                self._unhealthy_checks = 0
                self._save_state_locked()
                chrome_running = False
                try:
                    chrome_running = bool(self.chrome.is_running())
                except Exception:
                    chrome_running = False
                if changed:
                    LOG.info(
                        "RiseupVPN exit IP changed: %s -> %s (%s).",
                        old_ip,
                        info.ip,
                        info.location_label,
                    )
                    self._toast(
                        "Exit IP changed through RiseupVPN to "
                        f"{info.ip} · {info.location_label}.",
                        "success",
                    )
                    self._notify(
                        "RiseupVPN exit IP changed",
                        f"{info.ip} — {info.location_label}",
                    )
                    if chrome_running:
                        self._toast(
                            "Chrome may keep old connections on the previous "
                            "RiseupVPN gateway. Reload the tab or open a new tab "
                            "to use the new exit.",
                            "warning",
                        )
                else:
                    LOG.warning(
                        "RiseupVPN exit IP unchanged after gateway switches (%s); "
                        "provider gateways may share an exit.",
                        info.ip,
                    )
                    self._toast(
                        "Exit IP unchanged after switching RiseupVPN gateway "
                        f"({info.ip}). Provider gateways may share an exit; "
                        "wait before trying again.",
                        "warning",
                    )
        if cancelled:
            return
        self._emit_update()

    def _rotation_worker(self, trigger: str, cancel: threading.Event) -> None:
        with self._op_lock:
            if cancel.is_set() or self._shutdown:
                return
            with self._lock:
                backend = self.settings.backend
            if backend == "vpn":
                self._rotation_worker_vpn_locked(trigger, cancel)
                return
            with self._lock:
                old_info = self._current
                if old_info is None:
                    self._set_error_state(
                        "Rotation failed: no current exit IP is available.", stop_tor=False
                    )
                    return
                old_ip = old_info.ip
                self._last_identity_at = self._clock()

            try:
                self.tor.signal_newnym()
            except Exception as exc:
                if cancel.is_set() or self._shutdown:
                    return
                message = f"NEWNYM signal failed: {exc}"
                self._set_error_state(
                    message, toast=f"Identity change failed: {exc}", stop_tor=True
                )
                return

            with self._lock:
                if cancel.is_set() or self._state == "stopping" or self._shutdown:
                    return
                self._identity_requests += 1
                self._save_state_locked()
            LOG.info("Tor accepted NEWNYM (identity request #%s).", self._identity_requests)
            self._emit_update()

            if self.rotation_delay > 0:
                if not self._sleep(self.rotation_delay, cancel):
                    return
            if cancel.is_set() or self._state == "stopping" or self._shutdown:
                return

            try:
                info, changed = self._verify_after_newnym(old_ip, cancel)
            except _OpCancelled:
                return
            except Exception as exc:
                if cancel.is_set() or self._shutdown:
                    return
                message = f"Rotation failed: {exc}"
                self._set_error_state(message, toast=message, stop_tor=True)
                return

            cancelled = False
            with self._lock:
                if cancel.is_set() or self._state == "stopping" or self._shutdown:
                    cancelled = True
                else:
                    now = self._clock()
                    self._current = info
                    self._last_known = info
                    self._previous = old_info
                    if changed:
                        self._successful_changes += 1
                    self._last_rotation_at = now
                    self._next_rotation_at = now + float(self.settings.interval_seconds)
                    entry = HistoryEntry(
                        timestamp=now,
                        ip=info.ip,
                        previous_ip=old_ip,
                        changed=changed,
                        trigger=trigger,
                        identity_requested=True,
                        is_tor=info.is_tor,
                        country_code=info.country_code,
                        country=info.country,
                        city=info.city,
                        region=info.region,
                    )
                    self._append_history(entry)
                    self._state = "connected"
                    self._error = None
                    self._rotation_inflight = False
                    self._last_health_check = now
                    self._unhealthy_checks = 0
                    self._save_state_locked()
                    # Deliver notifications before publishing the connected
                    # state; see the matching comment in _start_worker.
                    chrome_running = False
                    try:
                        chrome_running = bool(self.chrome.is_running())
                    except Exception:
                        chrome_running = False
                    if changed:
                        LOG.info(
                            "Exit IP changed: %s -> %s (%s).",
                            old_ip, info.ip, info.location_label,
                        )
                        self._toast(
                            f"Exit IP changed to {info.ip} · {info.location_label}.",
                            "success",
                        )
                        self._notify(
                            "Tor exit IP changed",
                            f"{info.ip} — {info.location_label}",
                        )
                        if chrome_running:
                            self._toast(
                                "Chrome may keep old connections on the previous exit. "
                                "Reload the tab or open a new tab to use the new IP.",
                                "warning",
                            )
                    else:
                        LOG.warning(
                            "Exit IP unchanged after NEWNYM (%s); Tor may have reused an exit.",
                            info.ip,
                        )
                        self._toast(
                            f"Exit IP unchanged after NEWNYM ({info.ip}). "
                            "Tor may reuse an exit; wait before trying again.",
                            "warning",
                        )
            if cancelled:
                return
            self._emit_update()

    def apply_interval(self, value: Any) -> int:
        seconds = validate_interval(value)
        with self._lock:
            self.settings.interval_seconds = seconds
            try:
                self._settings_store.save(self.settings)
            except Exception as exc:
                LOG.warning("Could not persist rotation interval: %s", exc)
            if self._state == "connected":
                self._next_rotation_at = self._clock() + float(seconds)
            LOG.info("Rotation interval set to %s seconds.", seconds)
        self._emit_update()
        return seconds

    def update_setting(self, key: str, value: Any) -> None:
        if key not in ("notifications", "background_on_close", "launch_url"):
            raise KeyError(key)
        if key in ("notifications", "background_on_close"):
            if not isinstance(value, bool):
                raise ValueError(f"{key} must be true or false.")
            normalised: Any = value
        else:
            if not isinstance(value, str):
                raise ValueError("Launch URL must be text.")
            url = value.strip()
            if not url.startswith(("https://", "http://")):
                raise ValueError("Launch URL must start with http:// or https://.")
            normalised = url
        with self._lock:
            setattr(self.settings, key, normalised)
            try:
                self._settings_store.save(self.settings)
            except Exception as exc:
                LOG.warning("Could not persist setting %s: %s", key, exc)
        LOG.info("Setting %s updated.", key)
        self._emit_update()

    def clear_history(self) -> None:
        with self._lock:
            self._history = []
            try:
                self._history_store.clear()
            except Exception as exc:
                LOG.warning("Could not clear history file: %s", exc)
            self._identity_requests = 0
            self._successful_changes = 0
            self._previous = None
            self._last_rotation_at = None
            self._save_state_locked()
        LOG.info("History and rotation counters cleared.")
        self._emit_update()

    # ------------------------------------------------------------------ Chrome
    def launch_chrome(self) -> bool:
        with self._lock:
            backend = self.settings.backend
            if self._shutdown or self._state != "connected" or self._current is None:
                allowed = False
                busy = False
            elif self._chrome_op_running:
                allowed = False
                busy = True
            else:
                self._chrome_op_running = True
                allowed = True
                busy = False
                url = self.settings.launch_url
                exit_ip = self._current.ip
        if not allowed:
            if busy:
                self._toast("Chrome is already being launched.", "info")
            elif backend == "vpn":
                self._toast(
                    "Start RiseupVPN protection before launching Chrome. "
                    "The browser must never connect outside the RiseupVPN tunnel.",
                    "warning",
                )
            else:
                self._toast(
                    "Start protection before launching Chrome. "
                    "The browser must never connect outside Tor.",
                    "warning",
                )
            return False
        self._emit_update()
        threading.Thread(
            target=self._launch_chrome_worker, args=(url, exit_ip, backend),
            name="ntd-chrome-launch", daemon=True,
        ).start()
        return True

    def _launch_chrome_worker(
        self, url: str, exit_ip: str, backend: str = "tor"
    ) -> None:
        try:
            if backend == "vpn":
                result = self.chrome.launch(url, via_vpn=True)
            else:
                result = self.chrome.launch(url)
            name = str(self._chrome_status.get("name") or "Google Chrome")
            reused = bool(result.get("reused")) if isinstance(result, dict) else False
            if backend == "vpn":
                if reused:
                    message = (
                        f"{name} is already open in the isolated RiseupVPN "
                        "browser profile."
                    )
                else:
                    message = (
                        f"{name} launched in an isolated profile through RiseupVPN "
                        f"({exit_ip}). Do not open your normal Chrome profile for "
                        "this session."
                    )
            elif reused:
                message = f"{name} is already open in the isolated Tor profile."
            else:
                message = (
                    f"{name} launched in an isolated profile through Tor "
                    f"({exit_ip}). Do not open your normal Chrome profile for this session."
                )
            LOG.info(message)
            self._toast(message, "success")
        except Exception as exc:
            LOG.error("Chrome launch failed: %s", exc)
            self._toast(f"Chrome launch failed: {exc}", "error")
        finally:
            try:
                status = dict(self.chrome.status())
                with self._lock:
                    self._chrome_status = status
            except Exception:
                pass
            with self._lock:
                self._chrome_op_running = False
            self._emit_update()

    def run_leak_check(self) -> bool:
        with self._lock:
            backend = self.settings.backend
            if self._shutdown or self._state != "connected" or self._current is None:
                allowed = False
                busy = False
            elif self._leak_check_running:
                allowed = False
                busy = True
            else:
                allowed = True
                busy = False
                self._leak_check_running = True
                exit_ip = self._current.ip
                generation = self._cancel_event
        if not allowed:
            if not busy:
                if backend == "vpn":
                    self._toast(
                        "Start RiseupVPN protection before running a leak check.",
                        "warning",
                    )
                else:
                    self._toast(
                        "Start protection before running a leak check.",
                        "warning",
                    )
            return False
        self._emit_update()
        thread = threading.Thread(
            target=self._leak_check_worker, args=(exit_ip, backend, generation),
            name="ntd-leak-check", daemon=True,
        )
        with self._lock:
            if self._shutdown:
                self._leak_check_running = False
                return False
            self._leak_thread = thread
            thread.start()
        return True

    def _leak_check_worker(
        self, exit_ip: str, backend: str, generation: threading.Event
    ) -> None:
        try:
            with self._lock:
                if not self._context_current(backend, generation):
                    return
            if backend == "vpn":
                result = self.chrome.run_leak_check(
                    tor_exit_ip=None, via_vpn=True, expected_exit_ip=exit_ip
                )
            else:
                result = self.chrome.run_leak_check(tor_exit_ip=exit_ip)
            data = result.to_dict() if hasattr(result, "to_dict") else dict(result)
            with self._lock:
                if (not self._context_current(backend, generation)
                        or self._state != "connected"):
                    return
                self._leak_check = data
                self._save_state_locked()
                self._leak_result_toast(data, exit_ip, backend)
        except Exception as exc:
            with self._lock:
                if self._context_current(backend, generation):
                    LOG.error("Leak check failed: %s", exc)
                    self._toast(f"Leak check failed: {exc}", "error")
        finally:
            with self._lock:
                self._leak_check_running = False
            self._emit_update()

    def _leak_result_toast(self, data: dict[str, Any], exit_ip: str, backend: str) -> None:
        """Publish only while the caller holds the lifecycle lock."""
        if data.get("passed"):
            LOG.info("Leak check passed: %s", data.get("summary", ""))
            if backend == "vpn":
                message = (
                    "Leak check passed: Chrome exit matches RiseupVPN "
                    f"({data.get('chrome_ip') or exit_ip})."
                )
            elif data.get("exit_matches_tor") is False:
                message = (
                    "Leak check passed: Chrome is on a different verified Tor exit "
                    f"({data.get('chrome_ip')}) than the app ({exit_ip})."
                )
            else:
                message = (
                    "Leak check passed: Chrome exit matches Tor "
                    f"({data.get('chrome_ip') or exit_ip})."
                )
            self._toast(message, "success")
        else:
            LOG.warning("Leak check found issues: %s", data.get("summary", ""))
            self._toast(
                f"Leak check found issues: {data.get('summary', 'review the details')}",
                "warning",
            )

    # ------------------------------------------------------------- diagnostics
    def run_diagnostics(self) -> bool:
        with self._lock:
            if self._shutdown or self._diagnostics_running:
                return False
            self._diagnostics_running = True
            backend, generation = self.settings.backend, self._cancel_event
        self._emit_update()
        threading.Thread(
            target=self._diagnostics_worker, args=(backend, generation),
            name="ntd-diagnostics", daemon=True
        ).start()
        return True

    def _diagnostics_worker(self, backend: str, generation: threading.Event) -> None:
        checks: list[DiagnosticCheck] = []
        try:
            with self._lock:
                if not self._context_current(backend, generation):
                    return
            sources = (
                (self.vpn, self.chrome)
                if backend == "vpn"
                else (self.tor, self.chrome)
            )
            for source in sources:
                try:
                    checks.extend(source.build_diagnostics())
                except Exception as exc:
                    LOG.warning("Diagnostics provider failed: %s", exc)
            with self._lock:
                current = self._current
                state = self._state
                identity = self._identity_requests
                changes = self._successful_changes
                leak = dict(self._leak_check) if self._leak_check else None
                error = self._error
                interval = self.settings.interval_seconds
                prev = self._previous
            if current is not None:
                if backend == "vpn":
                    exit_status = "ok" if current.is_tor is False else "warn"
                    exit_detail = (
                        f"{current.ip} — {current.location_label} "
                        "(RiseupVPN tunnel exit; source: "
                        f"{current.source or 'unknown'})"
                    )
                else:
                    exit_status = "ok" if current.is_tor is not False else "warn"
                    exit_detail = (
                        f"{current.ip} — {current.location_label} "
                        f"(Tor verified: {current.is_tor}, "
                        f"source: {current.source or 'unknown'})"
                    )
                checks.append(
                    DiagnosticCheck("Exit IP", exit_status, exit_detail)
                )
            else:
                checks.append(
                    DiagnosticCheck(
                        "Exit IP", "warn", "No verified exit IP in the current session"
                    )
                )
            if state == "connected":
                control_status = "ok"
            elif state in ("starting", "rotating"):
                control_status = "info"
            else:
                control_status = "error" if state == "error" else "info"
            if backend == "vpn":
                control_detail = (
                    f"Application state: {state}; RiseupVPN isolated namespace worker"
                    + (f"; error: {error}" if error else "")
                )
                counters_detail = (
                    f"{identity} RiseupVPN gateway switches accepted; "
                    f"{changes} verified IP changes; interval {interval}s"
                    + (f"; previous IP {prev.ip}" if prev else "")
                )
            else:
                control_detail = (
                    f"Application state: {state}; control port 127.0.0.1:9051"
                    + (f"; error: {error}" if error else "")
                )
                counters_detail = (
                    f"{identity} identity requests accepted; "
                    f"{changes} verified IP changes; interval {interval}s"
                    + (f"; previous IP {prev.ip}" if prev else "")
                )
            checks.append(
                DiagnosticCheck(
                    "Control connection",
                    control_status,
                    control_detail,
                )
            )
            checks.append(
                DiagnosticCheck(
                    "Rotation counters",
                    "info",
                    counters_detail,
                )
            )
            if leak:
                checks.append(
                    DiagnosticCheck(
                        "Chrome leak check",
                        "ok" if leak.get("passed") else "warn",
                        f"{leak.get('summary', '')} "
                        f"(Chrome IP: {leak.get('chrome_ip') or 'unknown'})",
                    )
                )
            else:
                checks.append(
                    DiagnosticCheck(
                        "Chrome leak check", "info",
                        "Not run yet. Use Check Chrome leaks when connected.",
                    )
                )
            generated_at = self._clock()
            report = build_diagnostics_report(
                checks,
                generated_at=generated_at,
                app_version=__version__,
                backend=backend,
            )
            diagnostics = {
                "checks": [c.to_dict() for c in checks],
                "report": report,
                "generated_at": generated_at,
            }
            with self._lock:
                if self._context_current(backend, generation):
                    self._diagnostics = diagnostics
            LOG.info("Diagnostics report generated.")
        except Exception as exc:
            LOG.exception("Diagnostics generation failed: %s", exc)
            self._toast(f"Diagnostics failed: {exc}", "error")
        finally:
            with self._lock:
                self._diagnostics_running = False
            self._emit_update()

    # ---------------------------------------------------------------- scheduler
    def _health_due(self, now: float) -> bool:
        if self.health_interval <= 0:
            return True
        if self._last_health_check is None:
            return True
        return (now - self._last_health_check) >= self.health_interval

    def _perform_vpn_health_check(self) -> None:
        with self._lock:
            if self._state != "connected" or self._shutdown:
                return
            generation = self._cancel_event
        try:
            health = self.vpn.health()
        except Exception as exc:
            health = VpnHealth(False, False, f"Health check failed: {exc}")
        failed_message: str | None = None
        with self._op_lock:
            with self._lock:
                if (
                    self._state != "connected"
                    or self._shutdown
                    or generation is not self._cancel_event
                ):
                    return
                self._last_health_check = self._clock()
                if bool(getattr(health, "healthy", False)):
                    self._unhealthy_checks = 0
                    return
                detail = (
                    getattr(health, "detail", "")
                    or "RiseupVPN tunnel is not established"
                )
                failed_message = f"RiseupVPN connection lost: {detail}"
                self._state = "error"
                self._error = failed_message
                self._current = None
                self._next_rotation_at = None
                self._rotation_inflight = False
                self._bootstrap = None
                self._unhealthy_checks = 0
                self._save_state_locked()
            try:
                self.vpn.stop()
            except Exception as exc:
                LOG.warning("Could not stop RiseupVPN after health failure: %s", exc)
        LOG.error("%s", failed_message or "RiseupVPN health failure")
        if failed_message:
            self._toast(failed_message, "error")
        self._emit_update()

    def _perform_health_check(self) -> None:
        with self._lock:
            if self._state != "connected" or self._shutdown:
                return
            backend = self.settings.backend
        if backend == "vpn":
            self._perform_vpn_health_check()
            return
        with self._lock:
            if self._state != "connected" or self._shutdown:
                return
            generation = self._cancel_event
        try:
            health: TorHealth = self.tor.health()
        except Exception as exc:
            health = TorHealth(
                False, False, False, False, 0, f"Health check failed: {exc}"
            )
        failed_message: str | None = None
        # Serialize destructive failure cleanup with start/restart/rotation.
        # The cancellation token also identifies the lifecycle that was checked.
        with self._op_lock:
            with self._lock:
                if (self._state != "connected" or self._shutdown
                        or generation is not self._cancel_event):
                    return
                self._last_health_check = self._clock()
                if health.healthy:
                    self._unhealthy_checks = 0
                    return
                detail = health.detail or "Tor circuit is not established"
                if health.alive:
                    self._unhealthy_checks += 1
                    if self._unhealthy_checks < 3:
                        LOG.warning("Tor health check %s/3 failed: %s",
                                    self._unhealthy_checks, detail)
                        return
                failed_message = f"Tor connection lost: {detail}"
                self._state = "error"
                self._error = failed_message
                self._current = None
                self._next_rotation_at = None
                self._rotation_inflight = False
                self._bootstrap = None
                self._unhealthy_checks = 0
                self._save_state_locked()
            try:
                self.tor.stop()
            except Exception as exc:
                LOG.warning("Could not stop Tor after health failure: %s", exc)
        LOG.error("%s", failed_message or "Tor health failure")
        if failed_message:
            self._toast(failed_message, "error")
        self._emit_update()

    def _scheduler_iteration(self) -> None:
        health_due = False
        with self._lock:
            if self._state != "connected" or self._shutdown:
                return
            now = self._clock()
            if not self._health_inflight and self._health_due(now):
                self._health_inflight = True
                health_due = True
        if health_due:
            try:
                self._perform_health_check()
            finally:
                with self._lock:
                    self._health_inflight = False
        with self._lock:
            if self._state != "connected" or self._shutdown:
                return
            now = self._clock()
            due = (
                self._next_rotation_at is not None
                and now >= self._next_rotation_at
                and not self._rotation_inflight
            )
        if due:
            self.request_rotation("auto")

    def _scheduler_loop(self) -> None:
        while not self._shutdown_event.wait(self.scheduler_tick):
            try:
                self._scheduler_iteration()
            except Exception:
                LOG.exception("Scheduler iteration failed")

    # ------------------------------------------------------------------ cleanup
    def shutdown(self) -> None:
        """Stop timers, Tor and RiseupVPN. Safe to call from the UI on exit."""
        with self._lock:
            if self._shutdown:
                return
            self._shutdown = True
            self._cancel_event.set()
        self._shutdown_event.set()
        cancel_probes = getattr(self.chrome, "cancel_leak_checks", None)
        if cancel_probes is not None:
            try:
                cancel_probes()
            except Exception:
                LOG.exception("Could not cancel temporary Chrome probes")
        try:
            self.vpn.stop()
        except Exception as exc:
            LOG.warning("RiseupVPN stop during shutdown failed: %s", exc)
        try:
            self.tor.stop()
        except Exception as exc:
            LOG.warning("Tor stop during shutdown failed: %s", exc)
        thread = self._scheduler_thread
        if (
            thread is not None
            and thread.is_alive()
            and thread is not threading.current_thread()
        ):
            thread.join(timeout=1.5)
        leak_thread = self._leak_thread
        if leak_thread is not None and leak_thread is not threading.current_thread():
            leak_thread.join(timeout=2.0)
        with self._lock:
            self._current = None
            self._next_rotation_at = None
            self._state = "stopped"
            self._rotation_inflight = False
            self._bootstrap = None
        try:
            self._save_state_locked()
        except Exception:
            pass
