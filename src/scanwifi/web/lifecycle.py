"""Desktop app lifecycle: frontend presence tracking and coordinated shutdown."""

from __future__ import annotations

import contextlib
import logging
import threading
import time
from collections.abc import Callable

LOGGER = logging.getLogger(__name__)


class AppLifecycle:
    """Tracks open frontend clients and exits when the last one closes.

    Only active when a desktop exit callback is supplied. In CLI/server mode it
    is a no-op so development servers are never stopped by browser events.
    """

    def __init__(
        self,
        exit_callback: Callable[[], None] | None = None,
        *,
        leave_grace_seconds: float = 3.0,
        stale_seconds: float = 600.0,
        exit_delay_seconds: float = 0.35,
        watchdog_interval_seconds: float = 5.0,
        startup_idle_seconds: float = 90.0,
    ) -> None:
        self._exit_callback = exit_callback
        self._leave_grace_seconds = leave_grace_seconds
        self._stale_seconds = stale_seconds
        self._exit_delay_seconds = exit_delay_seconds
        self._watchdog_interval_seconds = watchdog_interval_seconds
        self._startup_idle_seconds = startup_idle_seconds

        self._lock = threading.Lock()
        self._clients: dict[str, float] = {}
        self._had_clients = False
        self._timer: threading.Timer | None = None
        self._startup_timer: threading.Timer | None = None
        self._exit_requested = False
        self._stop_watchdog = threading.Event()
        self._watchdog: threading.Thread | None = None

        if self._exit_callback is not None:
            self._watchdog = threading.Thread(
                target=self._watchdog_loop,
                name="scanwifi-lifecycle",
                daemon=True,
            )
            self._watchdog.start()
            if self._startup_idle_seconds > 0:
                startup_timer = threading.Timer(
                    self._startup_idle_seconds,
                    self._startup_idle_exit,
                )
                startup_timer.daemon = True
                startup_timer.name = "scanwifi-startup-idle"
                self._startup_timer = startup_timer
                startup_timer.start()

    @property
    def available(self) -> bool:
        return self._exit_callback is not None

    def _cancel_timer_locked(self) -> None:
        timer = self._timer
        if timer is not None:
            timer.cancel()
            self._timer = None

    def _cancel_startup_timer_locked(self) -> None:
        timer = self._startup_timer
        if timer is not None:
            timer.cancel()
            self._startup_timer = None

    def _startup_idle_exit(self) -> None:
        """Stop backend if no frontend ever connected after an on-demand start."""
        with self._lock:
            self._startup_timer = None
            if self._exit_requested or self._had_clients:
                return
            self._schedule_exit_locked(self._exit_delay_seconds)

    def _prune_locked(self, now: float) -> bool:
        expired = [
            client_id
            for client_id, last_seen in self._clients.items()
            if now - last_seen > self._stale_seconds
        ]
        for client_id in expired:
            del self._clients[client_id]
        return bool(expired)

    def _schedule_exit_locked(self, delay: float) -> None:
        if self._exit_requested or self._exit_callback is None:
            return
        self._cancel_timer_locked()
        timer = threading.Timer(delay, self._fire_exit)
        timer.daemon = True
        timer.name = "scanwifi-exit"
        self._timer = timer
        timer.start()

    def _fire_exit(self) -> None:
        with self._lock:
            self._timer = None
            if self._exit_requested:
                return
            self._exit_requested = True
            self._clients.clear()
            self._cancel_startup_timer_locked()
            callback = self._exit_callback
        self._stop_watchdog.set()
        if callback is not None:
            try:
                callback()
            except Exception:
                LOGGER.exception("Fallo al ejecutar el cierre de la aplicacion")

    def _watchdog_loop(self) -> None:
        while not self._stop_watchdog.wait(self._watchdog_interval_seconds):
            with self._lock:
                if self._exit_requested:
                    return
                now = time.monotonic()
                expired = self._prune_locked(now)
                if (
                    expired
                    and self._had_clients
                    and not self._clients
                    and self._timer is None
                ):
                    self._schedule_exit_locked(self._leave_grace_seconds)

    def heartbeat(self, client_id: str) -> bool:
        """Register or refresh a frontend client; cancels a pending shutdown."""
        if not self.available:
            return False
        now = time.monotonic()
        with self._lock:
            if self._exit_requested:
                return False
            self._cancel_timer_locked()
            self._cancel_startup_timer_locked()
            self._prune_locked(now)
            self._clients[client_id] = now
            self._had_clients = True
            return True

    def leave(self, client_id: str) -> bool:
        """Remove a frontend client and schedule exit if none remain."""
        if not self.available:
            return False
        now = time.monotonic()
        with self._lock:
            if self._exit_requested:
                return False
            removed = self._clients.pop(client_id, None) is not None
            self._prune_locked(now)
            if (
                (removed or self._had_clients)
                and not self._clients
                and self._timer is None
            ):
                self._schedule_exit_locked(self._leave_grace_seconds)
            return removed

    def request_exit(self) -> bool:
        """Request an immediate coordinated exit (panel Salir button)."""
        if not self.available:
            return False
        with self._lock:
            if self._exit_requested:
                return True
            self._cancel_startup_timer_locked()
            self._schedule_exit_locked(self._exit_delay_seconds)
            return True

    def shutdown(self) -> None:
        """Cancel timers and stop the watchdog when the server is stopping."""
        self._stop_watchdog.set()
        with self._lock:
            self._cancel_timer_locked()
            self._cancel_startup_timer_locked()
            self._exit_requested = True
            self._clients.clear()
        watchdog = self._watchdog
        if (
            watchdog is not None
            and watchdog.is_alive()
            and watchdog is not threading.current_thread()
        ):
            with contextlib.suppress(RuntimeError):
                watchdog.join(timeout=0.2)
