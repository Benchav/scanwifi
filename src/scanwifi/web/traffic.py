"""Live network throughput sampling for the dashboard."""

from __future__ import annotations

import threading
import time

import psutil

from scanwifi.web.schemas import TrafficSample


class TrafficMonitor:
    """Computes interface throughput from successive psutil counter samples."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._last_time: float | None = None
        self._last_rx: int | None = None
        self._last_tx: int | None = None

    def sample(self, interface_name: str) -> TrafficSample:
        now = time.monotonic()
        counters = psutil.net_io_counters(pernic=True)
        counter = counters.get(interface_name) or psutil.net_io_counters()
        rx = int(counter.bytes_recv)
        tx = int(counter.bytes_sent)

        with self._lock:
            previous_time = self._last_time
            previous_rx = self._last_rx
            previous_tx = self._last_tx
            self._last_time = now
            self._last_rx = rx
            self._last_tx = tx

        if previous_time is None or previous_rx is None or previous_tx is None:
            return TrafficSample(interface_name=interface_name, rx_kbps=0.0, tx_kbps=0.0)

        elapsed = max(0.05, now - previous_time)
        delta_rx = max(0, rx - previous_rx)
        delta_tx = max(0, tx - previous_tx)
        return TrafficSample(
            interface_name=interface_name,
            rx_kbps=round((delta_rx * 8) / 1000 / elapsed, 2),
            tx_kbps=round((delta_tx * 8) / 1000 / elapsed, 2),
        )
