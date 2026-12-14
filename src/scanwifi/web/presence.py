"""Physical device validation by live presence changes (ARP/ICMP)."""

from __future__ import annotations

import asyncio
import contextlib
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from scanwifi.discovery.active_sweep import _icmp_ping, _tcp_ping
from scanwifi.discovery.arp_table import normalize_mac
from scanwifi.domain.models import DeviceProfile, ScanReport
from scanwifi.web.schemas import PresenceDevice, PresenceSessionView

ProbeFunction = Callable[[str], Awaitable[bool]]


async def default_probe(ip: str) -> bool:
    """Probe online state without trusting a potentially stale ARP cache."""
    icmp_alive, _ = await _icmp_ping(ip)
    if icmp_alive:
        return True
    return await _tcp_ping(ip, timeout=0.25)


@dataclass
class _TrackedDevice:
    ip: str
    mac: str | None
    display_name: str | None
    hostname: str | None
    category: str
    os_family: str
    online: bool = False
    last_seen: datetime | None = None
    disappeared_at: datetime | None = None
    appeared_at: datetime | None = None
    events: list[str] = field(default_factory=list)

    def view(self) -> PresenceDevice:
        return PresenceDevice(
            ip=self.ip,
            mac=self.mac,
            display_name=self.display_name,
            hostname=self.hostname,
            category=self.category,
            os_family=self.os_family,
            online=self.online,
            last_seen=self.last_seen,
            disappeared_at=self.disappeared_at,
            appeared_at=self.appeared_at,
            events=self.events[-12:],
        )


class PresenceSession:
    """Tracks a small set of devices while the user physically validates them."""

    def __init__(
        self,
        devices: list[DeviceProfile],
        interval_seconds: float = 2.0,
        duration_seconds: float = 180.0,
        probe: ProbeFunction = default_probe,
        reliability: str = "ICMP + TCP",
    ) -> None:
        self.session_id = uuid.uuid4().hex[:12]
        self.interval_seconds = interval_seconds
        self.started_at = datetime.now(UTC)
        self.expires_at = self.started_at + timedelta(seconds=duration_seconds)
        self.reliability = reliability
        self.probe = probe
        self._active = True
        self._task: asyncio.Task[None] | None = None
        self._devices: dict[str, _TrackedDevice] = {}
        self._last_error: str | None = None
        for device in devices:
            self._devices[device.ip] = _TrackedDevice(
                ip=device.ip,
                mac=normalize_mac(device.mac),
                display_name=device.display_name,
                hostname=device.hostname,
                category=device.category.value,
                os_family=device.os_family.value,
            )

    @property
    def active(self) -> bool:
        return self._active and datetime.now(UTC) < self.expires_at

    def start(self) -> None:
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._run())

    async def stop(self) -> None:
        self._active = False
        if self._task is not None and not self._task.done():
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
        self._task = None

    async def _run(self) -> None:
        try:
            while self.active:
                await self._sample()
                await asyncio.sleep(self.interval_seconds)
        except asyncio.CancelledError:
            raise
        finally:
            self._active = False

    async def _sample(self) -> None:
        ips = list(self._devices)
        results = await asyncio.gather(
            *(self.probe(ip) for ip in ips),
            return_exceptions=True,
        )
        now = datetime.now(UTC)
        for ip, result in zip(ips, results, strict=True):
            device = self._devices[ip]
            online = False if isinstance(result, BaseException) else bool(result)
            if online:
                device.last_seen = now
                if not device.online:
                    device.appeared_at = now
                    if device.events:
                        device.events.append(f"{now.isoformat()} reapareció")
                    else:
                        device.events.append(f"{now.isoformat()} en línea")
                device.online = True
            else:
                if device.online:
                    device.disappeared_at = now
                    device.events.append(f"{now.isoformat()} desapareció")
                device.online = False

    def snapshot(self) -> PresenceSessionView:
        devices = sorted(
            self._devices.values(),
            key=lambda item: tuple(int(part) for part in item.ip.split(".")),
        )
        return PresenceSessionView(
            session_id=self.session_id,
            active=self.active,
            started_at=self.started_at,
            expires_at=self.expires_at,
            interval_seconds=self.interval_seconds,
            reliability=self.reliability,
            instruction=(
                "Apaga el Wi-Fi del dispositivo que quieres identificar. "
                "Cuando desaparezca de la lista, selecciónalo y guárdale un nombre exacto."
            ),
            devices=[device.view() for device in devices],
        )

    def from_report(self, report: ScanReport) -> None:
        """Refresh the tracked metadata from a report after a rename."""
        by_ip = {device.ip: device for device in report.devices}
        for ip, tracked in self._devices.items():
            device = by_ip.get(ip)
            if device is not None:
                tracked.display_name = device.display_name
                tracked.hostname = device.hostname
                tracked.category = device.category.value
                tracked.os_family = device.os_family.value


class PresenceManager:
    """Owns active presence sessions for the local dashboard."""

    def __init__(self) -> None:
        self.sessions: dict[str, PresenceSession] = {}

    async def start(
        self,
        report: ScanReport,
        interval_seconds: float = 2.0,
        duration_seconds: float = 180.0,
    ) -> PresenceSession:
        for session in list(self.sessions.values()):
            if session.active:
                await session.stop()
        session = PresenceSession(
            devices=report.devices,
            interval_seconds=interval_seconds,
            duration_seconds=duration_seconds,
        )
        self.sessions[session.session_id] = session
        session.start()
        self._prune()
        return session

    def get(self, session_id: str) -> PresenceSession | None:
        return self.sessions.get(session_id)

    async def stop(self, session_id: str) -> PresenceSession | None:
        session = self.sessions.get(session_id)
        if session is not None:
            await session.stop()
        return session

    def update_report(self, report: ScanReport) -> None:
        for session in self.sessions.values():
            session.from_report(report)

    def _prune(self) -> None:
        finished = [
            session_id
            for session_id, session in self.sessions.items()
            if not session.active and len(self.sessions) > 10
        ]
        for session_id in finished:
            self.sessions.pop(session_id, None)
