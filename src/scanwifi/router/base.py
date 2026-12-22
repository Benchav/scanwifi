"""Shared router provider models and protocol contracts."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Protocol


class RouterActionError(RuntimeError):
    """Raised when a router write operation is unsupported or not confirmed."""


@dataclass(slots=True)
class RouterSessionState:
    """In-memory authentication session metadata for a router provider."""

    authenticated: bool = False
    method: str | None = None
    started_at: datetime | None = None
    last_used_at: datetime | None = None
    expires_at: datetime | None = None

    def start(self, method: str, *, expires_at: datetime | None = None) -> None:
        now = datetime.now(UTC)
        self.authenticated = True
        self.method = method
        self.started_at = now
        self.last_used_at = now
        self.expires_at = expires_at

    def touch(self) -> None:
        if self.authenticated:
            self.last_used_at = datetime.now(UTC)

    def expire(self) -> None:
        self.authenticated = False
        self.method = None
        self.started_at = None
        self.last_used_at = None
        self.expires_at = None

    @property
    def active(self) -> bool:
        if not self.authenticated:
            return False
        if self.expires_at is not None and datetime.now(UTC) >= self.expires_at:
            self.authenticated = False
            return False
        return True


@dataclass(slots=True)
class RouterWifiNetwork:
    """Wi-Fi network credentials exposed by an authenticated router."""

    ssid: str
    password: str
    security: str | None = None
    band: str | None = None
    enabled: bool = True


@dataclass(slots=True)
class RouterClient:
    """Client record reported by a router's DHCP/association table."""

    mac: str | None = None
    ip: str | None = None
    hostname: str | None = None
    active: bool | None = None
    interface_type: str | None = None
    band: str | None = None
    rssi: int | None = None
    lease_seconds: int | None = None
    blocked: bool | None = None
    block_method: str | None = None
    source: str = "router"


@dataclass(slots=True)
class RouterInfo:
    """Router identity and supported capabilities."""

    provider: str
    base_url: str
    manufacturer: str | None = None
    model: str | None = None
    firmware: str | None = None
    admin_url: str | None = None
    admin_title: str | None = None
    supports_client_list: bool = False
    supports_block: bool = False
    supports_unblock: bool = False
    supports_wifi_access_control: bool = False
    supports_pause: bool = False
    supports_wifi_password: bool = False
    error: str | None = None
    session: RouterSessionState = field(default_factory=RouterSessionState)


@dataclass(slots=True)
class RouterCredentials:
    username: str = ""
    password: str = ""
    base_url: str | None = None
    provider: str | None = None


class RouterProvider(Protocol):
    """Contract implemented by router-specific adapters."""

    name: str
    auth_error: str | None
    info: RouterInfo | None

    async def detect(self) -> RouterInfo | None:
        ...

    async def authenticate(self, credentials: RouterCredentials) -> bool:
        ...

    async def get_clients(self) -> list[RouterClient]:
        ...

    async def get_wifi_networks(self) -> list[RouterWifiNetwork]:
        ...

    async def block_client(self, mac: str) -> bool:
        ...

    async def unblock_client(self, mac: str) -> bool:
        ...

    async def logout(self) -> None:
        ...

    async def close(self) -> None:
        ...
