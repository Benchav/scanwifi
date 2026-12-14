"""Shared router provider models and protocol contracts."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


class RouterActionError(RuntimeError):
    """Raised when a router write operation is unsupported or not confirmed."""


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
    supports_client_list: bool = False
    supports_block: bool = False
    supports_unblock: bool = False
    supports_wifi_access_control: bool = False
    supports_pause: bool = False
    supports_wifi_password: bool = False
    error: str | None = None


@dataclass(slots=True)
class RouterCredentials:
    username: str = ""
    password: str = ""
    base_url: str | None = None
    provider: str | None = None


class RouterProvider(Protocol):
    """Contract implemented by router-specific adapters."""

    name: str

    async def detect(self) -> RouterInfo | None:
        ...

    async def authenticate(self, credentials: RouterCredentials) -> bool:
        ...

    async def get_clients(self) -> list[RouterClient]:
        ...

    async def block_client(self, mac: str) -> bool:
        ...
