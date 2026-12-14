"""Router discovery, credentials, and client-list orchestration."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import httpx

from scanwifi.router.base import (
    RouterActionError,
    RouterClient,
    RouterCredentials,
    RouterInfo,
    RouterWifiNetwork,
)
from scanwifi.router.hitron import HitronProvider
from scanwifi.router.tr064 import Tr064Provider


class RouterManager:
    """Runs capability detection and keeps the last router client snapshot."""

    def __init__(self) -> None:
        self.info: RouterInfo | None = None
        self.clients: list[RouterClient] = []
        self.credentials = RouterCredentials()
        self._provider: Tr064Provider | HitronProvider | None = None
        self._checked_at: datetime | None = None
        self._gateway: str | None = None
        self._error: str | None = None

    async def detect(self, gateway: str | None, force: bool = False) -> RouterInfo | None:
        if not gateway:
            return None
        if (
            not force
            and self.info is not None
            and self._gateway == gateway
            and self._checked_at is not None
            and datetime.now(UTC) - self._checked_at < timedelta(minutes=5)
        ):
            return self.info
        self._gateway = gateway
        self._error = None
        self.clients = []
        self.info = None
        self._provider = None

        tr064 = Tr064Provider(gateway, self.credentials)
        hitron = HitronProvider(gateway, self.credentials)
        hitron_info = await hitron.detect()
        if hitron_info is not None:
            self._provider = hitron
            self.info = hitron_info
            self.info.error = "Introduce las credenciales locales del router para leer clientes."
            self._checked_at = datetime.now(UTC)
            return hitron_info

        info = await tr064.detect()
        if info is not None:
            self._provider = tr064
            self.info = info
            try:
                self.clients = await tr064.get_clients()
            except (httpx.HTTPError, RuntimeError) as exc:
                self._error = str(exc)
            self._checked_at = datetime.now(UTC)
            return info

        self._error = "No se detecto un proveedor de router compatible en la puerta de enlace."
        self._checked_at = datetime.now(UTC)
        return None

    async def configure(self, credentials: RouterCredentials) -> RouterInfo | None:
        self.credentials = credentials
        if credentials.base_url:
            self._gateway = credentials.base_url
        if self._gateway is None:
            return None
        provider_name = credentials.provider
        if provider_name is None and self.info is None:
            await self.detect(self._gateway)
            provider_name = self.info.provider if self.info is not None else None
        if provider_name is None and self.info is not None:
            provider_name = self.info.provider
        if provider_name == "tr064" or provider_name is None:
            provider: Tr064Provider | HitronProvider = Tr064Provider(
                self._gateway,
                credentials,
            )
        else:
            provider = HitronProvider(self._gateway, credentials)
        if not await provider.authenticate(credentials):
            self._error = "Credenciales rechazadas o router no compatible."
            return self.info
        info = await provider.detect()
        if info is None:
            self._error = "No se pudo detectar el router despues del login."
            return self.info
        self._provider = provider
        self.info = info
        self._error = None
        try:
            self.clients = await provider.get_clients()
        except (httpx.HTTPError, RuntimeError) as exc:
            self._error = str(exc)
            self.clients = []
        self._checked_at = datetime.now(UTC)
        return info

    async def refresh(self, gateway: str | None = None) -> RouterInfo | None:
        if self._provider is None:
            return await self.detect(gateway, force=True)
        try:
            self.clients = await self._provider.get_clients()
            self._error = None
        except (httpx.HTTPError, RuntimeError) as exc:
            self._error = str(exc)
        self._checked_at = datetime.now(UTC)
        return self.info

    async def get_wifi_networks(self) -> list[RouterWifiNetwork]:
        if isinstance(self._provider, HitronProvider):
            try:
                return await self._provider.get_wifi_networks()
            except httpx.HTTPError:
                return []
        return []

    def import_clients(self, clients: list[RouterClient]) -> None:
        self.clients = clients
        self._error = None
        self._checked_at = datetime.now(UTC)

    async def block_client(self, mac: str) -> bool:
        if self._provider is None or self.info is None or not self.info.supports_block:
            self._error = "El router no tiene un bloqueo real validado."
            return False
        try:
            result = await self._provider.block_client(mac)
        except (RouterActionError, httpx.HTTPError) as exc:
            self._error = str(exc)
            return False
        if not result:
            self._error = "El router no confirmó el bloqueo del dispositivo."
            return False
        self._error = None
        return True

    async def unblock_client(self, mac: str) -> bool:
        if self._provider is None or self.info is None or not self.info.supports_unblock:
            self._error = "El router no tiene un desbloqueo real validado."
            return False
        try:
            result = await self._provider.unblock_client(mac)
        except (RouterActionError, httpx.HTTPError) as exc:
            self._error = str(exc)
            return False
        if not result:
            self._error = "El router no confirmó el desbloqueo del dispositivo."
            return False
        self._error = None
        return True

    @property
    def error(self) -> str | None:
        if self._error:
            return self._error
        return self.info.error if self.info is not None else None

    @property
    def connected(self) -> bool:
        return bool(self.info and self.clients)

    async def close(self) -> None:
        if isinstance(self._provider, HitronProvider):
            await self._provider.close()
