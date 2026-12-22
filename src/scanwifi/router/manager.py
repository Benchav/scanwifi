"""Router discovery, credentials, and client-list orchestration."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from urllib.parse import urlparse

import httpx

from scanwifi.router.base import (
    RouterActionError,
    RouterClient,
    RouterCredentials,
    RouterInfo,
    RouterProvider,
    RouterWifiNetwork,
)
from scanwifi.router.generic import GenericRouterProvider
from scanwifi.router.hitron import HitronProvider
from scanwifi.router.huawei import HuaweiProvider
from scanwifi.router.tr064 import Tr064Provider


def _host_from_url(value: str | None) -> str | None:
    if value is None:
        return None
    candidate = value.strip()
    if not candidate:
        return None
    if "://" in candidate:
        return urlparse(candidate).hostname
    return candidate.strip("[]")


class RouterManager:
    """Runs capability detection and keeps the last router client snapshot."""

    def __init__(self) -> None:
        self.info: RouterInfo | None = None
        self.clients: list[RouterClient] = []
        self.credentials = RouterCredentials()
        self._provider: RouterProvider | None = None
        self._checked_at: datetime | None = None
        self._gateway: str | None = None
        self._error: str | None = None

    async def detect(self, gateway: str | None, force: bool = False) -> RouterInfo | None:
        host = _host_from_url(gateway)
        if not host:
            return None
        cache_ttl = (
            timedelta(minutes=5) if self.info is not None else timedelta(seconds=60)
        )
        if (
            not force
            and self._gateway == host
            and self._checked_at is not None
            and datetime.now(UTC) - self._checked_at < cache_ttl
        ):
            return self.info
        if self._provider is not None:
            await self._provider.close()
            self._provider = None
        self._gateway = host
        self._error = None
        self.clients = []
        self.info = None

        hitron = HitronProvider(host, self.credentials)
        hitron_info = await hitron.detect()
        if hitron_info is not None:
            self._provider = hitron
            self.info = hitron_info
            if not hitron_info.session.active:
                self.info.error = (
                    "Introduce las credenciales locales del router para leer clientes."
                )
            self._checked_at = datetime.now(UTC)
            return hitron_info
        await hitron.close()

        huawei = HuaweiProvider(host, self.credentials)
        huawei_info = await huawei.detect()
        if huawei_info is not None:
            self._provider = huawei
            self.info = huawei_info
            if not huawei_info.session.active:
                self.info.error = (
                    "Introduce las credenciales locales del router Huawei para iniciar sesión."
                )
            self._checked_at = datetime.now(UTC)
            return huawei_info
        await huawei.close()

        tr064 = Tr064Provider(host, self.credentials)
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

        generic = GenericRouterProvider(host, self.credentials)
        generic_info = await generic.detect()
        if generic_info is not None:
            self._provider = generic
            self.info = generic_info
            if not generic_info.session.active and generic_info.error is None:
                self.info.error = (
                    "Panel de administración detectado. Introduce las credenciales para "
                    "iniciar sesión."
                )
            self._checked_at = datetime.now(UTC)
            return generic_info
        await generic.close()

        self._error = "No se detecto un proveedor de router compatible en la puerta de enlace."
        self._checked_at = datetime.now(UTC)
        return None

    @staticmethod
    def _build_provider(
        provider_name: str,
        host: str,
        credentials: RouterCredentials,
    ) -> RouterProvider:
        if provider_name == "hitron":
            return HitronProvider(host, credentials)
        if provider_name == "huawei":
            return HuaweiProvider(host, credentials)
        if provider_name == "generic":
            return GenericRouterProvider(host, credentials)
        return Tr064Provider(host, credentials)

    async def configure(self, credentials: RouterCredentials) -> RouterInfo | None:
        self.credentials = credentials
        host = self._gateway
        if host is None and credentials.base_url:
            host = _host_from_url(credentials.base_url)
            if host is not None:
                self._gateway = host
        if host is None:
            return None
        provider_name = credentials.provider
        if provider_name in (None, "", "auto"):
            if self.info is None:
                await self.detect(host, force=True)
            if self.info is not None:
                provider_name = self.info.provider
            if provider_name in (None, "", "auto"):
                self._error = (
                    "No se detecto un proveedor de router compatible en la puerta de enlace."
                )
                self._checked_at = datetime.now(UTC)
                return self.info
        if provider_name not in ("hitron", "tr064", "generic", "huawei"):
            provider_name = "tr064"
        if self._provider is not None:
            await self._provider.close()
            self._provider = None
        provider = self._build_provider(provider_name, host, credentials)
        if not await provider.authenticate(credentials):
            if self.info is None and provider.info is not None:
                self.info = provider.info
                self._gateway = self._gateway or host
            self._error = (
                provider.auth_error
                or "Credenciales rechazadas o router no compatible."
            )
            await provider.close()
            return self.info
        info = await provider.detect()
        if info is None:
            self._error = "No se pudo detectar el router después del login."
            await provider.close()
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
            return await self.detect(gateway or self._gateway, force=True)
        try:
            self.clients = await self._provider.get_clients()
            self._error = None
        except (httpx.HTTPError, RuntimeError) as exc:
            self._error = str(exc)
        self._checked_at = datetime.now(UTC)
        return self.info

    async def logout(self) -> RouterInfo | None:
        if self._provider is not None:
            await self._provider.logout()
            self._provider = None
        self.credentials = RouterCredentials()
        self.clients = []
        self._error = None
        if self.info is not None:
            self.info.session.expire()
            self.info.supports_block = False
            self.info.supports_unblock = False
            self.info.supports_wifi_access_control = False
            self.info.supports_pause = False
            self.info.supports_wifi_password = False
            self.info.error = None
        self._checked_at = datetime.now(UTC)
        return self.info

    async def get_wifi_networks(self) -> list[RouterWifiNetwork]:
        if self._provider is None:
            return []
        try:
            return await self._provider.get_wifi_networks()
        except (httpx.HTTPError, RuntimeError):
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

    @property
    def authenticated(self) -> bool:
        return bool(self.info is not None and self.info.session.active)

    async def close(self) -> None:
        if self._provider is not None:
            await self._provider.close()
            self._provider = None
