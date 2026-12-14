"""Hitron/CHITA local JSON adapter with capability probing."""

from __future__ import annotations

import json
import re
from typing import Any

import httpx

from scanwifi.router.base import RouterClient, RouterCredentials, RouterInfo

MAC_RE = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$", re.IGNORECASE)
IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
MODEL_RE = re.compile(r"modelName\s*[:=]\s*[\"']([^\"']+)[\"']", re.IGNORECASE)
CLIENT_ENDPOINTS = (
    "/1/Device/Hosts",
    "/1/Device/Network/Hosts",
    "/1/Device/LAN/Hosts",
    "/1/Device/DHCP/Clients",
    "/1/Device/Network/Clients",
    "/1/Device/LAN/Clients",
    "/1/Device/DHCP",
    "/1/Device/Network/LAN",
    "/1/Device/Status/LAN",
)


def _extract_client_list(payload: Any) -> list[dict[str, Any]]:
    """Recursively find arrays of objects that look like host records."""
    if isinstance(payload, list):
        if any(isinstance(item, dict) for item in payload):
            return [item for item in payload if isinstance(item, dict)]
        return []
    if not isinstance(payload, dict):
        return []
    for key in ("hosts", "clients", "devices", "entries", "data", "result"):
        nested = payload.get(key)
        if isinstance(nested, (list, dict)):
            found = _extract_client_list(nested)
            if found:
                return found
    return []


def _pick(raw: dict[str, Any], *keys: str) -> Any:
    lowered = {str(key).lower(): value for key, value in raw.items()}
    for key in keys:
        if key in lowered and lowered[key] not in (None, ""):
            return lowered[key]
    return None


def _parse_client(raw: dict[str, Any]) -> RouterClient | None:
    mac = _pick(raw, "mac", "macaddress", "mac_address", "hwaddr", "physicaladdress")
    ip = _pick(raw, "ip", "ipaddress", "ip_address", "address")
    hostname = _pick(raw, "hostname", "host_name", "host", "name", "devicename")
    if not mac and not ip:
        return None
    mac_value = str(mac).replace("-", ":").upper() if mac else None
    if mac_value and not MAC_RE.match(mac_value):
        mac_value = None
    ip_value = str(ip) if ip and IP_RE.match(str(ip)) else None
    active = _pick(raw, "active", "online", "connected", "status")
    if isinstance(active, str):
        active = active.lower() in ("1", "true", "yes", "online", "connected", "up")
    elif active is not None:
        active = bool(active)
    rssi = _pick(raw, "rssi", "signal", "signalstrength")
    try:
        rssi_value = int(rssi) if rssi is not None else None
    except (TypeError, ValueError):
        rssi_value = None
    band = _pick(raw, "band", "frequency", "radioband")
    interface = _pick(raw, "interface", "interface_type", "interfacetype", "connectiontype")
    return RouterClient(
        mac=mac_value,
        ip=ip_value,
        hostname=str(hostname) if hostname else None,
        active=active,
        interface_type=str(interface) if interface else None,
        band=str(band) if band else None,
        rssi=rssi_value,
        source="hitron",
    )


class HitronProvider:
    """Best-effort local adapter for Hitron/CHITA JSON web interfaces.

    Hitron firmware varies by ISP. The adapter only reports data that the
    router actually exposes; it never derives names from MAC/IP.
    """

    name = "hitron"

    def __init__(
        self,
        gateway: str,
        credentials: RouterCredentials | None = None,
    ) -> None:
        self.gateway = gateway
        self.credentials = credentials or RouterCredentials()
        self.base_url = self.credentials.base_url or f"http://{gateway}"
        self.info: RouterInfo | None = None
        self._client: httpx.AsyncClient | None = None
        self._authenticated = False
        self._working_endpoint: str | None = None
        self._serial: str | None = None

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                base_url=self.base_url.rstrip("/"),
                timeout=httpx.Timeout(7.0, connect=4.0),
                follow_redirects=True,
                headers={"User-Agent": "ScanWiFiJoshBen/0.3"},
            )
        return self._client

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def detect(self) -> RouterInfo | None:
        client = await self._get_client()
        try:
            response = await client.get("/")
        except httpx.HTTPError:
            return None
        if response.status_code != 200:
            return None
        body = response.text.lower()
        if "hitronext" not in body and "hitron" not in body and "chita" not in body:
            return None
        model = None
        firmware = None
        serial = None
        try:
            version_response = await client.get("/1/Device/CM/Version")
            if version_response.status_code == 200:
                info = version_response.json()
                if isinstance(info, dict):
                    model = str(info.get("Model") or info.get("modelName") or "") or None
                    firmware = str(info.get("SoftwareVersion") or "") or None
                    serial = str(info.get("SerialNum") or "") or None
        except (httpx.HTTPError, ValueError):
            pass
        if not model:
            model_match = MODEL_RE.search(response.text)
            model = model_match.group(1) if model_match else None
        self.info = RouterInfo(
            provider="hitron",
            base_url=self.base_url,
            manufacturer="Hitron",
            model=model,
            firmware=firmware,
            supports_client_list=True,
        )
        if serial:
            self._serial = serial
        return self.info

    async def authenticate(self, credentials: RouterCredentials) -> bool:
        self.credentials = credentials
        if credentials.base_url:
            self.base_url = credentials.base_url
            if self._client is not None:
                await self.close()
        if not credentials.username:
            return False
        client = await self._get_client()
        model = json.dumps(
            {
                "username": credentials.username,
                "password": credentials.password,
            }
        )
        try:
            response = await client.post("/1/Device/Users/Login", data={"model": model})
        except httpx.HTTPError:
            return False
        if response.status_code >= 400:
            return False
        body = response.text.lower()
        if any(token in body for token in ("invalid", "failed", "denied", "error")):
            return False
        self._authenticated = True
        if self.info is not None:
            self.info.supports_client_list = True
        return True

    async def get_clients(self) -> list[RouterClient]:
        if not self._authenticated:
            return []
        if self.info is None:
            await self.detect()
        client = await self._get_client()
        endpoints = []
        if self._working_endpoint:
            endpoints.append(self._working_endpoint)
        endpoints.extend(
            endpoint
            for endpoint in CLIENT_ENDPOINTS
            if endpoint != self._working_endpoint
        )
        for endpoint in endpoints:
            try:
                response = await client.get(endpoint)
            except httpx.HTTPError:
                continue
            if response.status_code != 200:
                continue
            content_type = response.headers.get("content-type", "")
            payload: Any
            if "json" in content_type:
                try:
                    payload = response.json()
                except json.JSONDecodeError:
                    continue
            else:
                try:
                    payload = json.loads(response.text)
                except json.JSONDecodeError:
                    continue
            raw_clients = _extract_client_list(payload)
            clients = [
                parsed_client
                for raw in raw_clients
                if (parsed_client := _parse_client(raw)) is not None
            ]
            if clients:
                self._working_endpoint = endpoint
                return clients
        if self.info is not None:
            self.info.supports_client_list = bool(self._working_endpoint)
            self.info.error = (
                "El router Hitron respondio al login, pero su lista de clientes no esta "
                "expuesta en un endpoint conocido. Usa el modo presencia o importa la tabla."
            )
        return []

    async def block_client(self, mac: str) -> bool:
        del mac
        return False
