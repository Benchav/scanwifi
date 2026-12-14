"""Hitron/CHITA local JSON adapter with capability probing and real host parsing."""

from __future__ import annotations

import contextlib
import json
import re
from typing import Any
from urllib.parse import unquote

import httpx

from scanwifi.router.base import RouterClient, RouterCredentials, RouterInfo

MAC_RE = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$", re.IGNORECASE)
IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
MODEL_RE = re.compile(r"modelName\s*[:=]\s*[\"']([^\"']+)[\"']", re.IGNORECASE)
UNICODE_ESCAPE_RE = re.compile(r"%u([0-9a-fA-F]{4})")
INTEGER_RE = re.compile(r"-?\d+")
HOSTS_ENDPOINTS = ("/1/Device/Hosts", "/1/Device/Hosts/1")
WIFI_CLIENT_ENDPOINTS = ("/1/Device/WiFi/Client", "/1/Device/WiFi/Client/1")
CLIENT_ENDPOINTS = (
    "/1/Device/Hosts",
    "/1/Device/WiFi/Client",
    "/1/Device/Hosts/1",
    "/1/Device/WiFi/Client/1",
    "/1/Device/WiFi/Client/2",
    "/1/Device/Host",
    "/1/Device/LAN/Hosts",
    "/1/Device/DHCP/Clients",
    "/1/Device/Network/Clients",
    "/1/Device/LAN/Clients",
    "/1/Device/DHCP",
    "/1/Device/Network/LAN",
    "/1/Device/Status/LAN",
)
LIST_KEYS = (
    "hosts_list",
    "hostslist",
    "client_list",
    "clientlist",
    "hosts",
    "clients",
    "devices",
    "entries",
    "host_list",
    "connected_devices",
    "dhcpreserv_list",
    "dhcp_list",
    "leases",
    "data",
    "result",
)


def _js_escape(value: str) -> str:
    """Reproduce the browser's legacy escape() used by Hitron's login form."""
    parts: list[str] = []
    for char in value:
        code = ord(char)
        if (char.isascii() and char.isalnum()) or char in "@*_+-./":
            parts.append(char)
        elif code < 256:
            parts.append(f"%{code:02X}")
        else:
            parts.append(f"%u{code:04X}")
    return "".join(parts)


def decode_router_text(value: Any) -> str | None:
    """Decode Hitron's escape()/URI-encoded host names safely."""
    if value is None:
        return None
    text = str(value)
    text = UNICODE_ESCAPE_RE.sub(lambda match: chr(int(match.group(1), 16)), text)
    with contextlib.suppress(UnicodeDecodeError, ValueError):
        text = unquote(text)
    cleaned = " ".join(text.replace("\x00", "").split()).strip()
    if not cleaned or cleaned.lower() in {"unknown", "n/a", "na", "-", "--", "null", "none"}:
        return None
    return cleaned


def _normalize_router_mac(value: Any) -> str | None:
    if value is None:
        return None
    raw = str(value).strip().replace("-", ":").upper()
    compact = re.sub(r"[^0-9A-F]", "", raw)
    if len(compact) == 12:
        raw = ":".join(compact[index : index + 2] for index in range(0, 12, 2))
    return raw if MAC_RE.match(raw) else None


def _extract_client_list(payload: Any) -> list[dict[str, Any]]:
    """Recursively find arrays of objects that look like host records."""
    if isinstance(payload, list):
        if any(isinstance(item, dict) for item in payload):
            return [item for item in payload if isinstance(item, dict)]
        return []
    if not isinstance(payload, dict):
        return []
    lowered = {str(key).lower(): value for key, value in payload.items()}
    for key in LIST_KEYS:
        if key not in lowered:
            continue
        nested = lowered[key]
        if isinstance(nested, (list, dict)):
            found = _extract_client_list(nested)
            if found:
                return found
    if any(key in lowered for key in ("macaddr", "ipaddr", "hostname", "host_name")):
        return [payload]
    return []


def _pick(raw: dict[str, Any], *keys: str) -> Any:
    lowered = {str(key).lower(): value for key, value in raw.items()}
    for key in keys:
        if key in lowered and lowered[key] not in (None, ""):
            return lowered[key]
    return None


def _parse_bool(value: Any) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    lowered = str(value).strip().lower()
    if lowered in {"1", "true", "yes", "online", "connected", "up", "active"}:
        return True
    if lowered in {"0", "false", "no", "offline", "disconnected", "down", "inactive"}:
        return False
    return None


def _parse_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return int(value)
    match = INTEGER_RE.search(str(value))
    return int(match.group(0)) if match else None


def _parse_client(raw: dict[str, Any]) -> RouterClient | None:
    mac = _pick(
        raw,
        "mac",
        "macaddr",
        "macaddress",
        "mac_address",
        "hwaddr",
        "physicaladdress",
        "physaddress",
    )
    ip = _pick(raw, "ip", "ipaddr", "ipaddress", "ip_address", "address")
    hostname = decode_router_text(
        _pick(raw, "hostname", "host_name", "host", "name", "devicename")
    )
    mac_value = _normalize_router_mac(mac)
    ip_value = str(ip).strip() if ip and IP_RE.match(str(ip).strip()) else None
    if not mac_value and not ip_value:
        return None
    active = _parse_bool(
        _pick(raw, "active", "online", "connected", "status", "state")
    )
    rssi = _parse_int(_pick(raw, "rssi", "signal", "signalstrength", "signal_strength"))
    band_raw = _pick(raw, "band", "frequency", "radioband", "wifi_band", "radiostandard")
    band = decode_router_text(band_raw)
    interface = decode_router_text(
        _pick(
            raw,
            "interface",
            "interface_type",
            "interfacetype",
            "connectiontype",
            "connecttype",
            "connection_type",
        )
    )
    address_source = decode_router_text(_pick(raw, "addresssource", "address_source"))
    if interface is None and address_source is not None:
        interface = address_source
    lease_seconds = _parse_int(
        _pick(raw, "lease", "leasetime", "lease_seconds", "validtime", "expires")
    )
    return RouterClient(
        mac=mac_value,
        ip=ip_value,
        hostname=hostname,
        active=active,
        interface_type=interface,
        band=band,
        rssi=rssi,
        lease_seconds=lease_seconds,
        source="hitron",
    )


def _merge_client(existing: RouterClient, incoming: RouterClient) -> RouterClient:
    """Fill missing fields of a host record with Wi-Fi/client table evidence."""
    return RouterClient(
        mac=existing.mac or incoming.mac,
        ip=existing.ip or incoming.ip,
        hostname=existing.hostname or incoming.hostname,
        active=existing.active if existing.active is not None else incoming.active,
        interface_type=existing.interface_type or incoming.interface_type,
        band=existing.band or incoming.band,
        rssi=existing.rssi if existing.rssi is not None else incoming.rssi,
        lease_seconds=(
            existing.lease_seconds
            if existing.lease_seconds is not None
            else incoming.lease_seconds
        ),
        source="hitron",
    )


def merge_router_clients(
    primary: list[RouterClient],
    secondary: list[RouterClient],
) -> list[RouterClient]:
    """Merge two client tables by MAC/IP without duplicating a device."""
    merged: list[RouterClient] = []
    for client in [*primary, *secondary]:
        match_index: int | None = None
        for index, current in enumerate(merged):
            if client.mac and current.mac and client.mac == current.mac:
                match_index = index
                break
            if client.ip and current.ip and client.ip == current.ip:
                match_index = index
                break
        if match_index is None:
            merged.append(client)
        else:
            merged[match_index] = _merge_client(merged[match_index], client)
    return merged


def parse_client_payloads(payload: Any) -> list[RouterClient]:
    """Parse a Hitron Hosts_List or Client_List payload into unique clients."""
    raw_clients = _extract_client_list(payload)
    clients: list[RouterClient] = []
    for raw in raw_clients:
        parsed = _parse_client(raw)
        if parsed is not None:
            clients = merge_router_clients(clients, [parsed])
    return clients


class HitronProvider:
    """Local adapter for Hitron/CHITA JSON web interfaces.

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
        self._tried_endpoints: list[str] = []

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                base_url=self.base_url.rstrip("/"),
                timeout=httpx.Timeout(8.0, connect=4.0),
                follow_redirects=True,
                headers={
                    "User-Agent": "ScanWiFiJoshBen/0.4",
                    "Accept": "application/json, text/javascript, */*; q=0.01",
                    "X-Requested-With": "XMLHttpRequest",
                },
            )
        return self._client

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def detect(self) -> RouterInfo | None:
        client = await self._get_client()
        try:
            response = await client.get("/", headers={"Accept": "text/html"})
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
                "username": _js_escape(credentials.username),
                "password": _js_escape(credentials.password),
            }
        )
        origin = self.base_url.rstrip("/")
        headers = {
            "Referer": f"{origin}/",
            "Origin": origin,
            "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
        }
        try:
            response = await client.post(
                "/1/Device/Users/Login",
                data={"model": model},
                headers=headers,
            )
        except httpx.HTTPError:
            return False
        if response.status_code >= 400:
            return False
        if "json" in response.headers.get("content-type", "").lower():
            try:
                payload = response.json()
            except ValueError:
                payload = None
        else:
            try:
                payload = json.loads(response.text)
            except ValueError:
                payload = None
        if isinstance(payload, dict):
            result = str(payload.get("result", "")).strip().lower()
            err_code = str(payload.get("errCode", "")).strip()
            if result == "success" or err_code == "000":
                self._authenticated = True
                if self.info is not None:
                    self.info.supports_client_list = True
                    self.info.error = None
                return True
            if result or err_code:
                return False
        body = response.text.lower()
        if any(token in body for token in ("invalid", "failed", "denied", "error")):
            return False
        self._authenticated = True
        if self.info is not None:
            self.info.supports_client_list = True
        return True

    async def _fetch_json(self, client: httpx.AsyncClient, endpoint: str) -> Any | None:
        self._tried_endpoints.append(endpoint)
        try:
            response = await client.get(endpoint)
        except httpx.HTTPError:
            return None
        if response.status_code != 200:
            return None
        content_type = response.headers.get("content-type", "").lower()
        text = response.text.lstrip()
        if "html" in content_type or text.startswith("<"):
            return None
        try:
            return response.json()
        except (ValueError, json.JSONDecodeError):
            try:
                return json.loads(response.text)
            except (ValueError, json.JSONDecodeError):
                return None

    async def get_clients(self) -> list[RouterClient]:
        if not self._authenticated:
            return []
        if self.info is None:
            await self.detect()
        client = await self._get_client()
        self._tried_endpoints = []

        endpoints: list[str] = []
        if self._working_endpoint:
            endpoints.append(self._working_endpoint)
        endpoints.extend(
            endpoint for endpoint in CLIENT_ENDPOINTS if endpoint not in endpoints
        )

        hosts_clients: list[RouterClient] = []
        wifi_clients: list[RouterClient] = []
        working: str | None = None
        for endpoint in endpoints:
            payload = await self._fetch_json(client, endpoint)
            if payload is None:
                continue
            parsed = parse_client_payloads(payload)
            if not parsed:
                continue
            if endpoint in WIFI_CLIENT_ENDPOINTS:
                wifi_clients = merge_router_clients(wifi_clients, parsed)
                working = working or endpoint
                continue
            hosts_clients = merge_router_clients(hosts_clients, parsed)
            working = endpoint
            # Once the full Hitron host table is available, also enrich it with the
            # Wi-Fi client table (band/RSSI) when the firmware exposes it.
            if endpoint in HOSTS_ENDPOINTS:
                wifi_payload = await self._fetch_json(client, "/1/Device/WiFi/Client")
                if wifi_payload is not None:
                    wifi_clients = merge_router_clients(
                        wifi_clients,
                        parse_client_payloads(wifi_payload),
                    )
                break

        clients = merge_router_clients(hosts_clients, wifi_clients)
        if clients:
            self._working_endpoint = working
            if self.info is not None:
                self.info.supports_client_list = True
                self.info.error = None
            return clients
        if self.info is not None:
            self.info.supports_client_list = False
            self.info.error = (
                "El router Hitron respondió al login, pero no devolvió clientes en "
                "/1/Device/Hosts ni /1/Device/WiFi/Client. Usa el modo presencia o "
                "importa la tabla de clientes."
            )
        return []

    async def block_client(self, mac: str) -> bool:
        del mac
        return False
