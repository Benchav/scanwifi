"""Hitron/CHITA local JSON adapter with capability probing and real host parsing."""

from __future__ import annotations

import contextlib
import json
import re
from typing import Any
from urllib.parse import unquote

import httpx

from scanwifi.router.base import (
    RouterActionError,
    RouterClient,
    RouterCredentials,
    RouterInfo,
    RouterSessionState,
    RouterWifiNetwork,
)

MAC_RE = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$", re.IGNORECASE)
IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
LOGIN_PASSWORD_RE = re.compile(
    r"<input[^>]+type\s*=\s*[\"']?password",
    re.IGNORECASE,
)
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
    if lowered in {
        "1",
        "true",
        "yes",
        "online",
        "connected",
        "up",
        "active",
        "on",
        "enabled",
        "enable",
    }:
        return True
    if lowered in {
        "0",
        "false",
        "no",
        "offline",
        "disconnected",
        "down",
        "inactive",
        "off",
        "disabled",
        "disable",
    }:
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
        blocked=existing.blocked if existing.blocked is not None else incoming.blocked,
        block_method=existing.block_method or incoming.block_method,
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


def _looks_wireless(interface: str | None) -> bool:
    if not interface:
        return False
    lowered = interface.lower()
    return any(token in lowered for token in ("wireless", "wifi", "wi-fi", "802.11"))


def _extract_ssid_list(payload: Any) -> list[dict[str, Any]]:
    """Find the SSIDs_List array in a Hitron Wi-Fi configuration payload."""
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if not isinstance(payload, dict):
        return []
    lowered = {str(key).lower(): value for key, value in payload.items()}
    for key in ("ssids_list", "ssid_list"):
        value = lowered.get(key)
        if isinstance(value, list):
            return [item for item in value if isinstance(item, dict)]
        if isinstance(value, dict):
            found = _extract_ssid_list(value)
            if found:
                return found
    return []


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
        self.auth_error: str | None = None
        self._client: httpx.AsyncClient | None = None
        self._authenticated = False
        self._session = RouterSessionState()
        self._reauth_blocked = False
        self._working_endpoint: str | None = None
        self._serial: str | None = None
        self._tried_endpoints: list[str] = []
        self._hosts_raw_by_mac: dict[str, dict[str, Any]] = {}
        self._wifi_macs: set[str] = set()
        self._csrf: str | None = None
        self._ac_available = False
        self._ac_block_type: str | None = None
        self._ac_mesh_enable: str | None = None
        self._ac_rules: list[dict[str, Any]] = []

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                base_url=self.base_url.rstrip("/"),
                timeout=httpx.Timeout(8.0, connect=4.0),
                follow_redirects=True,
                headers={
                    "User-Agent": "ScanWiFiJoshBen/0.5",
                    "Accept": "application/json, text/javascript, */*; q=0.01",
                    "X-Requested-With": "XMLHttpRequest",
                },
            )
        return self._client

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None
        self._authenticated = False
        self._session.expire()

    async def logout(self) -> None:
        self._csrf = None
        self._ac_rules = []
        await self.close()

    def _mark_session_expired(self) -> None:
        self._authenticated = False
        self._session.expire()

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
            admin_url=self.base_url,
            supports_client_list=True,
            session=self._session,
        )
        if serial:
            self._serial = serial
        return self.info

    @staticmethod
    def _looks_like_login_html(text: str) -> bool:
        return bool(LOGIN_PASSWORD_RE.search(text))

    async def authenticate(self, credentials: RouterCredentials) -> bool:
        self.auth_error = None
        self.credentials = credentials
        self._authenticated = False
        self._reauth_blocked = False
        self._session.expire()
        if credentials.base_url:
            normalized_base = credentials.base_url.rstrip("/")
            if self._client is not None and self.base_url.rstrip("/") != normalized_base:
                await self.close()
            self.base_url = normalized_base
        if not credentials.username:
            self.auth_error = "Introduce el usuario del router Hitron."
            return False
        if self.info is None and await self.detect() is None:
            self.auth_error = "No se detectó un router Hitron/CHITA compatible."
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
            self.auth_error = "No se pudo comunicar con el router Hitron."
            return False
        if response.status_code >= 400:
            self.auth_error = (
                f"El router Hitron rechazó el inicio de sesión (HTTP {response.status_code})."
            )
            return False
        payload: Any = None
        try:
            payload = response.json()
        except ValueError:
            payload = None
        explicit_success = False
        if isinstance(payload, dict):
            result = str(payload.get("result", "")).strip().lower()
            err_code = str(payload.get("errCode", "")).strip()
            if result == "success" or err_code == "000":
                explicit_success = True
            elif result or err_code:
                self.auth_error = "Credenciales rechazadas por el router Hitron."
                return False
        if not explicit_success:
            body = response.text.lower()
            if any(token in body for token in ("invalid", "failed", "denied", "error")):
                self.auth_error = "Credenciales rechazadas por el router Hitron."
                return False
        if not await self._verify_authenticated(client):
            self.auth_error = "El router Hitron no confirmó la sesión iniciada."
            return False
        self._authenticated = True
        self._session.start("hitron-json")
        if self.info is not None:
            self.info.supports_client_list = True
            self.info.error = None
        return True

    async def _verify_authenticated(self, client: httpx.AsyncClient) -> bool:
        for endpoint in ("/1/Device/Hosts", "/1/Device/WiFi/Client"):
            payload = await self._fetch_json(client, endpoint, allow_reauth=False)
            if isinstance(payload, (dict, list)):
                return True
        return False

    async def _reauthenticate(self, client: httpx.AsyncClient) -> bool:
        del client
        if self._reauth_blocked or not self.credentials.username:
            return False
        if await self.authenticate(self.credentials):
            return True
        self._reauth_blocked = True
        return False

    async def _ensure_authenticated(self) -> bool:
        if self._authenticated and self._session.active:
            return True
        if not self.credentials.username:
            if self.info is not None and not self.info.error:
                self.info.error = (
                    "Introduce las credenciales locales del router para leer clientes."
                )
            return False
        if await self.authenticate(self.credentials):
            return True
        if self.info is not None and self.auth_error:
            self.info.error = self.auth_error
        return False

    async def _fetch_json(
        self,
        client: httpx.AsyncClient,
        endpoint: str,
        *,
        allow_reauth: bool = True,
    ) -> Any | None:
        self._tried_endpoints.append(endpoint)
        try:
            response = await client.get(endpoint)
        except httpx.HTTPError:
            return None
        if response.status_code in (401, 403):
            self._mark_session_expired()
            if allow_reauth and await self._reauthenticate(client):
                return await self._fetch_json(client, endpoint, allow_reauth=False)
            if allow_reauth and self.info is not None:
                self.info.error = "La sesión del router Hitron caducó; vuelve a conectar."
            return None
        if response.status_code != 200:
            return None
        content_type = response.headers.get("content-type", "").lower()
        text = response.text.lstrip()
        if "html" in content_type or text.startswith("<"):
            if self._looks_like_login_html(response.text):
                self._mark_session_expired()
                if allow_reauth and await self._reauthenticate(client):
                    return await self._fetch_json(client, endpoint, allow_reauth=False)
                if allow_reauth and self.info is not None:
                    self.info.error = "La sesión del router Hitron caducó; vuelve a conectar."
            return None
        try:
            payload = response.json()
        except (ValueError, json.JSONDecodeError):
            try:
                payload = json.loads(response.text)
            except (ValueError, json.JSONDecodeError):
                return None
        self._session.touch()
        return payload

    async def _put_model(
        self,
        client: httpx.AsyncClient,
        endpoint: str,
        model: dict[str, Any],
        *,
        retry: bool = True,
    ) -> Any:
        token = await self._get_csrf(client)
        origin = self.base_url.rstrip("/")
        headers = {
            "Referer": f"{origin}/",
            "Origin": origin,
            "X-HTTP-Method-Override": "PUT",
            "X-Requested-With": "XMLHttpRequest",
            "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
        }
        data = {
            "model": json.dumps(model, ensure_ascii=False),
            "csrf": token,
            "_method": "PUT",
        }
        try:
            response = await client.post(endpoint, data=data, headers=headers)
        except httpx.HTTPError as exc:
            raise RouterActionError(f"No se pudo comunicar con el router: {exc}") from exc
        text = response.text.strip()
        lower = text.lower()
        is_login_page = "<html" in lower or "<!doctype" in lower
        if response.status_code in (401, 403) or (
            is_login_page and self._looks_like_login_html(response.text)
        ):
            self._mark_session_expired()
            if retry and await self._reauthenticate(client):
                return await self._put_model(client, endpoint, model, retry=False)
            raise RouterActionError(
                "El router devolvió la pantalla de inicio de sesión; vuelve a conectar."
            )
        if response.status_code >= 400:
            raise RouterActionError(
                f"El router rechazó la operación (HTTP {response.status_code})."
            )
        if is_login_page:
            raise RouterActionError(
                "El router devolvió la pantalla de inicio de sesión; vuelve a conectar."
            )
        payload: Any = None
        if text.startswith(("{", "[", '"')):
            try:
                payload = response.json()
            except ValueError:
                payload = None
        if isinstance(payload, dict):
            err_code = str(payload.get("errCode") or payload.get("errcode") or "").strip()
            if err_code and err_code != "000":
                err_msg = str(payload.get("errMsg") or payload.get("errmsg") or "").strip()
                detail = f"{err_code} {err_msg}".strip()
                raise RouterActionError(f"El router rechazó la operación ({detail}).")
        if any(
            token_text in lower
            for token_text in (
                "saving failed",
                "save failed",
                "invalid parameters",
                "error_",
            )
        ):
            raise RouterActionError("El router no pudo guardar el cambio.")
        self._session.touch()
        return payload

    async def _get_csrf(self, client: httpx.AsyncClient) -> str:
        payload = await self._fetch_json(client, "/1/Device/Users/CSRF")
        if not isinstance(payload, dict):
            raise RouterActionError(
                "No se pudo obtener el token CSRF del router; vuelve a conectar."
            )
        token = str(payload.get("CSRF") or payload.get("csrf") or "").strip()
        self._csrf = token
        return token

    def _remember_hosts(self, payload: Any, reset: bool = False) -> None:
        raws = _extract_client_list(payload)
        if not raws:
            return
        if reset:
            self._hosts_raw_by_mac = {}
        for raw in raws:
            mac = _normalize_router_mac(
                _pick(raw, "macaddr", "macaddress", "mac_address", "mac", "hwaddr")
            )
            if not mac:
                continue
            existing = self._hosts_raw_by_mac.get(mac)
            current = dict(raw)
            if existing is None:
                self._hosts_raw_by_mac[mac] = current
                continue
            merged = dict(existing)
            for key, value in current.items():
                if key not in merged or merged[key] in (None, ""):
                    merged[key] = value
            existing_ip = _pick(existing, "ip", "ipaddr")
            current_ip = _pick(current, "ip", "ipaddr")
            if IP_RE.match(str(current_ip or "")) and not IP_RE.match(str(existing_ip or "")):
                for key, value in current.items():
                    if key.lower() in ("ip", "ipaddr", "ipaddress", "address", "comnum"):
                        merged[key] = value
            self._hosts_raw_by_mac[mac] = merged

    def _remember_wifi_clients(self, payload: Any, reset: bool = False) -> None:
        if reset:
            self._wifi_macs = set()
        for raw in _extract_client_list(payload):
            mac = _normalize_router_mac(
                _pick(raw, "mac", "macaddr", "macaddress", "mac_address")
            )
            if mac:
                self._wifi_macs.add(mac)

    async def _load_access_control(self, client: httpx.AsyncClient) -> bool:
        status_payload = await self._fetch_json(client, "/1/Device/WiFi/AccessControl/Status")
        acl_payload = await self._fetch_json(client, "/1/Device/WiFi/AccessControl")
        if not isinstance(status_payload, dict) or not isinstance(acl_payload, dict):
            self._ac_available = False
            self._ac_block_type = None
            self._ac_mesh_enable = None
            self._ac_rules = []
            return False
        block_type = _pick(status_payload, "blocktype") or _pick(acl_payload, "blocktype")
        mesh = _pick(status_payload, "meshenable") or _pick(acl_payload, "meshenable")
        self._ac_block_type = str(block_type or "Allow All")
        self._ac_mesh_enable = str(mesh or "0")
        raw_rules = _pick(acl_payload, "rules_list", "ruleslist") or []
        self._ac_rules = (
            [dict(item) for item in raw_rules if isinstance(item, dict)]
            if isinstance(raw_rules, list)
            else []
        )
        self._ac_available = True
        return True

    async def _refresh_hosts_only(self, client: httpx.AsyncClient) -> None:
        payload = await self._fetch_json(client, "/1/Device/Hosts")
        if isinstance(payload, (dict, list)):
            self._remember_hosts(payload, reset=True)

    async def _refresh_router_state(self, client: httpx.AsyncClient) -> None:
        await self._refresh_hosts_only(client)
        wifi_payload = await self._fetch_json(client, "/1/Device/WiFi/Client")
        if isinstance(wifi_payload, (dict, list)):
            self._remember_wifi_clients(wifi_payload, reset=True)
        await self._load_access_control(client)

    @staticmethod
    def _rule_mac(rule: dict[str, Any]) -> str | None:
        return _normalize_router_mac(
            _pick(rule, "macaddr", "mac", "macaddress", "mac_address")
        )

    @classmethod
    def _find_acl_rule(cls, rules: list[dict[str, Any]], mac: str) -> int | None:
        for index, rule in enumerate(rules):
            if cls._rule_mac(rule) == mac:
                return index
        return None

    @staticmethod
    def _new_acl_rule(mac: str, hostname: str | None) -> dict[str, Any]:
        label = decode_router_text(hostname) or mac
        return {
            "hostName": _js_escape(label.lower()),
            "macAddr": mac.upper(),
            "managed": "YES",
            "allowChange": True,
        }

    def _is_acl_blocked(self, mac: str, interface: str | None = None) -> bool:
        if not self._ac_available:
            return False
        block_type = (self._ac_block_type or "").strip().lower()
        in_rules = self._find_acl_rule(self._ac_rules, mac) is not None
        if block_type == "block listed":
            return in_rules
        if block_type == "allow listed":
            wireless = mac in self._wifi_macs or _looks_wireless(interface)
            return wireless and not in_rules
        return False

    @staticmethod
    def _is_host_paused(raw: dict[str, Any] | None) -> bool:
        if not raw:
            return False
        paused_flag = _parse_bool(_pick(raw, "paused"))
        if paused_flag is not None:
            return paused_flag
        action = str(_pick(raw, "action") or "").strip().lower()
        return action in {"pause", "paused"}

    def _supports_pause(self) -> bool:
        for raw in self._hosts_raw_by_mac.values():
            enabled = _pick(raw, "appenable")
            if enabled is not None and str(enabled).strip().upper() == "TRUE":
                return True
        return False

    def _annotate_clients(self, clients: list[RouterClient]) -> None:
        for client in clients:
            if not client.mac:
                continue
            raw = self._hosts_raw_by_mac.get(client.mac)
            interface = client.interface_type or (
                decode_router_text(_pick(raw, "connecttype")) if raw else None
            )
            acl_blocked = self._is_acl_blocked(client.mac, interface)
            paused = self._is_host_paused(raw)
            client.blocked = bool(acl_blocked or paused)
            client.block_method = "wifi-acl" if acl_blocked else "pause" if paused else None

    async def _save_access_control(
        self,
        client: httpx.AsyncClient,
        block_type: str,
        rules: list[dict[str, Any]],
    ) -> None:
        clean_rules = [
            {key: value for key, value in rule.items() if key.lower() != "id"}
            for rule in rules
        ]
        model = {"blockType": block_type, "Rules_List": clean_rules, "id": 1}
        await self._put_model(client, "/1/Device/WiFi/AccessControl", model)
        await self._load_access_control(client)

    async def _block_with_access_control(
        self,
        client: httpx.AsyncClient,
        mac: str,
        hostname: str | None,
    ) -> bool:
        if not await self._load_access_control(client):
            return False
        if str(self._ac_mesh_enable or "0").strip() == "1":
            raise RouterActionError(
                "El control de acceso Wi-Fi del router está en modo solo lectura (Mesh)."
            )
        block_type = (self._ac_block_type or "Allow All").strip()
        rules = [dict(rule) for rule in self._ac_rules]
        target_index = self._find_acl_rule(rules, mac)
        new_mode = block_type
        changed = False
        normalized_mode = block_type.lower()
        if normalized_mode == "block listed":
            if target_index is None:
                rules.append(self._new_acl_rule(mac, hostname))
                changed = True
        elif normalized_mode == "allow listed":
            if target_index is not None:
                rules.pop(target_index)
                changed = True
        else:
            new_mode = "Block Listed"
            if target_index is None:
                rules.append(self._new_acl_rule(mac, hostname))
            changed = True
        if changed:
            await self._save_access_control(client, new_mode, rules)
        if not self._is_acl_blocked(mac, "Wireless"):
            raise RouterActionError("El router no confirmó el bloqueo Wi-Fi del dispositivo.")
        return True

    async def _unblock_with_access_control(
        self,
        client: httpx.AsyncClient,
        mac: str,
        hostname: str | None,
    ) -> bool:
        if not await self._load_access_control(client):
            return False
        if str(self._ac_mesh_enable or "0").strip() == "1":
            raise RouterActionError(
                "El control de acceso Wi-Fi del router está en modo solo lectura (Mesh)."
            )
        block_type = (self._ac_block_type or "Allow All").strip()
        rules = [dict(rule) for rule in self._ac_rules]
        target_index = self._find_acl_rule(rules, mac)
        changed = False
        normalized_mode = block_type.lower()
        if normalized_mode == "block listed":
            if target_index is not None:
                rules.pop(target_index)
                changed = True
        elif normalized_mode == "allow listed" and target_index is None:
            rules.append(self._new_acl_rule(mac, hostname))
            changed = True
        if changed:
            await self._save_access_control(client, block_type, rules)
        if self._is_acl_blocked(mac, "Wireless"):
            raise RouterActionError(
                "El router no confirmó el desbloqueo Wi-Fi del dispositivo."
            )
        return True

    async def _block_with_pause(
        self,
        client: httpx.AsyncClient,
        mac: str,
        hostname: str | None,
    ) -> bool:
        del hostname
        raw = self._hosts_raw_by_mac.get(mac)
        if raw is None:
            return False
        app_enable = _pick(raw, "appenable")
        if app_enable is not None and str(app_enable).strip().upper() != "TRUE":
            raise RouterActionError("El router no permite pausar Internet en este dispositivo.")
        if self._is_host_paused(raw):
            return True
        model = dict(raw)
        model["id"] = "1"
        model["action"] = "Pause"
        await self._put_model(client, "/1/Device/Hosts/Pause", model)
        await self._refresh_hosts_only(client)
        updated = self._hosts_raw_by_mac.get(mac)
        if updated is None or not self._is_host_paused(updated):
            raise RouterActionError(
                "El router no confirmó la pausa de Internet del dispositivo."
            )
        return True

    async def _unblock_with_pause(self, client: httpx.AsyncClient, mac: str) -> bool:
        raw = self._hosts_raw_by_mac.get(mac)
        if raw is None or not self._is_host_paused(raw):
            return False
        app_enable = _pick(raw, "appenable")
        if app_enable is not None and str(app_enable).strip().upper() != "TRUE":
            raise RouterActionError(
                "El router no permite reanudar Internet en este dispositivo."
            )
        model = dict(raw)
        model["id"] = "1"
        model["action"] = "Resume"
        await self._put_model(client, "/1/Device/Hosts/Pause", model)
        await self._refresh_hosts_only(client)
        updated = self._hosts_raw_by_mac.get(mac)
        if updated is not None and self._is_host_paused(updated):
            raise RouterActionError(
                "El router no confirmó la reanudación de Internet del dispositivo."
            )
        return True

    async def get_wifi_networks(self) -> list[RouterWifiNetwork]:
        if self.info is None:
            await self.detect()
        if not await self._ensure_authenticated():
            return []
        client = await self._get_client()
        payload = await self._fetch_json(client, "/1/Device/WiFi/SSIDs")
        if not isinstance(payload, dict):
            return []
        networks: list[RouterWifiNetwork] = []
        for raw in _extract_ssid_list(payload):
            ssid = decode_router_text(_pick(raw, "ssidname", "ssid", "name"))
            if not ssid:
                continue
            password = (
                decode_router_text(_pick(raw, "passphrase", "pass_phrase", "password", "key"))
                or ""
            )
            security = decode_router_text(
                _pick(raw, "authmode", "secumode", "security", "encrypttype", "encryption")
            )
            band = decode_router_text(_pick(raw, "band", "frequency"))
            enabled = _parse_bool(_pick(raw, "wlsenable", "enable", "enabled", "wlsonoff"))
            networks.append(
                RouterWifiNetwork(
                    ssid=ssid,
                    password=password,
                    security=security,
                    band=band,
                    enabled=enabled is not False,
                )
            )
        if self.info is not None and networks:
            self.info.supports_wifi_password = True
        return networks

    async def get_clients(self) -> list[RouterClient]:
        if self.info is None:
            await self.detect()
        if not await self._ensure_authenticated():
            return []
        client = await self._get_client()
        self._tried_endpoints = []
        self._hosts_raw_by_mac = {}
        self._wifi_macs = set()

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
                self._remember_wifi_clients(payload)
                working = working or endpoint
                continue
            hosts_clients = merge_router_clients(hosts_clients, parsed)
            self._remember_hosts(payload)
            working = endpoint
            # Once the full Hitron host table is available, also enrich it with the
            # Wi-Fi client table (band/RSSI) when the firmware exposes it.
            if endpoint in HOSTS_ENDPOINTS:
                wifi_payload = await self._fetch_json(client, "/1/Device/WiFi/Client")
                if isinstance(wifi_payload, (dict, list)):
                    wifi_clients = merge_router_clients(
                        wifi_clients,
                        parse_client_payloads(wifi_payload),
                    )
                    self._remember_wifi_clients(wifi_payload)
                break

        await self._load_access_control(client)
        clients = merge_router_clients(hosts_clients, wifi_clients)
        self._annotate_clients(clients)
        acl_supported = (
            self._ac_available
            and str(self._ac_mesh_enable or "0").strip() != "1"
        )
        pause_supported = self._supports_pause()
        if self.info is not None:
            self.info.supports_wifi_access_control = acl_supported
            self.info.supports_pause = pause_supported
            self.info.supports_block = acl_supported or pause_supported
            self.info.supports_unblock = acl_supported or pause_supported
        if clients:
            self._working_endpoint = working
            if self.info is not None:
                self.info.supports_client_list = True
                self.info.error = None
            return clients
        if self.info is not None:
            self.info.supports_client_list = False
            if self._session.active:
                self.info.error = (
                    "El router Hitron respondió al login, pero no devolvió clientes en "
                    "/1/Device/Hosts ni /1/Device/WiFi/Client. Usa el modo presencia o "
                    "importa la tabla de clientes."
                )
            elif not self.info.error:
                self.info.error = "La sesión del router Hitron caducó; vuelve a conectar."
        return []

    async def block_client(self, mac: str) -> bool:
        normalized = _normalize_router_mac(mac)
        if not normalized:
            raise RouterActionError("El router no está autenticado.")
        if not await self._ensure_authenticated():
            raise RouterActionError("El router no está autenticado.")
        if self.info is None:
            await self.detect()
        client = await self._get_client()
        await self._refresh_router_state(client)
        raw = self._hosts_raw_by_mac.get(normalized)
        hostname = (
            decode_router_text(_pick(raw, "hostname", "host_name", "name"))
            if raw is not None
            else None
        )
        interface = (
            decode_router_text(_pick(raw, "connecttype", "interface"))
            if raw is not None
            else None
        )
        wireless = normalized in self._wifi_macs or _looks_wireless(interface)
        if raw is not None and interface and not wireless:
            method_order: tuple[str, ...] = ("pause",)
        else:
            method_order = ("wifi-acl", "pause")
        errors: list[str] = []
        for method in method_order:
            try:
                if method == "wifi-acl":
                    if await self._block_with_access_control(client, normalized, hostname):
                        return True
                elif await self._block_with_pause(client, normalized, hostname):
                    return True
            except RouterActionError as exc:
                errors.append(str(exc))
        if errors:
            raise RouterActionError("; ".join(dict.fromkeys(errors)))
        raise RouterActionError(
            "El router no expone un método de bloqueo compatible con este dispositivo."
        )

    async def unblock_client(self, mac: str) -> bool:
        normalized = _normalize_router_mac(mac)
        if not normalized:
            raise RouterActionError("El router no está autenticado.")
        if not await self._ensure_authenticated():
            raise RouterActionError("El router no está autenticado.")
        if self.info is None:
            await self.detect()
        client = await self._get_client()
        await self._refresh_router_state(client)
        raw = self._hosts_raw_by_mac.get(normalized)
        hostname = (
            decode_router_text(_pick(raw, "hostname", "host_name", "name"))
            if raw is not None
            else None
        )
        interface = (
            decode_router_text(_pick(raw, "connecttype", "interface"))
            if raw is not None
            else None
        )
        wireless = normalized in self._wifi_macs or _looks_wireless(interface)
        effective_interface = interface or ("Wireless" if wireless else None)
        acl_supported = (
            self._ac_available
            and str(self._ac_mesh_enable or "0").strip() != "1"
        )
        pause_supported = raw is not None and (
            _pick(raw, "appenable") is None
            or str(_pick(raw, "appenable")).strip().upper() == "TRUE"
        )
        errors: list[str] = []
        changed = False
        acl_blocked = acl_supported and self._is_acl_blocked(normalized, effective_interface)
        if acl_blocked:
            try:
                await self._unblock_with_access_control(client, normalized, hostname)
                changed = True
            except RouterActionError as exc:
                errors.append(str(exc))
        if raw is not None and self._is_host_paused(raw):
            try:
                if await self._unblock_with_pause(client, normalized):
                    changed = True
            except RouterActionError as exc:
                errors.append(str(exc))
        if errors and not changed:
            raise RouterActionError("; ".join(dict.fromkeys(errors)))
        if not acl_supported and not pause_supported:
            raise RouterActionError("El router no expone un método de desbloqueo compatible.")
        await self._refresh_router_state(client)
        raw_after = self._hosts_raw_by_mac.get(normalized)
        interface_after = (
            decode_router_text(_pick(raw_after, "connecttype", "interface"))
            if raw_after is not None
            else effective_interface
        )
        still_acl = self._is_acl_blocked(
            normalized,
            interface_after or ("Wireless" if wireless else None),
        )
        still_paused = self._is_host_paused(raw_after)
        if still_acl or still_paused:
            raise RouterActionError("El router no confirmó el desbloqueo del dispositivo.")
        return True
