"""Generic TR-064 (Broadband Forum CPE) router provider."""

from __future__ import annotations

import xml.etree.ElementTree as ET

import httpx
from httpx import BasicAuth

from scanwifi.router.base import (
    RouterClient,
    RouterCredentials,
    RouterInfo,
    RouterWifiNetwork,
)

TR064_PORTS = (49000, 5000, 8089)
SERVICE_TYPE = "urn:dslforum-org:service:Hosts:1"
MAX_HOSTS = 256


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _find_all(root: ET.Element, name: str) -> list[ET.Element]:
    return [element for element in root.iter() if _local(element.tag) == name]


def _text(element: ET.Element | None) -> str | None:
    if element is None or element.text is None:
        return None
    value = element.text.strip()
    return value or None


def _device_info(root: ET.Element) -> tuple[str | None, str | None, str | None]:
    manufacturer = None
    model = None
    firmware = None
    for element in root.iter():
        tag = _local(element.tag)
        value = _text(element)
        if value is None:
            continue
        if tag == "manufacturer" and not manufacturer:
            manufacturer = value
        elif tag == "modelName" and not model:
            model = value
        elif tag in ("firmwareVersion", "softwareVersion") and not firmware:
            firmware = value
    return manufacturer, model, firmware


def parse_tr064_description(xml_text: str, base_url: str) -> tuple[RouterInfo, str | None] | None:
    """Extract Hosts control URL and device metadata from tr64desc.xml."""
    if "<!DOCTYPE" in xml_text.upper() or "<!ENTITY" in xml_text.upper():
        return None
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None
    manufacturer, model, firmware = _device_info(root)
    control_url: str | None = None
    for service in _find_all(root, "service"):
        service_type = _text(next((c for c in service if _local(c.tag) == "serviceType"), None))
        if service_type != SERVICE_TYPE:
            continue
        control = _text(next((c for c in service if _local(c.tag) == "controlURL"), None))
        if control:
            if control.startswith("http://") or control.startswith("https://"):
                control_url = control
            else:
                control_url = base_url.rstrip("/") + "/" + control.lstrip("/")
            break
    if not control_url:
        return None
    return (
        RouterInfo(
            provider="tr064",
            base_url=base_url,
            manufacturer=manufacturer,
            model=model,
            firmware=firmware,
        ),
        control_url,
    )


def _soap_envelope(action: str, args: dict[str, str | int] | None = None) -> bytes:
    parts = [
        '<?xml version="1.0" encoding="utf-8"?>',
        '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
        's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">',
        "<s:Body>",
        f'<u:{action} xmlns:u="{SERVICE_TYPE}">',
    ]
    for key, value in (args or {}).items():
        parts.append(f"<{key}>{value}</{key}>")
    parts.extend([f"</u:{action}>", "</s:Body>", "</s:Envelope>"])
    return "".join(parts).encode("utf-8")


def parse_tr064_response(xml_text: str) -> dict[str, str]:
    """Parse SOAP response arguments into a flat dictionary."""
    if "<!DOCTYPE" in xml_text.upper() or "<!ENTITY" in xml_text.upper():
        return {}
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return {}
    values: dict[str, str] = {}
    for element in root.iter():
        tag = _local(element.tag)
        if tag == "Body" or tag == "Envelope":
            continue
        if element.text and element.text.strip():
            values[tag] = element.text.strip()
    return values


class Tr064Provider:
    """TR-064 Hosts service client used by compatible ISP routers."""

    name = "tr064"

    def __init__(
        self,
        gateway: str,
        credentials: RouterCredentials | None = None,
    ) -> None:
        self.gateway = gateway
        self.credentials = credentials or RouterCredentials()
        self.base_url: str | None = None
        self.control_url: str | None = None
        self.info: RouterInfo | None = None

    def _client(self, timeout: float = 6.0) -> httpx.AsyncClient:
        auth = None
        if self.credentials.username:
            auth = BasicAuth(self.credentials.username, self.credentials.password)
        return httpx.AsyncClient(
            timeout=httpx.Timeout(timeout, connect=4.0),
            follow_redirects=True,
            auth=auth,
            headers={"User-Agent": "ScanWiFiJoshBen/0.3"},
        )

    async def detect(self) -> RouterInfo | None:
        bases = [self.credentials.base_url] if self.credentials.base_url else []
        bases.extend(f"http://{self.gateway}:{port}" for port in TR064_PORTS)
        async with self._client() as client:
            for base in bases:
                if not base:
                    continue
                for path in ("/tr64desc.xml", "/tr064desc.xml", "/" + "tr64desc.xml"):
                    url = base.rstrip("/") + path
                    try:
                        response = await client.get(url)
                    except httpx.HTTPError:
                        continue
                    if response.status_code != 200 or len(response.content) > 1_000_000:
                        continue
                    parsed = parse_tr064_description(response.text, base)
                    if parsed is None:
                        continue
                    info, control_url = parsed
                    self.base_url = base
                    self.control_url = control_url
                    self.info = info
                    return info
        return None

    async def authenticate(self, credentials: RouterCredentials) -> bool:
        self.credentials = credentials
        info = await self.detect()
        return info is not None

    async def _call(self, action: str, args: dict[str, str | int] | None = None) -> dict[str, str]:
        if self.control_url is None:
            raise RuntimeError("TR-064 no detectado.")
        async with self._client() as client:
            response = await client.post(
                self.control_url,
                content=_soap_envelope(action, args),
                headers={
                    "Content-Type": 'text/xml; charset="utf-8"',
                    "SOAPAction": f'"{SERVICE_TYPE}#{action}"',
                },
            )
            response.raise_for_status()
            return parse_tr064_response(response.text)

    async def get_clients(self) -> list[RouterClient]:
        if self.control_url is None and await self.detect() is None:
            return []
        count_values = await self._call("GetHostNumberOfEntries")
        raw_count = count_values.get("NewHostNumberOfEntries", "0")
        try:
            count = min(MAX_HOSTS, max(0, int(raw_count)))
        except ValueError:
            return []
        clients: list[RouterClient] = []
        for index in range(count):
            try:
                values = await self._call("GetGenericHostEntry", {"NewIndex": index})
            except (httpx.HTTPError, RuntimeError):
                continue
            mac = values.get("NewMACAddress")
            ip = values.get("NewIPAddress")
            hostname = values.get("NewHostName")
            interface = values.get("NewInterfaceType")
            active_raw = values.get("NewActive")
            active = None
            if active_raw is not None:
                active = active_raw.lower() in ("1", "true", "yes")
            lease = None
            try:
                lease = int(values.get("NewLeaseTimeRemaining", ""))
            except ValueError:
                lease = None
            clients.append(
                RouterClient(
                    mac=mac,
                    ip=ip,
                    hostname=hostname,
                    active=active,
                    interface_type=interface,
                    lease_seconds=lease,
                    source="tr064",
                )
            )
        return clients

    async def block_client(self, mac: str) -> bool:
        del mac
        return False

    async def unblock_client(self, mac: str) -> bool:
        del mac
        return False

    async def get_wifi_networks(self) -> list[RouterWifiNetwork]:
        return []
