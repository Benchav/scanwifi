"""SSDP / UPnP discovery and safe XML device descriptor parser."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import xml.etree.ElementTree as ET
from urllib.parse import urlparse

import httpx

from scanwifi.config import ScanConfig
from scanwifi.domain.models import HostCandidate, NetworkContext, Signal, SignalType

SSDP_ADDR = ("239.255.255.250", 1900)
MAX_XML_BYTES = 262_144


def _build_msearch(st: str = "ssdp:all") -> bytes:
    """Build an SSDP M-SEARCH multicast payload."""
    lines = [
        "M-SEARCH * HTTP/1.1",
        f"HOST: {SSDP_ADDR[0]}:{SSDP_ADDR[1]}",
        'MAN: "ssdp:discover"',
        "MX: 1",
        f"ST: {st}",
        "",
        "",
    ]
    return "\r\n".join(lines).encode("ascii")


def _parse_ssdp_headers(raw_packet: bytes) -> dict[str, str]:
    """Parse HTTP-like SSDP response headers into lowercase keys."""
    text = raw_packet.decode("utf-8", errors="ignore")
    headers: dict[str, str] = {}
    for line in text.splitlines()[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return headers


def parse_upnp_xml(xml_text: str) -> dict[str, str]:
    """Extract manufacturer, model, friendlyName, deviceType, and UDN from UPnP XML."""
    if len(xml_text.encode("utf-8", errors="ignore")) > MAX_XML_BYTES:
        return {}
    if "<!ENTITY" in xml_text.upper() or "<!DOCTYPE" in xml_text.upper():
        return {}
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return {}

    extracted: dict[str, str] = {}
    wanted = {
        "friendlyname": "friendly_name",
        "manufacturer": "manufacturer",
        "modelname": "model_name",
        "modelnumber": "model_number",
        "devicetype": "device_type",
        "udn": "udn",
        "serialnumber": "serial_number",
        "presentationurl": "presentation_url",
        "manufacturerurl": "manufacturer_url",
        "modeldescription": "model_description",
    }
    for elem in root.iter():
        tag = elem.tag.split("}")[-1].lower()
        if tag in wanted and elem.text and elem.text.strip():
            key = wanted[tag]
            if key not in extracted:
                extracted[key] = elem.text.strip()
    return extracted


class _SsdpProtocol(asyncio.DatagramProtocol):
    """Asyncio UDP datagram receiver collecting SSDP replies."""

    def __init__(self) -> None:
        self.responses: list[tuple[str, dict[str, str]]] = []
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        assert isinstance(transport, asyncio.DatagramTransport)
        self.transport = transport

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        headers = _parse_ssdp_headers(data)
        self.responses.append((addr[0], headers))


def _is_safe_local_url(url: str, expected_ip: str) -> bool:
    """Verify SSDP LOCATION points to a local private HTTP endpoint matching expected_ip."""
    try:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return False
        ip_obj = ipaddress.IPv4Address(parsed.hostname)
        return str(ip_obj) == expected_ip and (ip_obj.is_private or ip_obj.is_link_local)
    except ValueError:
        return False


class SsdpSignalCollector:
    """Queries SSDP multicast and fetches UPnP XML descriptors for TVs, TV Boxes, and Routers."""

    name = "ssdp"

    async def collect(
        self,
        hosts: list[HostCandidate],
        context: NetworkContext,
        config: ScanConfig,
    ) -> list[Signal]:
        """Broadcast SSDP M-SEARCH and fetch deviceDesc.xml for hosts in the active subnet."""
        del hosts
        if not config.enable_ssdp:
            return []

        subnet = ipaddress.IPv4Network(context.subnet_cidr, strict=False)
        loop = asyncio.get_running_loop()
        protocol = _SsdpProtocol()
        transport: asyncio.DatagramTransport | None = None
        signals: list[Signal] = []

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((context.local_ip, 0))
            sock.setblocking(False)
            transport, _ = await loop.create_datagram_endpoint(lambda: protocol, sock=sock)

            transport.sendto(_build_msearch("ssdp:all"), SSDP_ADDR)
            transport.sendto(_build_msearch("upnp:rootdevice"), SSDP_ADDR)
            await asyncio.sleep(config.effective_ssdp_sec())
        except OSError:
            return signals
        finally:
            if transport is not None:
                transport.close()

        locations_by_ip: dict[str, set[str]] = {}
        for ip, headers in protocol.responses:
            try:
                if ipaddress.IPv4Address(ip) not in subnet:
                    continue
            except ValueError:
                continue
            server_hdr = headers.get("server")
            if server_hdr:
                signals.append(
                    Signal(
                        ip=ip,
                        source=SignalType.SSDP,
                        key="server",
                        value=server_hdr,
                    )
                )
            loc = headers.get("location")
            if loc and _is_safe_local_url(loc, ip):
                locations_by_ip.setdefault(ip, set()).add(loc)

        async with httpx.AsyncClient(timeout=1.5, verify=False) as client:
            tasks = []
            for ip, urls in locations_by_ip.items():
                for url in sorted(urls)[:2]:
                    tasks.append(self._fetch_descriptor(client, ip, url))
            fetched = await asyncio.gather(*tasks)
            for item_signals in fetched:
                signals.extend(item_signals)

        unique: dict[tuple[str, str, str], Signal] = {}
        for signal in signals:
            unique[(signal.ip, signal.key, signal.value)] = signal
        return list(unique.values())

    async def _fetch_descriptor(
        self,
        client: httpx.AsyncClient,
        ip: str,
        url: str,
    ) -> list[Signal]:
        """Fetch and parse a single UPnP XML descriptor."""
        out: list[Signal] = []
        try:
            resp = await client.get(url)
            if resp.status_code != 200 or len(resp.content) > MAX_XML_BYTES:
                return out
            info = parse_upnp_xml(resp.text)
            for k, v in info.items():
                out.append(
                    Signal(
                        ip=ip,
                        source=SignalType.SSDP,
                        key=k,
                        value=v,
                        metadata={"url": url},
                    )
                )
        except httpx.HTTPError:
            return out
        return out
