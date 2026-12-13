"""WS-Discovery (UDP multicast 3702) collector for Windows PCs, Printers, and ONVIF Cameras."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import uuid
import xml.etree.ElementTree as ET

from scanwifi.config import ScanConfig
from scanwifi.domain.models import HostCandidate, NetworkContext, Signal, SignalType

WSD_ADDR = ("239.255.255.250", 3702)
ONVIF_NAME_RE = re.compile(r"onvif://www\.onvif\.org/(?:name|hardware)/([^\s]+)", re.IGNORECASE)


def _build_wsd_probe() -> bytes:
    """Build a standard SOAP WS-Discovery Probe message."""
    msg_id = uuid.uuid4()
    xml = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
        'xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery">'
        "<soap:Header>"
        f"<wsa:MessageID>urn:uuid:{msg_id}</wsa:MessageID>"
        "<wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>"
        "<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action>"
        "</soap:Header>"
        "<soap:Body><wsd:Probe/></soap:Body>"
        "</soap:Envelope>"
    )
    return xml.encode("utf-8")


def parse_wsd_response(xml_text: str) -> dict[str, str]:
    """Extract Types, Scopes, and ONVIF hardware/name hints from WS-Discovery ProbeMatches."""
    if len(xml_text) > 131_072 or "<!DOCTYPE" in xml_text.upper() or "<!ENTITY" in xml_text.upper():
        return {}
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return {}

    info: dict[str, str] = {}
    for elem in root.iter():
        tag = elem.tag.split("}")[-1].lower()
        text = (elem.text or "").strip()
        if not text:
            continue
        if tag == "types" and "types" not in info:
            info["types"] = text
        elif tag == "scopes" and "scopes" not in info:
            info["scopes"] = text
            for match in ONVIF_NAME_RE.findall(text):
                info.setdefault("onvif_hint", match.replace("_", " "))
        elif tag == "xaddrs" and "xaddrs" not in info:
            info["xaddrs"] = text
    return info


class _WsdProtocol(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.responses: list[tuple[str, str]] = []

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self.responses.append((addr[0], data.decode("utf-8", errors="ignore")))


class WsDiscoveryCollector:
    """Discovers Windows WSD hosts, network printers, and ONVIF cameras via UDP/3702."""

    name = "ws_discovery"

    async def collect(
        self,
        hosts: list[HostCandidate],
        context: NetworkContext,
        config: ScanConfig,
    ) -> list[Signal]:
        del hosts
        if not config.enable_ssdp:
            return []

        subnet = ipaddress.IPv4Network(context.subnet_cidr, strict=False)
        loop = asyncio.get_running_loop()
        protocol = _WsdProtocol()
        transport: asyncio.DatagramTransport | None = None
        signals: list[Signal] = []

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((context.local_ip, 0))
            sock.setblocking(False)
            transport, _ = await loop.create_datagram_endpoint(lambda: protocol, sock=sock)
            transport.sendto(_build_wsd_probe(), WSD_ADDR)
            await asyncio.sleep(min(1.5, config.effective_ssdp_sec()))
        except OSError:
            return signals
        finally:
            if transport is not None:
                transport.close()

        seen_ips: set[str] = set()
        for ip, xml_text in protocol.responses:
            try:
                if ipaddress.IPv4Address(ip) not in subnet:
                    continue
            except ValueError:
                continue
            if ip in seen_ips:
                continue
            seen_ips.add(ip)

            parsed = parse_wsd_response(xml_text)
            if not parsed:
                signals.append(
                    Signal(ip=ip, source=SignalType.SSDP, key="wsd_present", value="true")
                )
                continue

            if "types" in parsed:
                signals.append(
                    Signal(ip=ip, source=SignalType.SSDP, key="wsd_types", value=parsed["types"])
                )
            if "onvif_hint" in parsed:
                signals.append(
                    Signal(
                        ip=ip,
                        source=SignalType.SSDP,
                        key="model_name",
                        value=parsed["onvif_hint"],
                    )
                )

        return signals
