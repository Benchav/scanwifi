"""High-signal TCP port probing, HTTP title/banner grabbing, and TTL signal collector."""

from __future__ import annotations

import asyncio
import contextlib
import html
import re

from scanwifi.config import ScanConfig
from scanwifi.domain.models import HostCandidate, NetworkContext, Signal, SignalType

HIGH_SIGNAL_PORTS: tuple[int, ...] = (
    22,     # SSH (Linux / macOS / Routers)
    80,     # HTTP Admin / Web UI
    139,    # NetBIOS Session
    443,    # HTTPS Admin / Web UI
    445,    # SMB (Windows / NAS / Samba)
    515,    # LPD Printing
    554,    # RTSP (IP Cameras / NVRs)
    631,    # IPP (Printers / CUPS)
    3389,   # RDP (Windows)
    5000,   # Synology / Flask / UPnP
    5357,   # WSDAPI (Windows Network Discovery)
    5555,   # Android ADB (Android TV / TV Box / Dev Phone)
    5900,   # VNC / Apple Screen Sharing
    5985,   # WinRM (Windows)
    7000,   # AirPlay (Smart TV / Apple TV)
    8008,   # Google Cast / Chromecast / Android TV
    8009,   # Google Cast TLS
    8080,   # Alt HTTP / TV / Router UI
    9100,   # Raw JetDirect Printing
    62078,  # Apple lockdownd (iPhone / iPad)
)

SERVER_HEADER_RE = re.compile(r"^Server:\s*(.+)$", re.IGNORECASE | re.MULTILINE)
HTML_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


async def _probe_port(ip: str, port: int, timeout: float) -> tuple[bool, str | None, str | None]:
    """Check if TCP port is open and extract optional Server/SSH banner and HTTP title."""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port),
            timeout=timeout,
        )
    except (TimeoutError, OSError):
        return False, None, None

    banner: str | None = None
    page_title: str | None = None
    try:
        if port == 22:
            raw = await asyncio.wait_for(reader.read(256), timeout=0.35)
            text = raw.decode("utf-8", errors="ignore").strip()
            if text:
                banner = text.splitlines()[0][:120]
        elif port in (80, 8080):
            req = f"GET / HTTP/1.1\r\nHost: {ip}\r\nConnection: close\r\n\r\n".encode("ascii")
            writer.write(req)
            await writer.drain()
            raw = await asyncio.wait_for(reader.read(2048), timeout=0.55)
            text = raw.decode("utf-8", errors="ignore")
            srv_match = SERVER_HEADER_RE.search(text)
            if srv_match:
                banner = srv_match.group(1).strip()[:120]
            title_match = HTML_TITLE_RE.search(text)
            if title_match:
                cleaned_title = " ".join(html.unescape(title_match.group(1)).split())
                if cleaned_title and len(cleaned_title) <= 80:
                    page_title = cleaned_title
    except (TimeoutError, OSError):
        pass
    finally:
        writer.close()
        with contextlib.suppress(OSError):
            await writer.wait_closed()

    return True, banner, page_title


class PortBannerCollector:
    """Probes high-signal TCP ports and emits port, banner, HTTP title, and TTL signals."""

    name = "port_banner"

    async def collect(
        self,
        hosts: list[HostCandidate],
        context: NetworkContext,
        config: ScanConfig,
    ) -> list[Signal]:
        """Collect open port, service banner, and TTL signals for all discovered hosts."""
        del context
        signals: list[Signal] = []

        for host in hosts:
            if host.ttl is not None:
                signals.append(
                    Signal(
                        ip=host.ip,
                        source=SignalType.TTL,
                        key="ttl",
                        value=str(host.ttl),
                    )
                )

        if not config.enable_port_probe:
            return signals

        semaphore = asyncio.Semaphore(config.probe_concurrency)

        async def inspect_host(host: HostCandidate) -> None:
            async def check_one(port: int) -> None:
                async with semaphore:
                    is_open, banner, title = await _probe_port(
                        host.ip,
                        port,
                        config.tcp_timeout_sec,
                    )
                    if not is_open:
                        return
                    signals.append(
                        Signal(
                            ip=host.ip,
                            source=SignalType.PORT_BANNER,
                            key="open_port",
                            value=str(port),
                        )
                    )
                    if banner:
                        signals.append(
                            Signal(
                                ip=host.ip,
                                source=SignalType.PORT_BANNER,
                                key=f"banner_{port}",
                                value=banner,
                            )
                        )
                    if title:
                        signals.append(
                            Signal(
                                ip=host.ip,
                                source=SignalType.PORT_BANNER,
                                key=f"http_title_{port}",
                                value=title,
                            )
                        )

            await asyncio.gather(*(check_one(p) for p in HIGH_SIGNAL_PORTS))

        await asyncio.gather(*(inspect_host(h) for h in hosts))
        return signals
