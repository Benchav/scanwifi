"""Hybrid L2/L3 discovery using async TCP/ICMP wakeup sweeps, OS ARP cache, and optional Scapy."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import platform
import re

from scanwifi.config import ScanConfig
from scanwifi.discovery.arp_table import normalize_mac, read_arp_table
from scanwifi.domain.models import HostCandidate, NetworkContext

WAKEUP_PORTS = (80, 443, 445, 5353, 62078, 8008, 9100)
TTL_PATTERN = re.compile(r"ttl[=:]\s*(\d+)", re.IGNORECASE)
MAX_SWEEP_HOSTS = 1024


async def _tcp_ping(ip: str, timeout: float) -> bool:
    """Attempt a short TCP connect to common ports to wake sleeping devices and populate ARP."""
    for port in (62078, 80, 443, 445):
        try:
            conn = asyncio.open_connection(ip, port)
            reader, writer = await asyncio.wait_for(conn, timeout=timeout)
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()
            del reader
            return True
        except ConnectionRefusedError:
            # Connection refused proves the host is alive and resolved in ARP
            return True
        except (TimeoutError, OSError):
            continue
    return False


async def _icmp_ping(ip: str) -> tuple[bool, int | None]:
    """Send a single OS ping to elicit ICMP echo reply and extract TTL."""
    is_win = platform.system().lower() == "windows"
    args = ["ping", "-n", "1", "-w", "250", ip] if is_win else ["ping", "-c", "1", "-W", "1", ip]
    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=1.5)
        text = stdout.decode(errors="ignore")
        ttl_match = TTL_PATTERN.search(text)
        ttl = int(ttl_match.group(1)) if ttl_match else None
        alive = proc.returncode == 0 or ttl is not None
        return alive, ttl
    except (TimeoutError, OSError):
        return False, None


def _try_scapy_arp(subnet_cidr: str) -> dict[str, str]:
    """Run optional L2 ARP broadcast scan when Scapy + Npcap/raw sockets are available."""
    try:
        from scapy.all import ARP, Ether, srp  # type: ignore[import-not-found]
    except ImportError:
        return {}

    try:
        packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet_cidr)
        answered, _ = srp(packet, timeout=1.5, verbose=0)
        found: dict[str, str] = {}
        for _, recv in answered:
            ip = str(recv.psrc)
            mac = normalize_mac(str(recv.hwsrc))
            if mac:
                found[ip] = mac
        return found
    except Exception:
        return {}


class HybridDiscoveryProvider:
    """Discovers active LAN hosts reliably without mandatory external drivers."""

    name = "hybrid_arp_sweep"

    async def discover(
        self,
        context: NetworkContext,
        config: ScanConfig,
    ) -> list[HostCandidate]:
        """Sweep the target subnet, merge ARP observations, and return sorted HostCandidates."""
        network = ipaddress.IPv4Network(context.subnet_cidr, strict=False)
        hosts_to_scan = [str(ip) for ip in network.hosts()]
        if len(hosts_to_scan) > MAX_SWEEP_HOSTS:
            raise ValueError(
                f"La subred {context.subnet_cidr} contiene {len(hosts_to_scan)} hosts; "
                f"el limite seguro por escaneo es {MAX_SWEEP_HOSTS} (/22)."
            )

        scapy_map: dict[str, str] = {}
        if config.use_scapy_if_available:
            scapy_map = await asyncio.to_thread(_try_scapy_arp, context.subnet_cidr)

        semaphore = asyncio.Semaphore(config.wakeup_concurrency)
        ttl_map: dict[str, int] = {}
        alive_l3: set[str] = set()

        async def probe_ip(ip: str) -> None:
            if ip == context.local_ip:
                alive_l3.add(ip)
                return
            async with semaphore:
                tcp_ok = await _tcp_ping(ip, timeout=min(0.25, config.tcp_timeout_sec))
                icmp_ok, ttl = await _icmp_ping(ip)
                if tcp_ok or icmp_ok:
                    alive_l3.add(ip)
                if ttl is not None:
                    ttl_map[ip] = ttl

        await asyncio.gather(*(probe_ip(ip) for ip in hosts_to_scan))

        arp_map = read_arp_table(context.subnet_cidr)
        merged_macs: dict[str, str] = {**arp_map, **scapy_map}

        all_ips = set(merged_macs.keys()) | alive_l3 | {context.local_ip}
        if context.gateway_ip and ipaddress.IPv4Address(context.gateway_ip) in network:
            all_ips.add(context.gateway_ip)

        candidates: list[HostCandidate] = []
        for ip in sorted(all_ips, key=lambda item: ipaddress.IPv4Address(item)):
            is_local = ip == context.local_ip
            mac = context.local_mac if is_local and context.local_mac else merged_macs.get(ip)
            sources: list[str] = []
            if ip in scapy_map:
                sources.append("scapy_arp")
            if ip in arp_map:
                sources.append("os_arp")
            if ip in alive_l3:
                sources.append("active_probe")
            if is_local:
                sources.append("local_interface")

            candidates.append(
                HostCandidate(
                    ip=ip,
                    mac=mac,
                    is_gateway=(ip == context.gateway_ip),
                    is_local_host=is_local,
                    ttl=ttl_map.get(ip),
                    discovery_sources=sources,
                )
            )

        return candidates
