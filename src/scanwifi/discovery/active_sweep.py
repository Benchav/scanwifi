"""Hybrid L2/L3 discovery using Windows SendARP, ARP cache, TCP/ICMP wakeup, and optional Scapy."""

from __future__ import annotations

import asyncio
import contextlib
import ctypes
import ipaddress
import platform
import re
import socket
import struct

from scanwifi.config import ScanConfig
from scanwifi.discovery.arp_table import normalize_mac, read_arp_table
from scanwifi.domain.models import HostCandidate, NetworkContext

WAKEUP_PORTS = (80, 443, 445, 5353, 62078, 8008, 9100)
TTL_PATTERN = re.compile(r"ttl[=:]\s*(\d+)", re.IGNORECASE)
MAX_SWEEP_HOSTS = 1024


def _send_arp_windows_single(ip: str) -> str | None:
    """Resolve MAC for an IPv4 address using native Windows iphlpapi.SendARP (L2 Who-Has)."""
    if platform.system().lower() != "windows":
        return None
    try:
        windll = getattr(ctypes, "windll", None)
        if windll is None:
            return None
        iphlpapi = windll.iphlpapi
        dest_ip = struct.unpack("<I", socket.inet_aton(ip))[0]
        mac_buf = (ctypes.c_ubyte * 6)()
        mac_len = ctypes.c_ulong(6)
        res = iphlpapi.SendARP(
            ctypes.c_ulong(dest_ip),
            ctypes.c_ulong(0),
            ctypes.byref(mac_buf),
            ctypes.byref(mac_len),
        )
        if res == 0 and mac_len.value == 6:
            raw = ":".join(f"{b:02X}" for b in mac_buf)
            return normalize_mac(raw)
    except (OSError, AttributeError, ValueError):
        return None
    return None


async def _send_arp_sweep_windows(
    hosts: list[str],
    local_ip: str,
    concurrency: int = 64,
) -> dict[str, str]:
    """Run two staggered L2 SendARP waves on Windows to catch sleeping Wi-Fi clients."""
    if platform.system().lower() != "windows":
        return {}

    found: dict[str, str] = {}
    semaphore = asyncio.Semaphore(concurrency)

    async def resolve_one(ip: str) -> None:
        if ip == local_ip or ip in found:
            return
        async with semaphore:
            mac = await asyncio.to_thread(_send_arp_windows_single, ip)
            if mac:
                found[ip] = mac

    # Wave 1
    await asyncio.gather(*(resolve_one(ip) for ip in hosts))

    # Wave 2 for remaining IPs after brief delay to catch devices in DTIM Wi-Fi sleep
    remaining = [ip for ip in hosts if ip not in found and ip != local_ip]
    if remaining:
        await asyncio.sleep(0.35)
        await asyncio.gather(*(resolve_one(ip) for ip in remaining))

    return found


async def _tcp_ping(ip: str, timeout: float) -> bool:
    """Attempt a short TCP connect to common ports to wake sleeping devices."""
    for port in (62078, 80, 443, 445, 7000, 8008):
        try:
            conn = asyncio.open_connection(ip, port)
            reader, writer = await asyncio.wait_for(conn, timeout=timeout)
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()
            del reader
            return True
        except ConnectionRefusedError:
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
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=1.2)
        text = stdout.decode(errors="ignore")
        ttl_match = TTL_PATTERN.search(text)
        ttl = int(ttl_match.group(1)) if ttl_match else None
        alive = proc.returncode == 0 or ttl is not None
        return alive, ttl
    except (TimeoutError, OSError):
        return False, None


def _multicast_wakeup_burst(local_ip: str) -> None:
    """Send lightweight mDNS/SSDP/WSD multicast triggers to wake responsive LAN peers."""
    ssdp_probe = (
        b"M-SEARCH * HTTP/1.1\r\n"
        b"HOST: 239.255.255.250:1900\r\n"
        b'MAN: "ssdp:discover"\r\n'
        b"MX: 1\r\n"
        b"ST: ssdp:all\r\n\r\n"
    )
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.settimeout(0.2)
        sock.bind((local_ip, 0))
        sock.sendto(ssdp_probe, ("239.255.255.250", 1900))
        sock.close()
    except OSError:
        pass


def _try_scapy_arp(subnet_cidr: str) -> dict[str, str]:
    """Run optional L2 ARP broadcast scan when Scapy + Npcap/raw sockets are available."""
    try:
        from scapy.all import ARP, Ether, srp  # type: ignore[import-not-found]
    except ImportError:
        return {}

    try:
        packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet_cidr)
        answered, _ = srp(packet, timeout=1.8, retry=1, verbose=0)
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
    """Discovers active LAN hosts using L2 SendARP, Scapy, TCP/ICMP wakeup, and ARP table."""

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

        await asyncio.to_thread(_multicast_wakeup_burst, context.local_ip)

        scapy_map: dict[str, str] = {}
        if config.use_scapy_if_available:
            scapy_map = await asyncio.to_thread(_try_scapy_arp, context.subnet_cidr)

        # Native Windows L2 SendARP sweep (fast, accurate, works without Npcap/admin)
        win_arp_map = await _send_arp_sweep_windows(
            hosts_to_scan,
            local_ip=context.local_ip,
            concurrency=config.wakeup_concurrency,
        )

        # TCP wakeup sweep for non-Windows or hosts that didn't reply to SendARP yet
        is_windows = platform.system().lower() == "windows"
        tcp_targets = (
            [ip for ip in hosts_to_scan if ip not in win_arp_map and ip != context.local_ip]
            if is_windows
            else [ip for ip in hosts_to_scan if ip != context.local_ip]
        )

        semaphore = asyncio.Semaphore(config.wakeup_concurrency)
        alive_l3: set[str] = set()
        ttl_map: dict[str, int] = {}

        async def probe_tcp(ip: str) -> None:
            async with semaphore:
                if await _tcp_ping(ip, timeout=min(0.25, config.tcp_timeout_sec)):
                    alive_l3.add(ip)

        if tcp_targets:
            await asyncio.gather(*(probe_tcp(ip) for ip in tcp_targets))

        os_arp_map = read_arp_table(context.subnet_cidr)
        merged_macs: dict[str, str] = {**os_arp_map, **win_arp_map, **scapy_map}

        # Run lightweight ICMP TTL check ONLY on discovered hosts (not all 254 IPs!)
        discovered_ips = set(merged_macs.keys()) | alive_l3 | {context.local_ip}
        if context.gateway_ip and ipaddress.IPv4Address(context.gateway_ip) in network:
            discovered_ips.add(context.gateway_ip)

        async def probe_ttl(ip: str) -> None:
            if ip == context.local_ip:
                return
            async with semaphore:
                alive, ttl = await _icmp_ping(ip)
                if alive:
                    alive_l3.add(ip)
                if ttl is not None:
                    ttl_map[ip] = ttl

        await asyncio.gather(*(probe_ttl(ip) for ip in discovered_ips))

        # Re-read OS ARP once more in case TTL/TCP probes populated an extra entry
        final_os_arp = read_arp_table(context.subnet_cidr)
        merged_macs = {**final_os_arp, **merged_macs}

        candidates: list[HostCandidate] = []
        for ip in sorted(discovered_ips, key=lambda item: ipaddress.IPv4Address(item)):
            is_local = ip == context.local_ip
            mac = context.local_mac if is_local and context.local_mac else merged_macs.get(ip)
            sources: list[str] = []
            if ip in scapy_map:
                sources.append("scapy_arp")
            if ip in win_arp_map:
                sources.append("win_sendarp")
            if ip in final_os_arp:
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
