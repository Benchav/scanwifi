"""Fast hybrid L2/L3 discovery using 128-thread Windows SendARP, ARP cache, and TCP/ICMP."""

from __future__ import annotations

import asyncio
import concurrent.futures
import contextlib
import ctypes
import ipaddress
import platform
import re
import socket
import struct

from scanwifi.config import ScanConfig
from scanwifi.discovery.arp_table import normalize_mac, read_arp_table
from scanwifi.discovery.nmap_provider import nmap_available, nmap_sweep
from scanwifi.domain.models import HostCandidate, NetworkContext
from scanwifi.process_utils import hidden_process_creationflags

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
    already_known: set[str],
) -> dict[str, str]:
    """Run high-concurrency L2 SendARP sweep using a dedicated 128-worker thread pool."""
    if platform.system().lower() != "windows":
        return {}

    targets = [ip for ip in hosts if ip != local_ip and ip not in already_known]
    if not targets:
        return {}

    loop = asyncio.get_running_loop()
    found: dict[str, str] = {}

    # Dedicated 128-worker pool prevents queuing 254 blocking SendARP calls on 8-12 threads
    with concurrent.futures.ThreadPoolExecutor(max_workers=128) as pool:
        tasks = {ip: loop.run_in_executor(pool, _send_arp_windows_single, ip) for ip in targets}
        results = await asyncio.gather(*tasks.values())
        for ip, mac in zip(tasks.keys(), results, strict=True):
            if mac:
                found[ip] = mac

    return found


async def _tcp_ping(ip: str, timeout: float) -> bool:
    """Attempt a short TCP connect to common ports to wake sleeping devices."""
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
            creationflags=hidden_process_creationflags(),
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=1.0)
        text = stdout.decode(errors="ignore")
        ttl_match = TTL_PATTERN.search(text)
        ttl = int(ttl_match.group(1)) if ttl_match else None
        alive = proc.returncode == 0 or ttl is not None
        return alive, ttl
    except (TimeoutError, OSError):
        return False, None


def _multicast_wakeup_burst(local_ip: str) -> None:
    """Send lightweight SSDP and mDNS triggers to wake responsive LAN peers."""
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
        answered, _ = srp(packet, timeout=1.5, retry=1, verbose=0)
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
    """Discovers active LAN hosts rapidly using L2 SendARP, Scapy, TCP/ICMP, and ARP cache."""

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

        # Native Windows L2 SendARP sweep with 128-thread pool (~2-4 seconds for /24)
        win_arp_map = await _send_arp_sweep_windows(
            hosts_to_scan,
            local_ip=context.local_ip,
            already_known=set(scapy_map.keys()),
        )

        is_windows = platform.system().lower() == "windows"
        semaphore = asyncio.Semaphore(config.wakeup_concurrency)
        alive_l3: set[str] = set()
        ttl_map: dict[str, int] = {}

        # A full ICMP sweep is the safety net for hosts that did not answer ARP yet.
        # On Windows, SendARP is fast but only sees hosts already present in the
        # neighbour cache; pinging every address wakes devices and fills the ARP table.
        if is_windows and config.deep_sweep:
            sweep_targets = [ip for ip in hosts_to_scan if ip != context.local_ip]

            async def probe_icmp(ip: str) -> None:
                async with semaphore:
                    alive, ttl = await _icmp_ping(ip)
                if alive:
                    alive_l3.add(ip)
                if ttl is not None:
                    ttl_map[ip] = ttl

            await asyncio.gather(*(probe_icmp(ip) for ip in sweep_targets))

        if not is_windows:
            tcp_targets = [ip for ip in hosts_to_scan if ip != context.local_ip]

            async def probe_tcp(ip: str) -> None:
                async with semaphore:
                    if await _tcp_ping(ip, timeout=min(0.25, config.tcp_timeout_sec)):
                        alive_l3.add(ip)

            await asyncio.gather(*(probe_tcp(ip) for ip in tcp_targets))

        os_arp_map = read_arp_table(context.subnet_cidr)
        merged_macs: dict[str, str] = {**os_arp_map, **win_arp_map, **scapy_map}

        discovered_ips = set(merged_macs.keys()) | alive_l3 | {context.local_ip}
        if context.gateway_ip and ipaddress.IPv4Address(context.gateway_ip) in network:
            discovered_ips.add(context.gateway_ip)

        # Second TCP pass for Windows hosts that ignore ICMP but expose a TCP port.
        if is_windows and config.deep_sweep:
            tcp_targets = sorted(
                set(hosts_to_scan) - discovered_ips - {context.local_ip},
                key=lambda item: ipaddress.IPv4Address(item),
            )

            async def probe_tcp_remaining(ip: str) -> None:
                async with semaphore:
                    if await _tcp_ping(ip, timeout=min(0.25, config.tcp_timeout_sec)):
                        alive_l3.add(ip)
                        discovered_ips.add(ip)

            await asyncio.gather(*(probe_tcp_remaining(ip) for ip in tcp_targets))

        # The TCP probes above may have populated the neighbour cache for hosts
        # that ignored ARP initially. Merge those fresh MAC observations.
        late_arp_map = read_arp_table(context.subnet_cidr)
        for ip, mac in late_arp_map.items():
            merged_macs.setdefault(ip, mac)
        discovered_ips.update(late_arp_map.keys())

        # A final SendARP pass catches devices that were woken by the ICMP/TCP burst
        # but had not populated the Windows neighbour cache during the first pass.
        if is_windows and config.deep_sweep:
            unresolved = [
                ip for ip in hosts_to_scan if ip not in merged_macs and ip != context.local_ip
            ]
            if unresolved:
                final_arp_map = await _send_arp_sweep_windows(
                    unresolved,
                    local_ip=context.local_ip,
                    already_known=set(),
                )
                for ip, mac in final_arp_map.items():
                    merged_macs.setdefault(ip, mac)
                    discovered_ips.add(ip)

        nmap_hosts: dict[str, HostCandidate] = {}
        if config.use_nmap_if_available and config.deep_sweep and nmap_available():
            scanned = await asyncio.to_thread(nmap_sweep, context.subnet_cidr)
            for host in scanned:
                nmap_hosts[host.ip] = host
                if host.mac:
                    merged_macs.setdefault(host.ip, host.mac)
                discovered_ips.add(host.ip)

        async def probe_ttl(ip: str) -> None:
            if ip == context.local_ip or ip in ttl_map:
                return
            async with semaphore:
                alive, ttl = await _icmp_ping(ip)
                if alive:
                    alive_l3.add(ip)
                    discovered_ips.add(ip)
                if ttl is not None:
                    ttl_map[ip] = ttl

        await asyncio.gather(*(probe_ttl(ip) for ip in discovered_ips))

        candidates: list[HostCandidate] = []
        for ip in sorted(discovered_ips, key=lambda item: ipaddress.IPv4Address(item)):
            is_local = ip == context.local_ip
            resolved_mac = (
                context.local_mac
                if is_local and context.local_mac
                else merged_macs.get(ip)
            )
            sources: list[str] = []
            if ip in scapy_map:
                sources.append("scapy_arp")
            if ip in win_arp_map:
                sources.append("win_sendarp")
            if ip in os_arp_map:
                sources.append("os_arp")
            if ip in alive_l3:
                sources.append("active_probe")
            if ip in nmap_hosts:
                sources.append("nmap")
            if is_local:
                sources.append("local_interface")

            nmap_host = nmap_hosts.get(ip)
            candidates.append(
                HostCandidate(
                    ip=ip,
                    mac=resolved_mac,
                    hostname=nmap_host.hostname if nmap_host is not None else None,
                    is_gateway=(ip == context.gateway_ip),
                    is_local_host=is_local,
                    ttl=ttl_map.get(ip),
                    discovery_sources=sources,
                )
            )

        return candidates
