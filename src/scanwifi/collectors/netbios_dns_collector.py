"""NetBIOS Node Status (UDP/137) and reverse DNS collector."""

from __future__ import annotations

import asyncio
import socket
import struct

from scanwifi.config import ScanConfig
from scanwifi.domain.models import HostCandidate, NetworkContext, Signal, SignalType

# NetBIOS wildcard query (*) for NBSTAT (type 0x0021, class IN 0x0001)
NBSTAT_PACKET = (
    b"\xa2\x48"  # Transaction ID
    b"\x00\x00"  # Flags: standard query
    b"\x00\x01"  # Questions: 1
    b"\x00\x00"  # Answer RRs
    b"\x00\x00"  # Authority RRs
    b"\x00\x00"  # Additional RRs
    b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00"  # Encoded '*'
    b"\x00\x21"  # Type: NBSTAT
    b"\x00\x01"  # Class: IN
)


def parse_nbstat_response(data: bytes) -> tuple[str | None, str | None]:
    """Extract (machine_name, workgroup) from a raw NetBIOS NBSTAT UDP response."""
    if len(data) < 57:
        return None, None
    # Header (12) + Query name (34) + Type/Class (4) + TTL (4) + DataLen (2) = 56
    try:
        num_names = data[56]
    except IndexError:
        return None, None

    offset = 57
    machine_name: str | None = None
    workgroup: str | None = None

    for _ in range(num_names):
        if offset + 18 > len(data):
            break
        raw_name = data[offset : offset + 15].decode("ascii", errors="ignore").strip()
        suffix = data[offset + 15]
        flags = struct.unpack(">H", data[offset + 16 : offset + 18])[0]
        is_group = bool(flags & 0x8000)
        offset += 18

        if not raw_name or raw_name.startswith("__"):
            continue
        if suffix == 0x00 and not is_group and machine_name is None:
            machine_name = raw_name
        elif suffix == 0x00 and is_group and workgroup is None:
            workgroup = raw_name
        elif suffix == 0x20 and not is_group and machine_name is None:
            machine_name = raw_name

    return machine_name, workgroup


def _query_nbstat_sync(ip: str, timeout: float = 0.45) -> tuple[str | None, str | None]:
    """Send a single UDP/137 NetBIOS Node Status request synchronously."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout)
        sock.sendto(NBSTAT_PACKET, (ip, 137))
        data, _ = sock.recvfrom(1024)
        return parse_nbstat_response(data)
    except OSError:
        return None, None
    finally:
        sock.close()


def _reverse_dns_sync(ip: str) -> str | None:
    """Resolve reverse PTR hostname for an IPv4 address."""
    try:
        hostname, _, _ = socket.gethostbyaddr(ip)
        cleaned = hostname.strip().rstrip(".")
        if cleaned and cleaned != ip:
            return cleaned
    except (socket.herror, socket.gaierror, OSError):
        return None
    return None


class NetbiosDnsCollector:
    """Collects Windows/Samba NetBIOS names and reverse DNS hostnames."""

    name = "netbios_dns"

    async def collect(
        self,
        hosts: list[HostCandidate],
        context: NetworkContext,
        config: ScanConfig,
    ) -> list[Signal]:
        """Query PTR and NetBIOS names concurrently across discovered hosts."""
        del context
        if not config.enable_netbios:
            return []

        semaphore = asyncio.Semaphore(config.probe_concurrency)
        signals: list[Signal] = []

        async def inspect_host(ip: str) -> None:
            async with semaphore:
                nb_name, workgroup = await asyncio.to_thread(_query_nbstat_sync, ip)
                if nb_name:
                    signals.append(
                        Signal(
                            ip=ip,
                            source=SignalType.NETBIOS,
                            key="hostname",
                            value=nb_name,
                            metadata={"workgroup": workgroup or ""},
                        )
                    )
                if workgroup:
                    signals.append(
                        Signal(
                            ip=ip,
                            source=SignalType.NETBIOS,
                            key="workgroup",
                            value=workgroup,
                        )
                    )

                rdns = await asyncio.to_thread(_reverse_dns_sync, ip)
                if rdns:
                    signals.append(
                        Signal(
                            ip=ip,
                            source=SignalType.RDNS,
                            key="hostname",
                            value=rdns,
                        )
                    )

        await asyncio.gather(*(inspect_host(h.ip) for h in hosts))
        return signals
