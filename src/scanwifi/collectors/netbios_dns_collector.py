"""NetBIOS Node Status (UDP/137), LLMNR/mDNS Reverse PTR, and reverse DNS collector."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import struct

from scanwifi.config import ScanConfig
from scanwifi.domain.models import HostCandidate, NetworkContext, Signal, SignalType

# NetBIOS wildcard query (*) for NBSTAT (type 0x0021, class IN 0x0001)
NBSTAT_PACKET = (
    b"\xa2\x48"
    b"\x00\x00"
    b"\x00\x01"
    b"\x00\x00"
    b"\x00\x00"
    b"\x00\x00"
    b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00"
    b"\x00\x21"
    b"\x00\x01"
)


def parse_nbstat_response(data: bytes) -> tuple[str | None, str | None]:
    """Extract (machine_name, workgroup) from a raw NetBIOS NBSTAT UDP response."""
    if len(data) < 57:
        return None, None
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


def _build_ptr_query(ip: str, tx_id: int = 0x1234) -> bytes:
    """Build a standard DNS/mDNS/LLMNR PTR query for `<rev_ip>.in-addr.arpa`."""
    rev = ipaddress.IPv4Address(ip).reverse_pointer
    header = struct.pack(">HHHHHH", tx_id, 0x0000, 1, 0, 0, 0)
    qname = b"".join(bytes([len(lbl)]) + lbl.encode("ascii") for lbl in rev.split(".")) + b"\x00"
    return header + qname + struct.pack(">HH", 12, 1)  # QTYPE=PTR(12), QCLASS=IN(1)


def _read_dns_name(data: bytes, offset: int) -> tuple[str, int]:
    """Decode a DNS wire-format name supporting pointer compression."""
    labels: list[str] = []
    jumped = False
    end_offset = offset
    seen_offsets: set[int] = set()

    while offset < len(data):
        if offset in seen_offsets:
            break
        seen_offsets.add(offset)
        length = data[offset]
        if length == 0:
            if not jumped:
                end_offset = offset + 1
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(data):
                break
            ptr = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                end_offset = offset + 2
            offset = ptr
            jumped = True
            continue
        offset += 1
        labels.append(data[offset : offset + length].decode("utf-8", errors="ignore"))
        offset += length
        if not jumped:
            end_offset = offset

    return ".".join(labels), end_offset


def parse_ptr_response(data: bytes) -> str | None:
    """Extract the target hostname from a DNS/mDNS/LLMNR PTR response packet."""
    if len(data) < 12:
        return None
    qdcount, ancount = struct.unpack(">HH", data[4:8])
    if ancount < 1:
        return None
    offset = 12
    for _ in range(qdcount):
        _, offset = _read_dns_name(data, offset)
        offset += 4
    for _ in range(ancount):
        if offset >= len(data):
            break
        _, offset = _read_dns_name(data, offset)
        if offset + 10 > len(data):
            break
        rtype, _, _, rdlength = struct.unpack(">HHIH", data[offset : offset + 10])
        offset += 10
        if rtype == 12 and offset + rdlength <= len(data):
            target, _ = _read_dns_name(data, offset)
            cleaned = target.strip().rstrip(".")
            if cleaned.endswith(".local"):
                cleaned = cleaned[:-6]
            if cleaned:
                return cleaned
        offset += rdlength
    return None


def _query_nbstat_sync(ip: str, timeout: float = 0.35) -> tuple[str | None, str | None]:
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


def _query_unicast_ptr_sync(ip: str, port: int, timeout: float = 0.35) -> str | None:
    """Send a direct unicast mDNS (5353) or LLMNR (5355) PTR query to the target host."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout)
        sock.sendto(_build_ptr_query(ip, tx_id=0 if port == 5353 else 0x4321), (ip, port))
        data, _ = sock.recvfrom(1024)
        return parse_ptr_response(data)
    except OSError:
        return None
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
    """Collects Windows/Samba NetBIOS names, LLMNR/mDNS direct PTRs, and reverse DNS."""

    name = "netbios_dns"

    async def collect(
        self,
        hosts: list[HostCandidate],
        context: NetworkContext,
        config: ScanConfig,
    ) -> list[Signal]:
        """Query NetBIOS, direct mDNS/LLMNR PTR, and system rDNS concurrently."""
        del context
        if not config.enable_netbios:
            return []

        semaphore = asyncio.Semaphore(config.probe_concurrency)
        signals: list[Signal] = []
        attempts = 1 if config.fast_mode else 2
        direct_timeout = 0.4 if config.fast_mode else 0.55

        async def inspect_host(host: HostCandidate) -> None:
            ip = host.ip
            async with semaphore:
                nb_name: str | None = None
                workgroup: str | None = None
                for _ in range(attempts):
                    nb_name, workgroup = await asyncio.to_thread(
                        _query_nbstat_sync,
                        ip,
                        direct_timeout,
                    )
                    if nb_name or workgroup:
                        break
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

                # Direct LLMNR (5355) and unicast mDNS (5353) PTR queries
                llmnr_name: str | None = None
                for _ in range(attempts):
                    llmnr_name = await asyncio.to_thread(
                        _query_unicast_ptr_sync,
                        ip,
                        5355,
                        direct_timeout,
                    )
                    if llmnr_name:
                        break
                if llmnr_name:
                    signals.append(
                        Signal(
                            ip=ip,
                            source=SignalType.LLMNR,
                            key="hostname",
                            value=llmnr_name,
                        )
                    )

                mdns_ptr_name: str | None = None
                for _ in range(attempts):
                    mdns_ptr_name = await asyncio.to_thread(
                        _query_unicast_ptr_sync,
                        ip,
                        5353,
                        direct_timeout,
                    )
                    if mdns_ptr_name:
                        break
                if mdns_ptr_name:
                    signals.append(
                        Signal(
                            ip=ip,
                            source=SignalType.MDNS,
                            key="hostname",
                            value=mdns_ptr_name,
                        )
                    )

                try:
                    rdns = await asyncio.wait_for(
                        asyncio.to_thread(_reverse_dns_sync, ip),
                        timeout=0.8,
                    )
                except TimeoutError:
                    rdns = None
                if rdns:
                    signals.append(
                        Signal(
                            ip=ip,
                            source=SignalType.RDNS,
                            key="hostname",
                            value=rdns,
                        )
                    )

        await asyncio.gather(*(inspect_host(h) for h in hosts))
        return signals
