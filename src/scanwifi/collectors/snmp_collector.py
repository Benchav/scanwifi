"""Pure-Python lightweight SNMPv1 (public) collector for printers, routers, and switches."""

from __future__ import annotations

import asyncio
import socket

from scanwifi.config import ScanConfig
from scanwifi.domain.models import HostCandidate, NetworkContext, Signal, SignalType

# Pre-encoded SNMPv1 GetRequest (community="public") for sysDescr (1.3.6.1.2.1.1.1.0)
SNMP_SYSDESCR_REQ = bytes.fromhex(
    "302902010004067075626c6963a01c020411223344020100020100300e300c06082b060102010101000500"
)
# Pre-encoded SNMPv1 GetRequest (community="public") for sysName (1.3.6.1.2.1.1.5.0)
SNMP_SYSNAME_REQ = bytes.fromhex(
    "302902010004067075626c6963a01c020411223345020100020100300e300c06082b060102010105000500"
)


def _read_ber_len(data: bytes, idx: int) -> tuple[int, int]:
    """Decode ASN.1 BER length field starting at idx."""
    first = data[idx]
    if first < 0x80:
        return first, idx + 1
    num_bytes = first & 0x7F
    val = int.from_bytes(data[idx + 1 : idx + 1 + num_bytes], "big")
    return val, idx + 1 + num_bytes


def parse_snmp_octet_string(packet: bytes) -> str | None:
    """Extract the first OctetString VarBind value from a simple SNMPv1 GetResponse."""
    if len(packet) < 20 or packet[0] != 0x30:
        return None
    try:
        # Walk down to VarBindList -> VarBind -> OID + Value
        _, idx = _read_ber_len(packet, 1)
        # version (02), community (04), PDU (A2)
        for expected_tag in (0x02, 0x04):
            if packet[idx] != expected_tag:
                return None
            length, idx = _read_ber_len(packet, idx + 1)
            idx += length
        if packet[idx] != 0xA2:
            return None
        _, idx = _read_ber_len(packet, idx + 1)
        # request-id (02), error-status (02), error-index (02)
        for _ in range(3):
            if packet[idx] != 0x02:
                return None
            length, idx = _read_ber_len(packet, idx + 1)
            if _ == 1 and length > 0 and packet[idx] != 0:
                return None  # non-zero SNMP error-status
            idx += length
        # VarBindList (30) -> VarBind (30) -> OID (06) -> Value
        if packet[idx] != 0x30:
            return None
        _, idx = _read_ber_len(packet, idx + 1)
        if packet[idx] != 0x30:
            return None
        _, idx = _read_ber_len(packet, idx + 1)
        if packet[idx] != 0x06:
            return None
        oid_len, idx = _read_ber_len(packet, idx + 1)
        idx += oid_len
        if packet[idx] == 0x04:  # OCTET STRING
            val_len, idx = _read_ber_len(packet, idx + 1)
            raw_text = packet[idx : idx + val_len].decode("utf-8", errors="ignore").strip()
            return raw_text or None
    except (IndexError, ValueError):
        return None
    return None


def _query_snmp_sync(ip: str, timeout: float = 0.35) -> tuple[str | None, str | None]:
    """Send SNMPv1 sysDescr and sysName queries to UDP/161."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sys_descr: str | None = None
    sys_name: str | None = None
    try:
        sock.settimeout(timeout)
        sock.sendto(SNMP_SYSDESCR_REQ, (ip, 161))
        data, _ = sock.recvfrom(2048)
        sys_descr = parse_snmp_octet_string(data)

        sock.sendto(SNMP_SYSNAME_REQ, (ip, 161))
        data2, _ = sock.recvfrom(1024)
        sys_name = parse_snmp_octet_string(data2)
    except OSError:
        pass
    finally:
        sock.close()
    return sys_descr, sys_name


class SnmpSignalCollector:
    """Queries SNMPv1 public MIB-II system fields for printers, routers, and NAS."""

    name = "snmp"

    async def collect(
        self,
        hosts: list[HostCandidate],
        context: NetworkContext,
        config: ScanConfig,
    ) -> list[Signal]:
        del context
        if config.fast_mode:
            return []

        semaphore = asyncio.Semaphore(config.probe_concurrency)
        signals: list[Signal] = []

        async def inspect_host(ip: str) -> None:
            async with semaphore:
                sys_descr, sys_name = await asyncio.to_thread(_query_snmp_sync, ip)
                if sys_descr:
                    signals.append(
                        Signal(
                            ip=ip,
                            source=SignalType.SNMP,
                            key="sys_descr",
                            value=sys_descr[:160],
                        )
                    )
                if sys_name:
                    signals.append(
                        Signal(
                            ip=ip,
                            source=SignalType.SNMP,
                            key="hostname",
                            value=sys_name[:80],
                        )
                    )

        await asyncio.gather(*(inspect_host(h.ip) for h in hosts))
        return signals
