"""Cross-platform ARP cache parser and MAC normalization helpers."""

from __future__ import annotations

import ipaddress
import platform
import re
import subprocess

from scanwifi.process_utils import hidden_process_creationflags

MAC_PATTERN = re.compile(r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}")
IPV4_PATTERN = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def normalize_mac(raw_mac: str | None) -> str | None:
    """Normalize a MAC address to uppercase colon-separated format (AA:BB:CC:DD:EE:FF)."""
    if not raw_mac:
        return None
    cleaned = raw_mac.strip().replace("-", ":").replace(".", ":").upper()
    parts = cleaned.split(":")
    if len(parts) != 6 or any(len(p) != 2 for p in parts):
        return None
    try:
        int("".join(parts), 16)
    except ValueError:
        return None
    normalized = ":".join(parts)
    if normalized in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"):
        return None
    # Ignore IPv4/IPv6 multicast L2 mappings
    if normalized.startswith(("01:00:5E:", "33:33:")):
        return None
    return normalized


def is_randomized_mac(mac: str | None) -> bool:
    """Return True if the MAC has the Locally Administered Address (LAA) bit set."""
    normalized = normalize_mac(mac)
    if not normalized:
        return False
    first_octet = int(normalized.split(":")[0], 16)
    return bool(first_octet & 0x02)


def _parse_arp_output(output: str, subnet: ipaddress.IPv4Network | None) -> dict[str, str]:
    """Parse `arp -a` or `arp -an` text output into an {ip: mac} mapping."""
    results: dict[str, str] = {}
    for line in output.splitlines():
        ip_match = IPV4_PATTERN.search(line)
        mac_match = MAC_PATTERN.search(line)
        if not ip_match or not mac_match:
            continue
        ip_str = ip_match.group(1)
        mac = normalize_mac(mac_match.group(0))
        if not mac:
            continue
        try:
            ip_obj = ipaddress.IPv4Address(ip_str)
        except ipaddress.AddressValueError:
            continue
        if ip_obj.is_multicast or ip_obj.is_loopback:
            continue
        if subnet is not None and ip_obj not in subnet:
            continue
        results[ip_str] = mac
    return results


def read_arp_table(subnet_cidr: str | None = None) -> dict[str, str]:
    """Read the OS ARP table and return {ip: normalized_mac} filtered to subnet_cidr."""
    subnet = ipaddress.IPv4Network(subnet_cidr, strict=False) if subnet_cidr else None
    system = platform.system().lower()

    if system == "linux":
        try:
            linux_map: dict[str, str] = {}
            with open("/proc/net/arp", encoding="utf-8") as fh:
                for line in fh.readlines()[1:]:
                    cols = line.split()
                    if len(cols) >= 4:
                        ip_str, mac_raw = cols[0], cols[3]
                        mac = normalize_mac(mac_raw)
                        if mac and (subnet is None or ipaddress.IPv4Address(ip_str) in subnet):
                            linux_map[ip_str] = mac
            if linux_map:
                return linux_map
        except OSError:
            pass

    cmd = ["arp", "-a"] if system == "windows" else ["arp", "-an"]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=5,
            check=False,
            creationflags=hidden_process_creationflags(),
        )
        return _parse_arp_output(proc.stdout or "", subnet)
    except OSError:
        return {}
