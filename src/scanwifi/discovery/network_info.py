"""Cross-platform active network interface, subnet, and gateway detection."""

from __future__ import annotations

import ipaddress
import platform
import re
import socket
import subprocess
from collections.abc import Iterable

import psutil

from scanwifi.discovery.arp_table import normalize_mac
from scanwifi.domain.models import NetworkContext
from scanwifi.process_utils import hidden_process_creationflags


def _primary_outbound_ip() -> str | None:
    """Determine the local IPv4 address used for default outbound traffic."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(0.3)
        sock.connect(("198.51.100.1", 80))
        ip = str(sock.getsockname()[0])
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        return None
    finally:
        sock.close()
    return None


def _detect_windows_gateway(local_ip: str) -> str | None:
    """Read default gateway IP from Windows routing table."""
    try:
        proc = subprocess.run(
            ["route", "print", "0.0.0.0"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=3,
            check=False,
            creationflags=hidden_process_creationflags(),
        )
        if not proc.stdout:
            return None
        for line in proc.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 5 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                gateway, iface_ip = parts[2], parts[3]
                if iface_ip == local_ip:
                    return gateway
        for line in proc.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 5 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                return parts[2]
    except OSError:
        return None
    return None


def _detect_posix_gateway() -> str | None:
    """Read default gateway IP on Linux or macOS."""
    system = platform.system().lower()
    if system == "linux":
        try:
            with open("/proc/net/route", encoding="utf-8") as fh:
                for line in fh.readlines()[1:]:
                    cols = line.strip().split()
                    if len(cols) >= 3 and cols[1] == "00000000":
                        raw = bytes.fromhex(cols[2])
                        return ".".join(str(b) for b in reversed(raw))
        except OSError:
            pass
    try:
        proc = subprocess.run(
            ["ip", "route", "show", "default"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=3,
            check=False,
            creationflags=hidden_process_creationflags(),
        )
        match = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", proc.stdout)
        if match:
            return match.group(1)
    except OSError:
        pass
    try:
        proc = subprocess.run(
            ["route", "-n", "get", "default"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=3,
            check=False,
            creationflags=hidden_process_creationflags(),
        )
        match = re.search(r"gateway:\s*(\d+\.\d+\.\d+\.\d+)", proc.stdout)
        if match:
            return match.group(1)
    except OSError:
        pass
    return None


def _score_interface(name: str, ip: str, preferred_ip: str | None) -> int:
    """Rank active interfaces so Wi-Fi/Ethernet LAN takes precedence over virtual adapters."""
    score = 0
    lowered = name.lower()
    if preferred_ip and ip == preferred_ip:
        score += 100
    if any(token in lowered for token in ("wi-fi", "wifi", "wlan", "ethernet", "en0", "eth")):
        score += 30
    if any(
        token in lowered
        for token in ("vmware", "virtualbox", "vethernet", "wsl", "docker", "loopback", "tailscale")
    ):
        score -= 50
    try:
        addr = ipaddress.IPv4Address(ip)
        if addr.is_private and not addr.is_link_local:
            score += 20
        elif addr.is_link_local:
            score -= 40
    except ipaddress.AddressValueError:
        score -= 100
    return score


def _iter_candidate_interfaces(
    preferred_name: str | None,
) -> Iterable[tuple[int, str, str, str, str | None]]:
    """Yield (score, name, ip, netmask, mac) for active IPv4 interfaces."""
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    preferred_ip = _primary_outbound_ip()

    for iface_name, iface_addrs in addrs.items():
        if preferred_name and iface_name.lower() != preferred_name.lower():
            continue
        iface_stat = stats.get(iface_name)
        if iface_stat is not None and not iface_stat.isup:
            continue

        ipv4_addr: str | None = None
        netmask: str | None = None
        mac_addr: str | None = None

        for addr in iface_addrs:
            if (
                addr.family == socket.AF_INET
                and addr.address
                and not addr.address.startswith("127.")
            ):
                ipv4_addr = addr.address
                netmask = addr.netmask or "255.255.255.0"
            elif addr.family == psutil.AF_LINK and addr.address:
                mac_addr = normalize_mac(addr.address)

        if ipv4_addr and netmask:
            score = _score_interface(iface_name, ipv4_addr, preferred_ip)
            yield (score, iface_name, ipv4_addr, netmask, mac_addr)


def detect_network_context(
    subnet_override: str | None = None,
    interface_override: str | None = None,
) -> NetworkContext:
    """Detect the active network interface, subnet CIDR, and gateway."""
    candidates = sorted(
        _iter_candidate_interfaces(interface_override),
        key=lambda item: item[0],
        reverse=True,
    )
    if not candidates:
        raise RuntimeError(
            "No se detecto ninguna interfaz IPv4 activa. "
            "Verifica tu conexion Wi-Fi/Ethernet o especifica --subnet manualmente."
        )

    _, iface_name, local_ip, netmask, local_mac = candidates[0]
    network = (
        ipaddress.IPv4Network(subnet_override, strict=False)
        if subnet_override
        else ipaddress.IPv4Network(f"{local_ip}/{netmask}", strict=False)
    )

    if platform.system().lower() == "windows":
        gateway_ip = _detect_windows_gateway(local_ip)
    else:
        gateway_ip = _detect_posix_gateway()

    return NetworkContext(
        interface_name=iface_name,
        local_ip=local_ip,
        local_mac=local_mac,
        subnet_cidr=str(network),
        gateway_ip=gateway_ip,
    )


def detect_dns_servers() -> list[str]:
    """Return the configured DNS resolvers for the active system, best effort."""
    system = platform.system().lower()
    servers: list[str] = []

    if system == "linux":
        try:
            with open("/etc/resolv.conf", encoding="utf-8", errors="ignore") as handle:
                for line in handle:
                    parts = line.strip().split()
                    if len(parts) >= 2 and parts[0].lower() == "nameserver":
                        servers.append(parts[1])
        except OSError:
            pass
        return list(dict.fromkeys(servers))

    if system == "windows":
        try:
            proc = subprocess.run(
                ["ipconfig", "/all"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="ignore",
                timeout=5,
                check=False,
                creationflags=hidden_process_creationflags(),
            )
            lines = (proc.stdout or "").splitlines()
            collecting = False
            for line in lines:
                lowered = line.lower()
                marker = (
                    "dns servers" in lowered
                    or "servidores dns" in lowered
                    or "dns-servers" in lowered
                )
                if marker:
                    collecting = True
                    after_colon = line.split(":", 1)[1] if ":" in line else ""
                    for token in after_colon.replace(",", " ").split():
                        if _is_ipv4(token):
                            servers.append(token)
                    continue
                if collecting:
                    stripped = line.strip()
                    if _is_ipv4(stripped):
                        servers.append(stripped)
                    elif stripped and not stripped[0].isdigit():
                        collecting = False
        except (OSError, subprocess.SubprocessError):
            pass
        return list(dict.fromkeys(servers))

    if system == "darwin":
        try:
            proc = subprocess.run(
                ["scutil", "--dns"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="ignore",
                timeout=5,
                check=False,
                creationflags=hidden_process_creationflags(),
            )
            for line in (proc.stdout or "").splitlines():
                stripped = line.strip()
                if stripped.startswith("nameserver[") and ":" in stripped:
                    candidate = stripped.split(":", 1)[1].strip()
                    if _is_ipv4(candidate):
                        servers.append(candidate)
        except (OSError, subprocess.SubprocessError):
            pass
    return list(dict.fromkeys(servers))


def _is_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value.strip())
    except (ipaddress.AddressValueError, ValueError):
        return False
    return True
