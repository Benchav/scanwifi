"""Optional Nmap host discovery and XML parser."""

from __future__ import annotations

import platform
import shutil
import subprocess
import xml.etree.ElementTree as ET

from scanwifi.discovery.arp_table import normalize_mac
from scanwifi.domain.models import HostCandidate


def nmap_available() -> bool:
    """Return True when an Nmap executable is available in PATH."""
    return shutil.which("nmap") is not None


def parse_nmap_xml(xml_text: str) -> list[HostCandidate]:
    """Parse Nmap `-sn -oX` output into HostCandidate records."""
    if "<!DOCTYPE" in xml_text.upper() or "<!ENTITY" in xml_text.upper():
        return []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []
    hosts: list[HostCandidate] = []
    for host in root.iter("host"):
        status = host.find("status")
        if status is None or status.get("state") != "up":
            continue
        ip: str | None = None
        mac: str | None = None
        for address in host.findall("address"):
            addrtype = address.get("addrtype")
            if addrtype == "ipv4":
                ip = address.get("addr")
            elif addrtype == "mac":
                mac = normalize_mac(address.get("addr"))
        if not ip:
            continue
        hostname = None
        hostname_node = host.find("hostnames/hostname")
        if hostname_node is not None and hostname_node.get("name"):
            hostname = hostname_node.get("name")
        hosts.append(
            HostCandidate(
                ip=ip,
                mac=mac,
                hostname=hostname,
                discovery_sources=["nmap"],
            )
        )
    return hosts


def nmap_sweep(subnet_cidr: str, timeout: float = 50.0) -> list[HostCandidate]:
    """Run an optional Nmap ping scan against a local subnet."""
    executable = shutil.which("nmap")
    if not executable:
        return []
    args = [
        executable,
        "-sn",
        "-PE",
        "-PS22,80,443,445,3389",
        "-PA80,443",
        "--max-retries",
        "2",
        "--host-timeout",
        "8s",
        "-oX",
        "-",
        subnet_cidr,
    ]
    creationflags = 0x08000000 if platform.system().lower() == "windows" else 0
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            timeout=timeout,
            check=False,
            creationflags=creationflags,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    return parse_nmap_xml((proc.stdout or b"").decode("utf-8", errors="ignore"))
