"""Runtime configuration for network discovery, protocol collectors, and storage."""

from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel, Field

DEFAULT_DATA_DIR = Path.cwd() / "data"


class ScanConfig(BaseModel):
    """Tunable parameters for a network audit run."""

    subnet: str | None = Field(
        default=None,
        description="Target IPv4 CIDR subnet. Auto-detected when omitted.",
    )
    interface: str | None = Field(
        default=None,
        description="Network interface name to inspect when auto-detecting subnet.",
    )
    fast_mode: bool = Field(
        default=False,
        description="Reduce passive mDNS/SSDP collection windows for rapid scans.",
    )
    enable_port_probe: bool = Field(
        default=True,
        description="Probe high-signal TCP ports and banners for OS/device classification.",
    )
    enable_mdns: bool = Field(
        default=True,
        description="Browse mDNS/DNS-SD services on the local link.",
    )
    enable_ssdp: bool = Field(
        default=True,
        description="Send SSDP M-SEARCH multicast probes and parse UPnP XML descriptors.",
    )
    enable_netbios: bool = Field(
        default=True,
        description="Query NetBIOS Node Status (UDP/137) and reverse DNS.",
    )
    use_scapy_if_available: bool = Field(
        default=True,
        description="Use Scapy L2 ARP scan when Npcap/raw sockets are available.",
    )
    use_nmap_if_available: bool = Field(
        default=True,
        description="Use Nmap host discovery in deep mode when the nmap binary is installed.",
    )
    deep_sweep: bool = Field(
        default=True,
        description=(
            "Probe every address in the subnet with ICMP/TCP to find hosts that do not "
            "answer ARP immediately. Disable for faster, quieter scans."
        ),
    )
    wakeup_concurrency: int = Field(default=64, ge=4, le=256)
    probe_concurrency: int = Field(default=48, ge=4, le=256)
    tcp_timeout_sec: float = Field(default=0.45, ge=0.1, le=5.0)
    mdns_listen_sec: float = Field(default=3.5, ge=0.5, le=15.0)
    ssdp_listen_sec: float = Field(default=2.5, ge=0.5, le=15.0)
    db_path: Path = Field(default=DEFAULT_DATA_DIR / "scanwifi.db")
    oui_cache_path: Path = Field(default=DEFAULT_DATA_DIR / "oui_cache.json")
    track_randomized_by_fingerprint: bool = Field(
        default=True,
        description="Attempt secondary recognition for randomized MACs using stable L7 identities.",
    )

    def effective_mdns_sec(self) -> float:
        """Return mDNS browse duration adjusted for fast mode."""
        return 1.2 if self.fast_mode else self.mdns_listen_sec

    def effective_ssdp_sec(self) -> float:
        """Return SSDP listen duration adjusted for fast mode."""
        return 1.0 if self.fast_mode else self.ssdp_listen_sec
