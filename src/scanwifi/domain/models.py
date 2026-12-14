"""Core domain models representing network hosts, signals, profiles, and trust state."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class OSFamily(StrEnum):
    """Normalized operating system families."""

    ANDROID = "Android"
    IOS = "iOS"
    MOBILE = "Android / iOS"
    WINDOWS = "Windows"
    LINUX = "Linux"
    MACOS = "macOS"
    EMBEDDED = "Embebido/RTOS"
    UNKNOWN = "Desconocido"


class DeviceCategory(StrEnum):
    """Physical or logical role of a device on the network."""

    PHONE = "Telefono"
    TABLET = "Tablet"
    PC_LAPTOP = "PC/Laptop"
    TV = "Smart TV"
    TV_BOX = "TV Box/Streaming"
    PRINTER = "Impresora"
    ROUTER_AP = "Router/AP"
    IOT = "IoT/Domotica"
    CONSOLE = "Consola"
    NAS_SERVER = "Servidor/NAS"
    CAMERA = "Camara IP"
    UNKNOWN = "Desconocido"


class TrustStatus(StrEnum):
    """Authorization state relative to the local baseline inventory."""

    AUTHORIZED = "AUTORIZADO"
    INTRUDER = "INTRUSO"
    SUSPICIOUS = "SOSPECHOSO"
    UNRECOGNIZED = "NO RECONOCIDO"
    UNVERIFIED = "SIN VALIDAR"
    GATEWAY = "GATEWAY"


class ConfidenceLevel(StrEnum):
    """Qualitative confidence for device classification."""

    HIGH = "Alta"
    MEDIUM = "Media"
    LOW = "Baja"


class SortField(StrEnum):
    """Supported sorting keys for scan results."""

    STATUS = "status"
    OS = "os"
    TYPE = "type"
    IP = "ip"
    NAME = "name"


class SignalType(StrEnum):
    """Source protocol or mechanism that produced a signal."""

    OUI = "oui"
    MDNS = "mdns"
    SSDP = "ssdp"
    NETBIOS = "netbios"
    LLMNR = "llmnr"
    SNMP = "snmp"
    RDNS = "rdns"
    PORT_BANNER = "port_banner"
    TTL = "ttl"


class NetworkContext(BaseModel):
    """Detected local interface and subnet metadata."""

    interface_name: str
    local_ip: str
    local_mac: str | None = None
    subnet_cidr: str
    gateway_ip: str | None = None


class HostCandidate(BaseModel):
    """Raw Layer 2/3 host discovered on the local subnet."""

    ip: str
    mac: str | None = None
    hostname: str | None = None
    is_gateway: bool = False
    is_local_host: bool = False
    ttl: int | None = None
    discovery_sources: list[str] = Field(default_factory=list)


class Signal(BaseModel):
    """Normalized evidence signal emitted by a protocol collector."""

    ip: str
    source: SignalType
    key: str
    value: str
    metadata: dict[str, Any] = Field(default_factory=dict)


class EvidenceItem(BaseModel):
    """Human-readable audit entry explaining why a classification was chosen."""

    source: str
    detail: str
    weight: int = 0


class NameCandidate(BaseModel):
    """A name discovered from a specific protocol, ranked by usefulness."""

    value: str
    source: str
    weight: int = 0


class NameProbeStatus(StrEnum):
    """Outcome of querying one protocol for a device name."""

    FOUND = "found"
    GENERIC = "generic"
    EMPTY = "empty"
    SKIPPED = "skipped"
    ERROR = "error"


class NameDiagnostic(BaseModel):
    """Auditable result of a name-resolution attempt for one protocol."""

    protocol: str
    status: NameProbeStatus = NameProbeStatus.EMPTY
    value: str | None = None
    detail: str = ""


class DeviceIdentityGroup(BaseModel):
    """A stable identity that may own multiple MAC addresses over time."""

    identity_id: str | None = None
    label: str = ""
    owner: str | None = None
    trusted: bool = True
    macs: list[str] = Field(default_factory=list)
    primary_mac: str
    last_ip: str | None = None
    expected_category: DeviceCategory | None = None
    expected_os: OSFamily | None = None


class DeviceProfile(BaseModel):
    """Classified device entry combining network identity, fingerprint, and trust status."""

    ip: str
    mac: str | None = None
    mac_randomized: bool = False
    is_gateway: bool = False
    is_local_host: bool = False
    hostname: str | None = None
    display_name: str | None = None
    name_source: str | None = None
    name_confidence: ConfidenceLevel | None = None
    alias: str | None = None
    owner: str | None = None
    os_family: OSFamily = OSFamily.UNKNOWN
    category: DeviceCategory = DeviceCategory.UNKNOWN
    brand: str | None = None
    model: str | None = None
    confidence: ConfidenceLevel = ConfidenceLevel.LOW
    confidence_score: int = 0
    trust_status: TrustStatus = TrustStatus.INTRUDER
    trust_note: str | None = None
    open_ports: list[int] = Field(default_factory=list)
    services: list[str] = Field(default_factory=list)
    fingerprint_id: str | None = None
    evidence: list[EvidenceItem] = Field(default_factory=list)
    raw_signals: list[Signal] = Field(default_factory=list)
    name_candidates: list[NameCandidate] = Field(default_factory=list)
    name_diagnostics: list[NameDiagnostic] = Field(default_factory=list)
    identity_id: str | None = None
    linked_macs: list[str] = Field(default_factory=list)
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    is_new: bool = False
    connection_type: str | None = None
    band: str | None = None
    link_speed_rx_mbps: float | None = None
    link_speed_tx_mbps: float | None = None
    signal_percent: int | None = None
    router_hostname: str | None = None
    router_interface: str | None = None
    router_band: str | None = None
    router_rssi: int | None = None
    router_active: bool | None = None
    router_blocked: bool | None = None
    router_block_method: str | None = None
    router_source: str | None = None


class TrustRecord(BaseModel):
    """Persisted record of a known/authorized or flagged device."""

    mac: str
    alias: str
    owner: str | None = None
    expected_category: DeviceCategory | None = None
    expected_os: OSFamily | None = None
    trusted: bool = True
    fingerprint_id: str | None = None
    identity_id: str | None = None
    last_ip: str | None = None
    notes: str | None = None
    first_seen: datetime = Field(default_factory=lambda: datetime.now(UTC))
    last_seen: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ScanReport(BaseModel):
    """Complete output of a network scan run."""

    scan_id: str
    started_at: datetime
    completed_at: datetime
    duration_seconds: float
    network: NetworkContext
    total_devices: int
    authorized_count: int
    intruder_count: int
    suspicious_count: int
    unrecognized_count: int = 0
    devices: list[DeviceProfile]


class ScanRunSummary(BaseModel):
    """Compact representation of a persisted scan run for history views."""

    scan_id: str
    started_at: datetime
    completed_at: datetime
    duration_seconds: float
    subnet_cidr: str
    total_devices: int
    authorized_count: int = 0
    intruder_count: int = 0
    suspicious_count: int = 0
    unrecognized_count: int = 0


class VideoTierStatus(StrEnum):
    """Whether a measured connection can sustain one video quality tier."""

    SUPPORTED_WITH_MARGIN = "supported_with_margin"
    SUPPORTED = "supported"
    BORDERLINE = "borderline"
    UNSUPPORTED = "unsupported"


class VideoQualityTier(BaseModel):
    """Per-quality evaluation against measured sustained throughput."""

    quality_key: str
    label: str
    resolution: str
    reference_bitrate_mbps: float
    required_mbps: float
    status: VideoTierStatus
    headroom_mbps: float = 0.0
    detail: str = ""


class SpeedTestResult(BaseModel):
    """Measured Internet speed for a given moment and server."""

    id: int | None = None
    tested_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    download_mbps: float
    upload_mbps: float
    ping_ms: float
    jitter_ms: float
    isp: str | None = None
    server_name: str | None = None
    server_id: str | None = None
    public_ip: str | None = None
    source: str = "speedtest.net"
    duration_seconds: float = 0.0
    engine: str = "native"
    tool_version: str | None = None
    packet_loss_percent: float | None = None
    loaded_latency_ms: float | None = None
    data_used_mb: float | None = None
    result_url: str | None = None


class VideoQualityResult(BaseModel):
    """Measured video-streaming capability over the current connection."""

    id: int | None = None
    tested_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    engine: str = "native-video-http"
    server_name: str | None = None
    server_id: str | None = None
    isp: str | None = None
    public_ip: str | None = None
    sustained_download_mbps: float
    peak_download_mbps: float
    p10_download_mbps: float
    sustained_upload_mbps: float | None = None
    latency_idle_ms: float
    latency_p95_ms: float
    jitter_ms: float
    loaded_latency_ms: float | None = None
    latency_increase_ms: float | None = None
    stability_score: int = 0
    confidence: ConfidenceLevel = ConfidenceLevel.MEDIUM
    max_quality: str = "Sin calidad estable"
    max_quality_key: str = "none"
    video_call_quality: str = "No determinada"
    data_used_mb: float = 0.0
    duration_seconds: float = 0.0
    wifi_ssid: str | None = None
    wifi_band: str | None = None
    wifi_channel: int | None = None
    wifi_signal_percent: int | None = None
    wifi_rssi: int | None = None
    wifi_link_rx_mbps: float | None = None
    wifi_radio_type: str | None = None
    warnings: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    tiers: list[VideoQualityTier] = Field(default_factory=list)
    details: dict[str, Any] = Field(default_factory=dict)
