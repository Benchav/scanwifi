"""Pydantic schemas used by the local Scan WiFi JoshBen web API."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, Field

from scanwifi.domain.models import (
    ScanReport,
    ScanRunSummary,
    SpeedTestResult,
    VideoQualityResult,
)


class WifiNetwork(BaseModel):
    """One BSSID visible from the local wireless adapter."""

    ssid: str
    bssid: str | None = None
    signal_percent: int | None = None
    band: str | None = None
    channel: int | None = None
    radio_type: str | None = None
    authentication: str | None = None
    encryption: str | None = None


class WifiStatus(BaseModel):
    """Current Wi-Fi connection and nearby access points."""

    supported: bool = True
    connected: bool = False
    interface_name: str | None = None
    description: str | None = None
    ssid: str | None = None
    bssid: str | None = None
    band: str | None = None
    channel: int | None = None
    radio_type: str | None = None
    authentication: str | None = None
    encryption: str | None = None
    signal_percent: int | None = None
    rssi: int | None = None
    link_rx_mbps: float | None = None
    link_tx_mbps: float | None = None
    multi_band: bool = False
    available_bands: list[str] = Field(default_factory=list)
    networks: list[WifiNetwork] = Field(default_factory=list)
    error: str | None = None
    scanned_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class NetworkOverview(BaseModel):
    """Network and Internet metadata displayed in the dashboard header."""

    interface_name: str
    local_ip: str
    local_mac: str | None = None
    subnet_cidr: str
    gateway_ip: str | None = None
    public_ip: str | None = None
    isp: str | None = None
    public_ip_source: str | None = None
    wifi: WifiStatus
    dns_servers: list[str] = Field(default_factory=list)


class TrafficSample(BaseModel):
    """Instantaneous throughput for the active network interface."""

    interface_name: str
    rx_kbps: float
    tx_kbps: float
    sampled_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ScanRequest(BaseModel):
    """Options accepted when starting a new scan."""

    subnet: str | None = None
    interface: str | None = None
    fast_mode: bool = False
    deep_sweep: bool = True
    enable_port_probe: bool = True
    mode: Literal["rapido", "completo", "profundo"] = "completo"


class ScanJobResponse(BaseModel):
    """Identifier returned when a scan job is accepted."""

    job_id: str


class JobView(BaseModel):
    """Current state of a background scan or speed test job."""

    job_id: str
    kind: str
    status: Literal["queued", "running", "completed", "failed", "cancelled"]
    progress: int = 0
    message: str = ""
    error: str | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None


class JobEvent(BaseModel):
    """Server-sent event payload describing job progress."""

    job_id: str
    status: str
    progress: int
    message: str
    error: str | None = None


class TrustRequest(BaseModel):
    """Manual trust action for one device, optionally linking a rotated MAC."""

    alias: str | None = None
    owner: str | None = None
    trusted: bool = True
    link_to_mac: str | None = None


class NameRequest(BaseModel):
    """Custom exact name for a device, independent from trust state."""

    alias: str = Field(min_length=1, max_length=80)


class BaselineRequest(BaseModel):
    """Create a baseline from all devices in the latest scan."""

    approve_all: bool = True
    macs: list[str] = Field(default_factory=list)


class ActionResponse(BaseModel):
    """Small confirmation payload for mutating operations."""

    ok: bool = True
    message: str = ""
    report: ScanReport | None = None


class SpeedTestJobResponse(BaseModel):
    """Identifier returned when a speed test is accepted."""

    job_id: str


class SpeedTestHistory(BaseModel):
    """Speed test results and the latest measurement."""

    latest: SpeedTestResult | None = None
    history: list[SpeedTestResult] = Field(default_factory=list)


class VideoTestJobResponse(BaseModel):
    """Identifier returned when a video quality test is accepted."""

    job_id: str


class VideoTestHistory(BaseModel):
    """Video quality results and the latest measurement."""

    latest: VideoQualityResult | None = None
    history: list[VideoQualityResult] = Field(default_factory=list)


class PresenceDevice(BaseModel):
    """Live online/offline state used for physical device validation."""

    ip: str
    mac: str | None = None
    display_name: str | None = None
    hostname: str | None = None
    category: str = "Desconocido"
    os_family: str = "Desconocido"
    online: bool = False
    last_seen: datetime | None = None
    disappeared_at: datetime | None = None
    appeared_at: datetime | None = None
    events: list[str] = Field(default_factory=list)


class PresenceSessionView(BaseModel):
    """State of an active presence-validation session."""

    session_id: str
    active: bool
    started_at: datetime
    expires_at: datetime
    interval_seconds: float
    reliability: str
    instruction: str
    devices: list[PresenceDevice] = Field(default_factory=list)


class PresenceStartResponse(BaseModel):
    """Session created when starting validation."""

    session: PresenceSessionView


class WifiCredentialsView(BaseModel):
    """Explicitly revealed Wi-Fi credentials and a scannable QR code."""

    ssid: str
    password: str
    security: str | None = None
    source: str = "windows"
    qr_payload: str
    qr_svg_data_uri: str


class RouterClientView(BaseModel):
    """A client reported by the router's DHCP/association table."""

    mac: str | None = None
    ip: str | None = None
    hostname: str | None = None
    active: bool | None = None
    interface_type: str | None = None
    band: str | None = None
    rssi: int | None = None
    lease_seconds: int | None = None
    blocked: bool | None = None
    block_method: str | None = None
    source: str = "router"


class RouterStatusView(BaseModel):
    """Detected router integration capabilities."""

    detected: bool = False
    provider: str | None = None
    manufacturer: str | None = None
    model: str | None = None
    firmware: str | None = None
    admin_url: str | None = None
    admin_title: str | None = None
    gateway_ip: str | None = None
    supports_client_list: bool = False
    supports_block: bool = False
    supports_unblock: bool = False
    supports_wifi_access_control: bool = False
    supports_pause: bool = False
    supports_wifi_password: bool = False
    connected: bool = False
    authenticated: bool = False
    session_active: bool = False
    login_method: str | None = None
    session_started_at: datetime | None = None
    session_last_used_at: datetime | None = None
    session_expires_at: datetime | None = None
    error: str | None = None
    clients: list[RouterClientView] = Field(default_factory=list)
    checked_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class RouterCredentials(BaseModel):
    """Local router credentials; kept only in the server process memory."""

    provider: str | None = None
    base_url: str | None = None
    username: str = ""
    password: str = ""


class RouterImportRequest(BaseModel):
    """Import a client table from an unsupported router."""

    clients: list[RouterClientView] = Field(default_factory=list)


class RouterBlockRequest(BaseModel):
    """Request a real router-side block by MAC address."""

    mac: str = Field(min_length=1, max_length=32)


class SpeedTestInstallRequest(BaseModel):
    """Explicit consent to download the official Ookla CLI."""

    accept_license: bool = False


class DashboardSnapshot(BaseModel):
    """Combined bootstrap payload used by the React application."""

    network: NetworkOverview
    latest_report: ScanReport | None = None
    scans: list[ScanRunSummary] = Field(default_factory=list)
    speedtest: SpeedTestHistory
