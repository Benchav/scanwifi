"""FastAPI application powering the Scan WiFi JoshBen dashboard."""

from __future__ import annotations

import asyncio
import importlib.util
import ipaddress
import json
import platform
import shutil
import socket
import subprocess
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast
from urllib.parse import urlparse

import httpx
import psutil
from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from scanwifi import __version__
from scanwifi.config import ScanConfig
from scanwifi.discovery.arp_table import normalize_mac
from scanwifi.discovery.network_info import detect_dns_servers, detect_network_context
from scanwifi.domain.models import (
    ConfidenceLevel,
    DeviceIdentityGroup,
    DeviceProfile,
    HostCandidate,
    NameCandidate,
    NetworkContext,
    ScanReport,
    ScanRunSummary,
    SortField,
    SpeedTestResult,
    TrustRecord,
)
from scanwifi.engine.name_diagnostics import (
    apply_name_signals,
    build_name_diagnostics,
    replace_router_diagnostic,
)
from scanwifi.engine.naming import (
    is_generic_name,
    is_probable_generated_label,
    sanitize_profile_names,
)
from scanwifi.engine.pipeline import (
    apply_manual_alias,
    reconcile_profile_trust,
    recount_report,
)
from scanwifi.output.exporters import CsvExporter, JsonExporter, MarkdownExporter
from scanwifi.process_utils import hidden_process_creationflags
from scanwifi.router import RouterClient, RouterCredentials, RouterManager
from scanwifi.storage.sqlite_repo import SqliteTrustRepository
from scanwifi.web.jobs import (
    JobBusyError,
    JobNotFoundError,
    OperationGate,
    ScanJobManager,
    SpeedTestJobManager,
    VideoTestJobManager,
)
from scanwifi.web.lifecycle import AppLifecycle
from scanwifi.web.name_resolution import probe_device_names
from scanwifi.web.presence import PresenceManager
from scanwifi.web.schemas import (
    ActionResponse,
    BaselineRequest,
    JobEvent,
    NameRequest,
    NetworkOverview,
    PresenceSessionView,
    PresenceStartResponse,
    RouterBlockRequest,
    RouterClientView,
    RouterImportRequest,
    RouterStatusView,
    ScanJobResponse,
    ScanRequest,
    SpeedTestHistory,
    SpeedTestInstallRequest,
    SpeedTestJobResponse,
    TrafficSample,
    TrustRequest,
    VideoTestHistory,
    VideoTestJobResponse,
    WifiCredentialsView,
    WifiStatus,
)
from scanwifi.web.schemas import RouterCredentials as RouterCredentialsSchema
from scanwifi.web.speedtest import (
    SpeedTestError,
    find_ookla_cli,
    get_public_client_info,
    install_ookla_cli,
)
from scanwifi.web.traffic import TrafficMonitor
from scanwifi.web.wifi import (
    build_wifi_qr_payload,
    get_local_wifi_credentials,
    get_wifi_status,
    render_wifi_qr_data_uri,
)

DEFAULT_STATIC_DIR = Path(__file__).resolve().parent / "static"
DEFAULT_DB_PATH = Path("data") / "scanwifi.db"
OUI_CACHE_DEFAULT = Path("data") / "oui_cache.json"
OUI_URL = "https://www.wireshark.org/download/automated/data/manuf"


def _normalize_oui_catalogue(text: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split("\t")
        if len(parts) < 2:
            continue
        prefix_raw = parts[0].strip()
        if "/" in prefix_raw:
            continue
        hex_only = prefix_raw.replace(":", "").replace("-", "").upper()
        if len(hex_only) == 6:
            vendor = (parts[2] if len(parts) >= 3 and parts[2].strip() else parts[1]).strip()
            parsed[hex_only] = vendor
    return parsed


def _npcap_present() -> bool:
    if platform.system().lower() != "windows":
        return False
    try:
        proc = subprocess.run(
            ["sc", "query", "npcap"],
            capture_output=True,
            text=True,
            errors="ignore",
            timeout=3,
            check=False,
            creationflags=hidden_process_creationflags(),
        )
        return "RUNNING" in (proc.stdout or "").upper()
    except (OSError, subprocess.SubprocessError):
        return False


def _precision_tools() -> dict[str, bool]:
    return {
        "nmap_available": shutil.which("nmap") is not None,
        "scapy_available": importlib.util.find_spec("scapy") is not None,
        "npcap_available": _npcap_present(),
    }


class NetworkContextCache:
    """Small TTL cache so live traffic polling does not re-detect the interface."""

    def __init__(self, ttl_seconds: float = 20.0) -> None:
        self.ttl_seconds = ttl_seconds
        self._context: NetworkContext | None = None
        self._created_at = 0.0
        self._lock = asyncio.Lock()

    async def get(self, force: bool = False) -> NetworkContext:
        now = time.monotonic()
        if not force and self._context is not None and now - self._created_at < self.ttl_seconds:
            return self._context
        async with self._lock:
            now = time.monotonic()
            if (
                not force
                and self._context is not None
                and now - self._created_at < self.ttl_seconds
            ):
                return self._context
            context = await asyncio.to_thread(detect_network_context)
            self._context = context
            self._created_at = time.monotonic()
            return context


def _repo(request: Request) -> SqliteTrustRepository:
    repo = SqliteTrustRepository(request.app.state.db_path)
    repo.initialize()
    return repo


def _speed_manager(request: Request) -> SpeedTestJobManager:
    return cast(SpeedTestJobManager, request.app.state.speed_jobs)


def _router_status_view(manager: RouterManager, gateway: str | None) -> RouterStatusView:
    info = manager.info
    session = info.session if info is not None else None
    return RouterStatusView(
        detected=info is not None,
        provider=info.provider if info else None,
        manufacturer=info.manufacturer if info else None,
        model=info.model if info else None,
        firmware=info.firmware if info else None,
        admin_url=info.admin_url if info else None,
        admin_title=info.admin_title if info else None,
        gateway_ip=gateway,
        supports_client_list=bool(info and info.supports_client_list),
        supports_block=bool(info and info.supports_block),
        supports_unblock=bool(info and info.supports_unblock),
        supports_wifi_access_control=bool(info and info.supports_wifi_access_control),
        supports_pause=bool(info and info.supports_pause),
        supports_wifi_password=bool(info and info.supports_wifi_password),
        connected=manager.connected,
        authenticated=bool(session is not None and session.authenticated),
        session_active=bool(session is not None and session.active),
        login_method=session.method if session is not None else None,
        session_started_at=session.started_at if session is not None else None,
        session_last_used_at=session.last_used_at if session is not None else None,
        session_expires_at=session.expires_at if session is not None else None,
        error=manager.error,
        clients=[
            RouterClientView(
                mac=client.mac,
                ip=client.ip,
                hostname=client.hostname,
                active=client.active,
                interface_type=client.interface_type,
                band=client.band,
                rssi=client.rssi,
                lease_seconds=client.lease_seconds,
                blocked=client.blocked,
                block_method=client.block_method,
                source=client.source,
            )
            for client in manager.clients
        ],
    )


def _resolve_device(
    report: ScanReport | None,
    repo: SqliteTrustRepository,
    identifier: str,
) -> DeviceProfile | None:
    wanted = identifier.strip()
    normalized = normalize_mac(wanted)
    if report is not None:
        for device in report.devices:
            if device.ip == wanted or (normalized and device.mac == normalized):
                return device
    return repo.get_last_device(wanted)


def _safe_device_alias(device: DeviceProfile | None) -> str:
    if device is None:
        return ""
    for value in (device.alias, device.display_name, device.hostname):
        if (
            value
            and not is_probable_generated_label(value)
            and not is_generic_name(value)
        ):
            return value
    return ""


def _router_method_label(method: str | None) -> str:
    if method == "wifi-acl":
        return "control de acceso Wi-Fi"
    if method == "pause":
        return "pausa de Internet"
    return "router"


def _update_router_block_record(
    repository: SqliteTrustRepository,
    report: ScanReport | None,
    mac: str,
    blocked: bool,
    method: str | None,
) -> None:
    """Keep the local inventory in sync only after the router confirms a change."""
    device = _resolve_device(report, repository, mac)
    existing = repository.get_by_mac(mac)
    now = datetime.now(UTC)
    label = _router_method_label(method)
    note = f"{'Bloqueado' if blocked else 'Desbloqueado'} en router ({label})"
    if existing is not None:
        alias = existing.alias or _safe_device_alias(device)
        repository.upsert(
            existing.model_copy(
                update={
                    "alias": alias,
                    "trusted": not blocked,
                    "last_ip": device.ip if device is not None else existing.last_ip,
                    "notes": note,
                    "last_seen": now,
                }
            )
        )
        return
    if device is None:
        return
    repository.upsert(
        TrustRecord(
            mac=mac,
            alias=_safe_device_alias(device),
            owner=device.owner,
            expected_category=device.category,
            expected_os=device.os_family,
            trusted=not blocked,
            fingerprint_id=device.fingerprint_id,
            identity_id=device.identity_id,
            last_ip=device.ip,
            notes=note,
            first_seen=device.first_seen or now,
            last_seen=now,
        )
    )


def _is_protected_router_target(
    device: DeviceProfile | None,
    mac: str,
    context: NetworkContext | None,
) -> bool:
    if device is not None and (device.is_local_host or device.is_gateway):
        return True
    return bool(
        context is not None
        and context.local_mac
        and normalize_mac(context.local_mac) == mac
    )


def _enrich_report(
    report: ScanReport,
    repository: SqliteTrustRepository,
    wifi: WifiStatus | None = None,
    router_clients: list[RouterClient] | None = None,
) -> ScanReport:
    """Reconcile trust state, merge router evidence, and annotate local metadata."""
    enriched = report.model_copy(deep=True)
    config = ScanConfig(db_path=repository.db_path)
    has_baseline = len(repository.list_all()) > 0
    router_clients = router_clients or []
    by_mac = {
        normalize_mac(device.mac): device
        for device in enriched.devices
        if device.mac and normalize_mac(device.mac)
    }
    by_ip = {device.ip: device for device in enriched.devices}
    for client in router_clients:
        client_mac = normalize_mac(client.mac)
        device = (by_mac.get(client_mac) if client_mac else None) or (
            by_ip.get(client.ip) if client.ip else None
        )
        if device is None and client.ip:
            try:
                ipaddress.IPv4Address(client.ip)
            except ValueError:
                continue
            device = DeviceProfile(ip=client.ip, mac=client_mac)
            enriched.devices.append(device)
            by_ip[client.ip] = device
            if client_mac:
                by_mac[client_mac] = device
        if device is None:
            continue
        device.router_hostname = client.hostname
        device.router_interface = client.interface_type
        device.router_band = client.band
        device.router_rssi = client.rssi
        device.router_active = client.active
        device.router_blocked = client.blocked
        device.router_block_method = client.block_method
        device.router_source = client.source
        if not device.connection_type and client.interface_type:
            interface_lower = client.interface_type.lower()
            device.connection_type = (
                "Wi-Fi" if "802.11" in interface_lower or "wifi" in interface_lower
                else client.interface_type
            )
        if client.band and not device.band:
            device.band = client.band
        if client.rssi is not None and device.signal_percent is None:
            device.signal_percent = max(0, min(100, int((client.rssi + 90) * 100 / 60)))
        hostname = (client.hostname or "").strip()
        if hostname and not is_generic_name(hostname) and not is_probable_generated_label(
            hostname
        ):
            already_known = any(
                candidate.source == "router"
                and candidate.value.casefold() == hostname.casefold()
                for candidate in device.name_candidates
            )
            if not already_known:
                device.name_candidates.append(
                    NameCandidate(value=hostname, source="router", weight=96)
                )
            if not device.display_name and not (
                device.alias and not is_probable_generated_label(device.alias)
            ):
                device.display_name = hostname
                device.name_source = "router"
                device.name_confidence = ConfidenceLevel.MEDIUM
            if not device.hostname:
                device.hostname = hostname
    router_has_data = bool(router_clients)
    for device in enriched.devices:
        sanitize_profile_names(device)
        apply_manual_alias(device, repository)
        reconcile_profile_trust(device, repository, config, has_baseline)
        if device.name_diagnostics:
            replace_router_diagnostic(device, router_has_data)
        else:
            device.name_diagnostics = build_name_diagnostics(
                device,
                router_has_data=router_has_data,
            )
        if device.is_local_host:
            if wifi is not None and wifi.connected:
                device.connection_type = "Wi-Fi"
                device.band = wifi.band
                device.link_speed_rx_mbps = wifi.link_rx_mbps
                device.link_speed_tx_mbps = wifi.link_tx_mbps
                device.signal_percent = wifi.signal_percent
            else:
                device.connection_type = "Ethernet"
        elif device.is_gateway:
            device.connection_type = "Router/AP"
        elif device.connection_type is None:
            device.connection_type = "LAN"
    return recount_report(enriched)


async def _network_overview(
    request: Request,
    include_wifi: bool = True,
    include_public: bool = False,
) -> NetworkOverview:
    context_cache: NetworkContextCache = request.app.state.context_cache
    context = await context_cache.get()
    wifi: WifiStatus
    try:
        wifi = await asyncio.to_thread(get_wifi_status, include_wifi)
    except Exception:
        wifi = WifiStatus(
            supported=False,
            connected=False,
            error="No se pudo consultar el estado Wi-Fi del equipo.",
        )
    try:
        dns_servers = await asyncio.to_thread(detect_dns_servers)
    except Exception:
        dns_servers = []

    speed_manager = _speed_manager(request)
    latest_speed = speed_manager.latest_result
    public_ip: str | None = None
    isp: str | None = None
    source: str | None = None
    if latest_speed is not None and latest_speed.tested_at > datetime.now(UTC) - timedelta(days=7):
        public_ip = latest_speed.public_ip
        isp = latest_speed.isp
        source = "speedtest"

    # External public-IP/ISP lookup is opt-in so opening the dashboard never
    # contacts third-party services without an explicit user action.
    if include_public and (not public_ip or not isp):
        try:
            info = await asyncio.wait_for(get_public_client_info(), timeout=5.0)
        except Exception:
            info = {}
        if info:
            public_ip = public_ip or info.get("ip")
            isp = isp or info.get("isp")
            source = source or "speedtest.net"

    return NetworkOverview(
        interface_name=context.interface_name,
        local_ip=context.local_ip,
        local_mac=context.local_mac,
        subnet_cidr=context.subnet_cidr,
        gateway_ip=context.gateway_ip,
        public_ip=public_ip,
        isp=isp,
        public_ip_source=source,
        wifi=wifi,
        dns_servers=dns_servers,
    )


def _latest_report(request: Request, repository: SqliteTrustRepository) -> ScanReport | None:
    manager: ScanJobManager = request.app.state.scan_jobs
    report = repository.get_latest_report() or manager.latest_report
    if report is None:
        return None
    wifi = get_wifi_status(include_nearby=False)
    router_manager: RouterManager = request.app.state.router_manager
    enriched = _enrich_report(report, repository, wifi, router_manager.clients)
    manager.latest_report = enriched
    return enriched


def _export_report(report: ScanReport, fmt: str, exports_dir: Path) -> Path:
    suffix = fmt.lower()
    if suffix not in ("csv", "json", "md"):
        raise HTTPException(status_code=400, detail="Formato de exportacion no soportado.")
    exports_dir.mkdir(parents=True, exist_ok=True)
    output = exports_dir / f"scanwifi_joshben_{report.scan_id}.{suffix}"
    exporter: CsvExporter | JsonExporter | MarkdownExporter
    if suffix == "csv":
        exporter = CsvExporter()
    elif suffix == "md":
        exporter = MarkdownExporter()
    else:
        exporter = JsonExporter()
    return exporter.export(report, output)


async def _job_event_stream(manager: Any, job_id: str) -> Any:
    try:
        job = manager.get_job(job_id)
    except JobNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Trabajo no encontrado.") from exc

    async def event_generator() -> Any:
        previous: tuple[str, int, str, str | None] | None = None
        last_heartbeat = time.monotonic()
        while True:
            current = (job.status, job.progress, job.message, job.error)
            if current != previous:
                event = JobEvent(
                    job_id=job.job_id,
                    status=job.status,
                    progress=job.progress,
                    message=job.message,
                    error=job.error,
                )
                yield f"event: progress\ndata: {event.model_dump_json()}\n\n"
                previous = current
            if job.status in ("completed", "failed", "cancelled"):
                break
            if time.monotonic() - last_heartbeat > 12:
                yield ": keep-alive\n\n"
                last_heartbeat = time.monotonic()
            await asyncio.sleep(0.35)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


def _job_error(exc: JobBusyError) -> HTTPException:
    return HTTPException(status_code=409, detail=str(exc))


def create_app(
    db_path: Path | None = None,
    static_dir: Path | None = None,
    exit_callback: Callable[[], None] | None = None,
) -> FastAPI:
    """Build the local dashboard application."""
    resolved_db = Path(db_path) if db_path is not None else DEFAULT_DB_PATH
    resolved_static = Path(static_dir) if static_dir is not None else DEFAULT_STATIC_DIR

    repository = SqliteTrustRepository(resolved_db)
    repository.initialize()
    repository.clean_legacy_generated_names()

    app = FastAPI(
        title="Scan WiFi JoshBen API",
        version=__version__,
        docs_url="/api/docs",
        redoc_url=None,
        openapi_url="/api/openapi.json",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://127.0.0.1:5173",
            "http://localhost:5173",
            "http://127.0.0.1:8765",
            "http://localhost:8765",
        ],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def version_header(request: Request, call_next: Any) -> Any:
        response = await call_next(request)
        response.headers["X-ScanWiFi-Version"] = __version__
        return response
    gate = OperationGate()
    app.state.db_path = resolved_db
    app.state.static_dir = resolved_static
    app.state.exports_dir = resolved_db.parent / "exports"
    app.state.oui_cache = resolved_db.parent / "oui_cache.json"
    app.state.tools_dir = resolved_db.parent / "tools"
    app.state.scan_jobs = ScanJobManager(resolved_db, gate)
    app.state.speed_jobs = SpeedTestJobManager(
        resolved_db,
        gate,
        tools_dir=app.state.tools_dir,
    )
    app.state.video_jobs = VideoTestJobManager(resolved_db, gate)
    app.state.router_manager = RouterManager()
    app.state.presence_manager = PresenceManager()
    app.state.context_cache = NetworkContextCache()
    app.state.traffic_monitor = TrafficMonitor()
    app.state.lifecycle = AppLifecycle(exit_callback=exit_callback)

    @app.get("/api/health")
    async def health() -> dict[str, Any]:
        scan_manager: ScanJobManager = app.state.scan_jobs
        speed_manager: SpeedTestJobManager = app.state.speed_jobs
        video_manager: VideoTestJobManager = app.state.video_jobs
        return {
            "status": "ok",
            "version": __version__,
            "platform": platform.platform(),
            "python": platform.python_version(),
            "hostname": socket.gethostname(),
            "busy": gate.owner,
            "scans": len(scan_manager.jobs),
            "speedtests": len(speed_manager.jobs),
            "video_tests": len(video_manager.jobs),
            "can_exit": app.state.lifecycle.available,
        }

    @app.post("/api/app/presence/heartbeat")
    async def app_presence_heartbeat(
        client_id: str = Query(..., min_length=1, max_length=128),
    ) -> dict[str, bool]:
        lifecycle: AppLifecycle = app.state.lifecycle
        return {"tracked": lifecycle.heartbeat(client_id)}

    @app.post("/api/app/presence/leave")
    async def app_presence_leave(
        client_id: str = Query(..., min_length=1, max_length=128),
    ) -> dict[str, bool]:
        lifecycle: AppLifecycle = app.state.lifecycle
        return {"tracked": lifecycle.leave(client_id)}

    @app.post("/api/app/exit")
    async def app_exit(request: Request) -> dict[str, Any]:
        if request.headers.get("x-scanwifi-action") != "exit":
            raise HTTPException(
                status_code=400,
                detail="Confirmacion requerida para cerrar la aplicacion.",
            )
        origin = request.headers.get("origin")
        if origin:
            parsed = urlparse(origin)
            if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost"}:
                raise HTTPException(status_code=403, detail="Origen no permitido.")
        lifecycle: AppLifecycle = app.state.lifecycle
        if not lifecycle.request_exit():
            raise HTTPException(
                status_code=409,
                detail="Salir solo esta disponible en la aplicacion de escritorio instalada.",
            )
        return {"ok": True, "message": "Cerrando Scan WiFi JoshBen..."}

    @app.get("/api/network", response_model=NetworkOverview)
    async def network(
        request: Request,
        include_wifi: bool = False,
        include_public: bool = False,
    ) -> NetworkOverview:
        try:
            return await _network_overview(
                request,
                include_wifi=include_wifi,
                include_public=include_public,
            )
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    @app.get("/api/wifi", response_model=WifiStatus)
    async def wifi(include_nearby: bool = True, force: bool = False) -> WifiStatus:
        return await asyncio.to_thread(get_wifi_status, include_nearby, force)

    @app.post("/api/wifi/credentials", response_model=WifiCredentialsView)
    async def wifi_credentials(request: Request, response: Response) -> WifiCredentialsView:
        local_error: str | None = None
        try:
            secret = await asyncio.to_thread(get_local_wifi_credentials)
            ssid = secret.ssid
            password = secret.password
            security = secret.security
            source = secret.source
        except (RuntimeError, OSError) as exc:
            local_error = str(exc)
            manager: RouterManager = request.app.state.router_manager
            networks = await manager.get_wifi_networks()
            current_ssid: str | None = None
            try:
                wifi_status = await asyncio.to_thread(get_wifi_status, False, True)
                current_ssid = wifi_status.ssid
            except Exception:
                current_ssid = None
            chosen = None
            if networks:
                if current_ssid:
                    chosen = next(
                        (
                            network
                            for network in networks
                            if network.enabled
                            and network.ssid.casefold() == current_ssid.casefold()
                        ),
                        None,
                    )
                if chosen is None:
                    chosen = next(
                        (network for network in networks if network.enabled),
                        None,
                    ) or networks[0]
            if chosen is None:
                raise HTTPException(
                    status_code=400,
                    detail=(
                        f"{local_error} Conecta el router en Ajustes → Router y DHCP "
                        "o consulta el panel del router."
                    ),
                ) from exc
            ssid = chosen.ssid
            password = chosen.password
            security = chosen.security
            source = "router"
        payload = build_wifi_qr_payload(ssid, password, security)
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
        return WifiCredentialsView(
            ssid=ssid,
            password=password,
            security=security,
            source=source,
            qr_payload=payload,
            qr_svg_data_uri=render_wifi_qr_data_uri(payload),
        )

    @app.get("/api/network/traffic", response_model=TrafficSample)
    async def traffic(request: Request) -> TrafficSample:
        try:
            context = await request.app.state.context_cache.get()
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        monitor: TrafficMonitor = request.app.state.traffic_monitor
        return await asyncio.to_thread(monitor.sample, context.interface_name)

    @app.get("/api/router", response_model=RouterStatusView)
    async def router_status(request: Request, refresh: bool = False) -> RouterStatusView:
        context = await request.app.state.context_cache.get()
        manager: RouterManager = request.app.state.router_manager
        if refresh:
            await manager.refresh(context.gateway_ip)
        else:
            await manager.detect(context.gateway_ip)
        return _router_status_view(manager, context.gateway_ip)

    @app.post("/api/router/configure", response_model=RouterStatusView)
    async def router_configure(
        payload: RouterCredentialsSchema,
        request: Request,
    ) -> RouterStatusView:
        context = await request.app.state.context_cache.get()
        manager: RouterManager = request.app.state.router_manager
        await manager.detect(context.gateway_ip)
        credentials = RouterCredentials(
            username=payload.username,
            password=payload.password,
            base_url=payload.base_url,
            provider=payload.provider,
        )
        await manager.configure(credentials)
        return _router_status_view(manager, context.gateway_ip)

    @app.post("/api/router/refresh", response_model=RouterStatusView)
    async def router_refresh(request: Request) -> RouterStatusView:
        context = await request.app.state.context_cache.get()
        manager: RouterManager = request.app.state.router_manager
        await manager.refresh(context.gateway_ip)
        return _router_status_view(manager, context.gateway_ip)

    @app.post("/api/router/logout", response_model=RouterStatusView)
    async def router_logout(request: Request) -> RouterStatusView:
        context = await request.app.state.context_cache.get()
        manager: RouterManager = request.app.state.router_manager
        await manager.logout()
        return _router_status_view(manager, context.gateway_ip)

    @app.post("/api/router/import", response_model=RouterStatusView)
    async def router_import(payload: RouterImportRequest, request: Request) -> RouterStatusView:
        context = await request.app.state.context_cache.get()
        manager: RouterManager = request.app.state.router_manager
        await manager.detect(context.gateway_ip)
        manager.import_clients(
            [
                RouterClient(
                    mac=client.mac,
                    ip=client.ip,
                    hostname=client.hostname,
                    active=client.active,
                    interface_type=client.interface_type,
                    band=client.band,
                    rssi=client.rssi,
                    lease_seconds=client.lease_seconds,
                    source="import",
                )
                for client in payload.clients
            ]
        )
        return _router_status_view(manager, context.gateway_ip)

    def _router_block_unavailable(manager: RouterManager) -> str:
        if manager.info is None or not manager.connected:
            return (
                "Conecta el router en Ajustes → Router y DHCP para habilitar "
                "el bloqueo real."
            )
        return (
            "Este router no expone un método de bloqueo/desbloqueo real validado. "
            "Usa el panel del router o cambia la contraseña Wi-Fi."
        )

    @app.post("/api/router/block", response_model=ActionResponse)
    async def router_block(payload: RouterBlockRequest, request: Request) -> ActionResponse:
        mac = normalize_mac(payload.mac)
        if not mac:
            raise HTTPException(status_code=400, detail="MAC inválida.")
        repository = _repo(request)
        report = await asyncio.to_thread(_latest_report, request, repository)
        device = await asyncio.to_thread(_resolve_device, report, repository, mac)
        try:
            context = await request.app.state.context_cache.get()
        except RuntimeError:
            context = None
        if _is_protected_router_target(device, mac, context):
            raise HTTPException(
                status_code=400,
                detail="No se puede bloquear el equipo local ni la puerta de enlace.",
            )
        manager: RouterManager = request.app.state.router_manager
        if manager.info is None or not manager.info.supports_block:
            raise HTTPException(status_code=409, detail=_router_block_unavailable(manager))
        blocked = await manager.block_client(mac)
        if not blocked:
            raise HTTPException(
                status_code=502,
                detail=manager.error or "El router no confirmó el bloqueo.",
            )
        await manager.refresh()
        method = next(
            (
                client.block_method
                for client in manager.clients
                if client.mac and normalize_mac(client.mac) == mac
            ),
            None,
        )
        await asyncio.to_thread(
            _update_router_block_record,
            repository,
            report,
            mac,
            True,
            method,
        )
        updated = await asyncio.to_thread(_latest_report, request, repository)
        if updated is not None:
            request.app.state.presence_manager.update_report(updated)
        label = _router_method_label(method)
        return ActionResponse(
            ok=True,
            message=f"Dispositivo bloqueado en router ({label})",
            report=updated,
        )

    @app.post("/api/router/unblock", response_model=ActionResponse)
    async def router_unblock(payload: RouterBlockRequest, request: Request) -> ActionResponse:
        mac = normalize_mac(payload.mac)
        if not mac:
            raise HTTPException(status_code=400, detail="MAC inválida.")
        manager: RouterManager = request.app.state.router_manager
        if manager.info is None or not manager.info.supports_unblock:
            raise HTTPException(status_code=409, detail=_router_block_unavailable(manager))
        repository = _repo(request)
        report = await asyncio.to_thread(_latest_report, request, repository)
        unblocked = await manager.unblock_client(mac)
        if not unblocked:
            raise HTTPException(
                status_code=502,
                detail=manager.error or "El router no confirmó el desbloqueo.",
            )
        await manager.refresh()
        await asyncio.to_thread(
            _update_router_block_record,
            repository,
            report,
            mac,
            False,
            None,
        )
        updated = await asyncio.to_thread(_latest_report, request, repository)
        if updated is not None:
            request.app.state.presence_manager.update_report(updated)
        return ActionResponse(
            ok=True,
            message="Dispositivo desbloqueado en router",
            report=updated,
        )

    @app.post("/api/scan", response_model=ScanJobResponse, status_code=202)
    async def start_scan(payload: ScanRequest, request: Request) -> ScanJobResponse:
        if payload.subnet:
            try:
                requested_network = ipaddress.ip_network(payload.subnet, strict=False)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail="Subred CIDR invalida.") from exc
            if not requested_network.is_private:
                raise HTTPException(
                    status_code=400,
                    detail="Solo se permite escanear subredes privadas locales.",
                )
        mode = payload.mode
        fast_mode = payload.fast_mode or mode == "rapido"
        deep_sweep = payload.deep_sweep and mode != "rapido"
        enable_port_probe = payload.enable_port_probe and mode != "rapido"
        if mode == "profundo":
            deep_sweep = True
            enable_port_probe = True
        config = ScanConfig(
            subnet=payload.subnet,
            interface=payload.interface,
            fast_mode=fast_mode,
            deep_sweep=deep_sweep,
            enable_port_probe=enable_port_probe,
            db_path=request.app.state.db_path,
            oui_cache_path=request.app.state.oui_cache,
        )
        if mode == "profundo":
            config.mdns_listen_sec = 3.5
            config.ssdp_listen_sec = 3.0
            config.tcp_timeout_sec = 0.65
            config.wakeup_concurrency = 128
            config.probe_concurrency = 64
        try:
            job = await app.state.scan_jobs.start(config, sort_by=SortField.STATUS)
        except JobBusyError as exc:
            raise _job_error(exc) from exc
        return ScanJobResponse(job_id=job.job_id)

    @app.get("/api/scan/{job_id}")
    async def scan_job(job_id: str) -> Any:
        try:
            return app.state.scan_jobs.get_job(job_id).view()
        except JobNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Trabajo no encontrado.") from exc

    @app.get("/api/scan/{job_id}/events")
    async def scan_events(job_id: str) -> Any:
        return await _job_event_stream(app.state.scan_jobs, job_id)

    @app.post("/api/scan/{job_id}/cancel")
    async def cancel_scan(job_id: str) -> Any:
        try:
            job = await app.state.scan_jobs.cancel(job_id)
        except JobNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Trabajo no encontrado.") from exc
        return job.view()

    @app.get("/api/scans/latest", response_model=ScanReport | None)
    async def latest_scan(request: Request) -> ScanReport | None:
        repository = _repo(request)
        return await asyncio.to_thread(_latest_report, request, repository)

    @app.get("/api/scans", response_model=list[ScanRunSummary])
    async def scan_history(
        request: Request,
        limit: int = Query(30, ge=1, le=200),
    ) -> list[ScanRunSummary]:
        repository = _repo(request)
        return await asyncio.to_thread(repository.list_scan_runs, limit)

    @app.get("/api/scans/{scan_id}", response_model=ScanReport)
    async def scan_detail(scan_id: str, request: Request) -> ScanReport:
        repository = _repo(request)
        report = await asyncio.to_thread(repository.get_report, scan_id)
        if report is None:
            raise HTTPException(status_code=404, detail="Escaneo no encontrado.")
        return await asyncio.to_thread(
            _enrich_report,
            report,
            repository,
            get_wifi_status(False),
            request.app.state.router_manager.clients,
        )

    @app.get("/api/devices/{identifier}")
    async def device_detail(identifier: str, request: Request) -> Any:
        repository = _repo(request)
        report = await asyncio.to_thread(_latest_report, request, repository)
        device = await asyncio.to_thread(_resolve_device, report, repository, identifier)
        if device is None:
            raise HTTPException(status_code=404, detail="Dispositivo no encontrado.")
        return device

    @app.post("/api/devices/{identifier}/trust", response_model=ActionResponse)
    async def trust_device(
        identifier: str,
        payload: TrustRequest,
        request: Request,
    ) -> ActionResponse:
        repository = _repo(request)
        report = await asyncio.to_thread(_latest_report, request, repository)
        device = await asyncio.to_thread(_resolve_device, report, repository, identifier)
        if device is None:
            raise HTTPException(status_code=404, detail="Dispositivo no encontrado.")
        mac = normalize_mac(device.mac or identifier)
        if not mac:
            raise HTTPException(
                status_code=400,
                detail="No se pudo resolver una MAC valida para este dispositivo.",
            )
        link_target = normalize_mac(payload.link_to_mac) if payload.link_to_mac else None
        if link_target and not payload.trusted:
            raise HTTPException(
                status_code=400,
                detail="No se puede bloquear y vincular un dispositivo en la misma operación.",
            )
        now = datetime.now(UTC)
        existing = repository.get_by_mac(mac)
        target_record = repository.get_by_mac(link_target) if link_target else None
        if link_target and target_record is None:
            raise HTTPException(
                status_code=404,
                detail="El dispositivo de referencia no existe en el inventario.",
            )
        if target_record is not None and not target_record.trusted:
            raise HTTPException(
                status_code=400,
                detail="No se puede vincular a un dispositivo bloqueado.",
            )
        manual_alias = (
            device.alias
            if device.alias and not is_probable_generated_label(device.alias)
            else None
        )
        new_manual = repository.get_device_alias(mac)
        target_manual = (
            repository.get_device_alias(target_record.mac) if target_record is not None else None
        )
        fallback_alias = manual_alias or device.display_name or device.hostname or ""
        if fallback_alias and is_probable_generated_label(fallback_alias):
            fallback_alias = ""
        if target_record is not None:
            target_alias = target_record.alias
            if target_alias and is_probable_generated_label(target_alias):
                target_alias = ""
            alias = payload.alias or new_manual or target_manual or target_alias or fallback_alias
        else:
            alias = payload.alias or manual_alias or device.display_name or device.hostname or ""
            if alias and is_probable_generated_label(alias):
                alias = ""
        identity_id = existing.identity_id if existing else None
        if target_record is not None:
            identity_id = await asyncio.to_thread(
                repository.ensure_identity,
                target_record.mac,
                alias or target_manual or target_record.alias or None,
                payload.owner or target_record.owner,
            )
        expected_category = (
            target_record.expected_category
            if target_record is not None and target_record.expected_category
            else device.category
        )
        expected_os = (
            target_record.expected_os
            if target_record is not None and target_record.expected_os
            else device.os_family
        )
        note = (
            "Vinculado y autorizado desde Scan WiFi JoshBen"
            if payload.trusted and target_record is not None
            else "Autorizado desde Scan WiFi JoshBen"
            if payload.trusted
            else "Bloqueado desde el panel"
        )
        record = TrustRecord(
            mac=mac,
            alias=alias,
            owner=payload.owner
            or (target_record.owner if target_record is not None else None)
            or (existing.owner if existing else None),
            expected_category=expected_category,
            expected_os=expected_os,
            trusted=payload.trusted,
            fingerprint_id=device.fingerprint_id or (existing.fingerprint_id if existing else None),
            identity_id=identity_id,
            last_ip=device.ip,
            notes=note,
            first_seen=existing.first_seen if existing else (device.first_seen or now),
            last_seen=now,
        )
        await asyncio.to_thread(repository.upsert, record)
        should_store_alias = bool(payload.alias) or (
            target_record is not None and bool(alias)
        )
        if should_store_alias and alias:
            await asyncio.to_thread(repository.set_device_alias, mac, alias)
        if identity_id:
            await asyncio.to_thread(repository.set_identity_trust, identity_id, payload.trusted)
        updated = await asyncio.to_thread(_latest_report, request, repository)
        if updated is not None:
            request.app.state.presence_manager.update_report(updated)
        if target_record is not None:
            message = "Dispositivo vinculado y autorizado"
        else:
            message = "Dispositivo autorizado" if payload.trusted else "Dispositivo bloqueado"
        return ActionResponse(ok=True, message=message, report=updated)

    @app.get("/api/identities", response_model=list[DeviceIdentityGroup])
    async def identities(request: Request) -> list[DeviceIdentityGroup]:
        repository = _repo(request)
        return await asyncio.to_thread(repository.list_identities)

    @app.put("/api/devices/{identifier}/alias", response_model=ActionResponse)
    async def rename_device(
        identifier: str,
        payload: NameRequest,
        request: Request,
    ) -> ActionResponse:
        repository = _repo(request)
        report = await asyncio.to_thread(_latest_report, request, repository)
        device = await asyncio.to_thread(_resolve_device, report, repository, identifier)
        if device is None:
            raise HTTPException(status_code=404, detail="Dispositivo no encontrado.")
        mac = normalize_mac(device.mac or identifier)
        if not mac:
            raise HTTPException(
                status_code=400,
                detail="No se pudo resolver una MAC valida para este dispositivo.",
            )
        try:
            saved = await asyncio.to_thread(repository.set_device_alias, mac, payload.alias)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        updated = await asyncio.to_thread(_latest_report, request, repository)
        if updated is not None:
            request.app.state.presence_manager.update_report(updated)
        return ActionResponse(
            ok=True,
            message=f"Nombre guardado: {saved}",
            report=updated,
        )

    @app.post("/api/devices/{identifier}/resolve-name", response_model=ActionResponse)
    async def resolve_device_name(identifier: str, request: Request) -> ActionResponse:
        repository = _repo(request)
        report = await asyncio.to_thread(_latest_report, request, repository)
        device = await asyncio.to_thread(_resolve_device, report, repository, identifier)
        if report is None or device is None:
            raise HTTPException(status_code=404, detail="Dispositivo no encontrado.")
        context = report.network
        config = ScanConfig(
            subnet=context.subnet_cidr or None,
            interface=context.interface_name or None,
            fast_mode=False,
            deep_sweep=False,
            enable_mdns=True,
            enable_ssdp=True,
            enable_netbios=True,
            enable_port_probe=True,
            use_nmap_if_available=False,
            db_path=repository.db_path,
            mdns_listen_sec=2.2,
            ssdp_listen_sec=1.6,
            tcp_timeout_sec=0.45,
        )
        host = HostCandidate(
            ip=device.ip,
            mac=device.mac,
            is_gateway=device.is_gateway,
            is_local_host=device.is_local_host,
            hostname=device.hostname,
        )
        try:
            signals, errors = await probe_device_names(host, context, config)
        except Exception as exc:
            raise HTTPException(
                status_code=502,
                detail=f"No se pudo ejecutar la resolución de nombres: {exc}",
            ) from exc
        apply_name_signals(device, signals)
        apply_manual_alias(device, repository)
        router_manager: RouterManager = request.app.state.router_manager
        reconcile_profile_trust(
            device,
            repository,
            config,
            has_baseline=len(repository.list_all()) > 0,
        )
        device.name_diagnostics = build_name_diagnostics(
            device,
            router_has_data=bool(router_manager.clients),
            errors=errors,
        )
        recount_report(report)
        await asyncio.to_thread(repository.update_report_snapshot, report)
        request.app.state.presence_manager.update_report(report)
        if device.name_source == "manual" and device.display_name:
            message = f"Nombre personalizado conservado: {device.display_name}"
        elif device.display_name and device.name_source:
            message = f"Nombre resuelto: {device.display_name} ({device.name_source})"
        else:
            message = "El dispositivo no expuso un nombre real; revisa el diagnóstico."
        return ActionResponse(ok=True, message=message, report=report)

    @app.post("/api/devices/{identifier}/block", response_model=ActionResponse)
    async def block_device(identifier: str, request: Request) -> ActionResponse:
        return await trust_device(identifier, TrustRequest(trusted=False), request)

    @app.delete("/api/devices/{identifier}", response_model=ActionResponse)
    async def remove_device(identifier: str, request: Request) -> ActionResponse:
        repository = _repo(request)
        report = await asyncio.to_thread(_latest_report, request, repository)
        device = await asyncio.to_thread(_resolve_device, report, repository, identifier)
        mac = normalize_mac(device.mac if device is not None else identifier)
        if not mac:
            raise HTTPException(status_code=400, detail="MAC invalida.")
        removed = await asyncio.to_thread(repository.remove, mac)
        updated = await asyncio.to_thread(_latest_report, request, repository)
        if not removed:
            raise HTTPException(
                status_code=404,
                detail="El dispositivo no estaba en el inventario.",
            )
        return ActionResponse(
            ok=True,
            message="Dispositivo eliminado del inventario",
            report=updated,
        )

    @app.post("/api/baseline", response_model=ActionResponse)
    async def create_baseline(payload: BaselineRequest, request: Request) -> ActionResponse:
        repository = _repo(request)
        report = await asyncio.to_thread(_latest_report, request, repository)
        if report is None:
            raise HTTPException(
                status_code=404,
                detail="Ejecuta un escaneo antes de crear la linea base.",
            )
        requested = {normalize_mac(mac) for mac in payload.macs if normalize_mac(mac)}
        enrolled = 0
        now = datetime.now(UTC)
        for device in report.devices:
            mac = normalize_mac(device.mac)
            if not mac:
                continue
            if not payload.approve_all and mac not in requested:
                continue
            if device.is_local_host:
                continue
            existing = repository.get_by_mac(mac)
            if existing is not None and not existing.trusted:
                continue
            manual_alias = (
                device.alias
                if device.alias and not is_probable_generated_label(device.alias)
                else None
            )
            alias = manual_alias or device.display_name or device.hostname or ""
            if alias and is_probable_generated_label(alias):
                alias = ""
            repository.upsert(
                TrustRecord(
                    mac=mac,
                    alias=alias,
                    expected_category=device.category,
                    expected_os=device.os_family,
                    trusted=True,
                    fingerprint_id=device.fingerprint_id,
                    last_ip=device.ip,
                    notes="Linea base creada desde Scan WiFi JoshBen",
                    first_seen=existing.first_seen if existing else now,
                    last_seen=now,
                )
            )
            enrolled += 1
        updated = await asyncio.to_thread(_latest_report, request, repository)
        return ActionResponse(
            ok=True,
            message=f"Linea base actualizada. Dispositivos autorizados: {enrolled}",
            report=updated,
        )

    @app.post("/api/validation/start", response_model=PresenceStartResponse)
    async def start_validation(
        request: Request,
        duration: int = Query(180, ge=30, le=900),
    ) -> PresenceStartResponse:
        repository = _repo(request)
        report = await asyncio.to_thread(_latest_report, request, repository)
        if report is None:
            raise HTTPException(
                status_code=404,
                detail="Ejecuta un escaneo antes de iniciar la validacion por presencia.",
            )
        manager: PresenceManager = request.app.state.presence_manager
        session = await manager.start(report, duration_seconds=float(duration))
        return PresenceStartResponse(session=session.snapshot())

    @app.get("/api/validation/{session_id}", response_model=PresenceSessionView)
    async def validation_state(session_id: str, request: Request) -> PresenceSessionView:
        manager: PresenceManager = request.app.state.presence_manager
        session = manager.get(session_id)
        if session is None:
            raise HTTPException(status_code=404, detail="Sesion de validacion no encontrada.")
        return session.snapshot()

    @app.post("/api/validation/{session_id}/stop", response_model=PresenceSessionView)
    async def stop_validation(session_id: str, request: Request) -> PresenceSessionView:
        manager: PresenceManager = request.app.state.presence_manager
        session = await manager.stop(session_id)
        if session is None:
            raise HTTPException(status_code=404, detail="Sesion de validacion no encontrada.")
        return session.snapshot()

    @app.post("/api/speedtest", response_model=SpeedTestJobResponse, status_code=202)
    async def start_speedtest() -> SpeedTestJobResponse:
        try:
            job = await app.state.speed_jobs.start()
        except JobBusyError as exc:
            raise _job_error(exc) from exc
        return SpeedTestJobResponse(job_id=job.job_id)

    @app.get("/api/speedtest/engine")
    async def speedtest_engine(request: Request) -> dict[str, Any]:
        found = await asyncio.to_thread(
            find_ookla_cli,
            request.app.state.tools_dir,
        )
        return {
            "engine": "ookla-cli" if found else "native-speedtest-http",
            "ookla_detected": found is not None,
            "path": str(found[0]) if found else None,
            "version": found[1] if found else None,
            "tools_dir": str(request.app.state.tools_dir),
        }

    @app.post("/api/speedtest/install-cli")
    async def install_speedtest_cli(
        payload: SpeedTestInstallRequest,
        request: Request,
    ) -> dict[str, Any]:
        if not payload.accept_license:
            raise HTTPException(
                status_code=400,
                detail="Debes aceptar la licencia de Ookla para descargar el CLI oficial.",
            )
        try:
            path, version = await install_ookla_cli(request.app.state.tools_dir)
        except (SpeedTestError, httpx.HTTPError) as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        return {
            "ok": True,
            "path": str(path),
            "version": version,
            "engine": "ookla-cli",
        }

    @app.get("/api/speedtest/latest", response_model=SpeedTestResult | None)
    async def latest_speedtest(request: Request) -> SpeedTestResult | None:
        manager: SpeedTestJobManager = _speed_manager(request)
        repository = _repo(request)
        latest = await asyncio.to_thread(repository.get_latest_speed_test)
        if latest is not None:
            manager.latest_result = latest
            return latest
        return manager.latest_result

    @app.get("/api/speedtest/history", response_model=SpeedTestHistory)
    async def speedtest_history(
        request: Request,
        limit: int = Query(30, ge=1, le=200),
    ) -> SpeedTestHistory:
        repository = _repo(request)
        history = await asyncio.to_thread(repository.list_speed_tests, limit)
        return SpeedTestHistory(latest=history[0] if history else None, history=history)

    @app.get("/api/speedtest/{job_id}")
    async def speedtest_job(job_id: str) -> Any:
        try:
            return app.state.speed_jobs.get_job(job_id).view()
        except JobNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Trabajo no encontrado.") from exc

    @app.get("/api/speedtest/{job_id}/events")
    async def speedtest_events(job_id: str) -> Any:
        return await _job_event_stream(app.state.speed_jobs, job_id)

    @app.post("/api/speedtest/{job_id}/cancel")
    async def cancel_speedtest(job_id: str) -> Any:
        try:
            job = await app.state.speed_jobs.cancel(job_id)
        except JobNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Trabajo no encontrado.") from exc
        return job.view()

    @app.post("/api/video-test", response_model=VideoTestJobResponse, status_code=202)
    async def start_video_test() -> VideoTestJobResponse:
        try:
            job = await app.state.video_jobs.start()
        except JobBusyError as exc:
            raise _job_error(exc) from exc
        return VideoTestJobResponse(job_id=job.job_id)

    @app.get("/api/video-test/latest")
    async def latest_video_test(request: Request) -> Any:
        manager: VideoTestJobManager = request.app.state.video_jobs
        repository = _repo(request)
        latest = await asyncio.to_thread(repository.get_latest_video_test)
        if latest is not None:
            manager.latest_result = latest
            return latest
        return manager.latest_result

    @app.get("/api/video-test/history", response_model=VideoTestHistory)
    async def video_test_history(
        request: Request,
        limit: int = Query(30, ge=1, le=200),
    ) -> VideoTestHistory:
        repository = _repo(request)
        history = await asyncio.to_thread(repository.list_video_tests, limit)
        return VideoTestHistory(latest=history[0] if history else None, history=history)

    @app.get("/api/video-test/{job_id}")
    async def video_test_job(job_id: str) -> Any:
        try:
            return app.state.video_jobs.get_job(job_id).view()
        except JobNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Trabajo no encontrado.") from exc

    @app.get("/api/video-test/{job_id}/events")
    async def video_test_events(job_id: str) -> Any:
        return await _job_event_stream(app.state.video_jobs, job_id)

    @app.post("/api/video-test/{job_id}/cancel")
    async def cancel_video_test(job_id: str) -> Any:
        try:
            job = await app.state.video_jobs.cancel(job_id)
        except JobNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Trabajo no encontrado.") from exc
        return job.view()

    @app.get("/api/jobs")
    async def jobs(request: Request) -> dict[str, Any]:
        scan_manager: ScanJobManager = request.app.state.scan_jobs
        speed_manager: SpeedTestJobManager = request.app.state.speed_jobs
        video_manager: VideoTestJobManager = request.app.state.video_jobs
        return {
            "owner": gate.owner,
            "scans": [job.view().model_dump(mode="json") for job in scan_manager.list_jobs()[:10]],
            "speedtests": [
                job.view().model_dump(mode="json") for job in speed_manager.list_jobs()[:10]
            ],
            "video_tests": [
                job.view().model_dump(mode="json") for job in video_manager.list_jobs()[:10]
            ],
        }

    @app.get("/api/export")
    async def export_report(
        request: Request,
        fmt: str = Query("csv", alias="format", pattern="^(csv|json|md)$"),
    ) -> FileResponse:
        repository = _repo(request)
        report = await asyncio.to_thread(_latest_report, request, repository)
        if report is None:
            raise HTTPException(status_code=404, detail="No hay reportes disponibles.")
        path = await asyncio.to_thread(
            _export_report,
            report,
            fmt,
            request.app.state.exports_dir,
        )
        media_types = {
            "csv": "text/csv",
            "json": "application/json",
            "md": "text/markdown",
        }
        return FileResponse(path, media_type=media_types[fmt], filename=path.name)

    @app.post("/api/oui/update")
    async def update_oui() -> dict[str, Any]:
        try:
            async with httpx.AsyncClient(timeout=25.0, follow_redirects=True) as client:
                response = await client.get(OUI_URL)
                response.raise_for_status()
        except httpx.HTTPError as exc:
            raise HTTPException(
                status_code=502,
                detail=f"No se pudo descargar el catalogo OUI: {exc}",
            ) from exc
        parsed = await asyncio.to_thread(_normalize_oui_catalogue, response.text)
        target: Path = app.state.oui_cache
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(parsed, ensure_ascii=False), encoding="utf-8")
        return {"ok": True, "prefixes": len(parsed), "path": str(target)}

    @app.get("/api/system")
    async def system_info() -> dict[str, Any]:
        return {
            "app": "Scan WiFi JoshBen",
            "version": __version__,
            "python": platform.python_version(),
            "platform": platform.platform(),
            "hostname": socket.gethostname(),
            "db_path": str(app.state.db_path),
            "cpu_percent": psutil.cpu_percent(interval=None),
            "memory_percent": psutil.virtual_memory().percent,
            **_precision_tools(),
        }

    @app.get("/manifest.webmanifest", include_in_schema=False)
    async def pwa_manifest() -> Response:
        manifest = resolved_static / "manifest.webmanifest"
        if not manifest.exists():
            raise HTTPException(status_code=404, detail="Manifiesto PWA no disponible.")
        return FileResponse(
            manifest,
            media_type="application/manifest+json",
            headers={
                "Cache-Control": "no-cache, no-store, must-revalidate",
                "X-ScanWiFi-Version": __version__,
            },
        )

    @app.get("/sw.js", include_in_schema=False)
    async def service_worker() -> Response:
        worker = resolved_static / "sw.js"
        if not worker.exists():
            raise HTTPException(status_code=404, detail="Service worker no disponible.")
        return FileResponse(
            worker,
            media_type="application/javascript",
            headers={
                "Cache-Control": "no-cache, no-store, must-revalidate",
                "Service-Worker-Allowed": "/",
                "X-ScanWiFi-Version": __version__,
            },
        )

    @app.get("/", include_in_schema=False)
    async def root() -> Response:
        index = resolved_static / "index.html"
        if index.exists():
            return FileResponse(
                index,
                media_type="text/html",
                headers={
                    "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
                    "Pragma": "no-cache",
                    "Expires": "0",
                    "X-ScanWiFi-Version": __version__,
                },
            )
        return HTMLResponse(
            "<html><body style='background:#071018;color:#e8f4ff;font-family:sans-serif;"
            "padding:40px'><h1>Scan WiFi JoshBen</h1>"
            "<p>La interfaz aun no esta compilada. Ejecuta:</p>"
            "<pre>npm --prefix frontend install &amp;&amp; npm --prefix frontend run build</pre>"
            "<p>o inicia el panel con <code>scanwifi ui</code>.</p></body></html>"
        )

    @app.get("/index.html", include_in_schema=False)
    async def index_html() -> Response:
        return await root()

    if resolved_static.exists() and (resolved_static / "index.html").exists():
        app.mount("/", StaticFiles(directory=str(resolved_static), html=True), name="static")

    return app
