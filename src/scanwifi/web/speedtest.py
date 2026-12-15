"""Native Speedtest.net (Ookla) measurement provider used by the web dashboard."""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import platform
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from scanwifi.domain.models import SpeedTestResult
from scanwifi.process_utils import hidden_process_creationflags

SPEEDTEST_CONFIG_URL = "https://www.speedtest.net/speedtest-config.php"
SPEEDTEST_SERVERS_URL = "https://www.speedtest.net/api/js/servers?engine=js&limit=20"
OOKLA_WINDOWS_URL = "https://install.speedtest.net/app/cli/ookla-speedtest-1.2.0-win64.zip"
OOKLA_LINUX_URL = "https://install.speedtest.net/app/cli/ookla-speedtest-1.2.0-linux-x86_64.tgz"
USER_AGENT = "ScanWiFiJoshBen/0.3 (+local network dashboard)"
MAX_CONFIG_BYTES = 262_144
PROGRESS_CALLBACK = Callable[[int, str], None]
CLIENT_CACHE_TTL = 300.0
_CLIENT_CACHE: tuple[float, dict[str, str]] | None = None
_CLIENT_LOCK = asyncio.Lock()


class SpeedTestError(RuntimeError):
    """Raised when Speedtest.net cannot complete a measurement."""


@dataclass(slots=True)
class SpeedTestServer:
    """Selected Speedtest.net server."""

    server_id: str
    name: str
    country: str
    sponsor: str
    url: str
    distance: float
    https_functional: bool

    @property
    def base_url(self) -> str:
        base = self.url.rstrip("/")
        if base.endswith("/upload.php"):
            base = base[: -len("/upload.php")]
        return base

    @property
    def ping_url(self) -> str:
        return f"{self.base_url}/latency.txt"

    @property
    def download_url(self) -> str:
        return f"{self.base_url}/download?size=25000000&ckSize=1000"

    @property
    def upload_url(self) -> str:
        return f"{self.base_url}/upload.php"

    @property
    def label(self) -> str:
        location = f"{self.sponsor} - {self.name}" if self.sponsor else self.name
        return location


def _client_headers() -> dict[str, str]:
    return {"User-Agent": USER_AGENT, "Cache-Control": "no-cache"}


def _parse_client_config(xml_text: str) -> dict[str, str]:
    if len(xml_text.encode("utf-8", errors="ignore")) > MAX_CONFIG_BYTES:
        raise SpeedTestError("Respuesta de configuracion Speedtest demasiado grande.")
    if "<!DOCTYPE" in xml_text.upper() or "<!ENTITY" in xml_text.upper():
        raise SpeedTestError("Configuracion Speedtest no confiable.")
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise SpeedTestError("No se pudo interpretar la configuracion Speedtest.") from exc
    client = root.find("client")
    if client is None:
        raise SpeedTestError("Speedtest no devolvio informacion del cliente.")
    return {key: value for key, value in client.attrib.items() if value}


def _parse_servers(payload: Any) -> list[SpeedTestServer]:
    if not isinstance(payload, list):
        raise SpeedTestError("Speedtest no devolvio una lista de servidores valida.")
    servers: list[SpeedTestServer] = []
    for raw in payload:
        if not isinstance(raw, dict):
            continue
        url = str(raw.get("url") or "")
        if not url:
            continue
        try:
            distance = float(raw.get("distance") or 99999)
        except (TypeError, ValueError):
            distance = 99999
        servers.append(
            SpeedTestServer(
                server_id=str(raw.get("id") or ""),
                name=str(raw.get("name") or "Servidor"),
                country=str(raw.get("country") or ""),
                sponsor=str(raw.get("sponsor") or ""),
                url=url,
                distance=distance,
                https_functional=bool(int(raw.get("https_functional") or 0)),
            )
        )
    if not servers:
        raise SpeedTestError("No se encontraron servidores Speedtest disponibles.")
    return servers


async def fetch_client_config(client: httpx.AsyncClient) -> dict[str, str]:
    """Fetch and cache public client/ISP metadata from Speedtest.net."""
    global _CLIENT_CACHE
    now = time.monotonic()
    if _CLIENT_CACHE is not None and now - _CLIENT_CACHE[0] < CLIENT_CACHE_TTL:
        return dict(_CLIENT_CACHE[1])
    async with _CLIENT_LOCK:
        if _CLIENT_CACHE is not None and time.monotonic() - _CLIENT_CACHE[0] < CLIENT_CACHE_TTL:
            return dict(_CLIENT_CACHE[1])
        response = await client.get(
            SPEEDTEST_CONFIG_URL,
            params={"x": f"{time.time():.3f}"},
            headers=_client_headers(),
        )
        response.raise_for_status()
        info = _parse_client_config(response.text)
        _CLIENT_CACHE = (time.monotonic(), info)
        return dict(info)


async def fetch_servers(client: httpx.AsyncClient) -> list[SpeedTestServer]:
    """Fetch nearby Speedtest.net servers sorted by distance."""
    response = await client.get(SPEEDTEST_SERVERS_URL, headers=_client_headers())
    response.raise_for_status()
    try:
        payload = response.json()
    except json.JSONDecodeError as exc:
        raise SpeedTestError("Speedtest devolvio JSON invalido.") from exc
    servers = _parse_servers(payload)
    return sorted(servers, key=lambda server: server.distance)


async def get_public_client_info() -> dict[str, str]:
    """Best-effort public IP/ISP metadata for the dashboard network card."""
    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(4.0, connect=3.0),
            follow_redirects=True,
        ) as client:
            return await fetch_client_config(client)
    except (httpx.HTTPError, SpeedTestError):
        return {}


async def _tcp_latency(server: SpeedTestServer) -> float | None:
    parsed = urlparse(server.url)
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if not host:
        return None
    samples: list[float] = []
    for _ in range(3):
        started = time.perf_counter()
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=4.0,
            )
        except (OSError, TimeoutError):
            continue
        elapsed = (time.perf_counter() - started) * 1000
        samples.append(elapsed)
        writer.close()
        with contextlib.suppress(OSError):
            await writer.wait_closed()
        del reader
    if not samples:
        return None
    return min(samples)


async def _measure_latency(
    client: httpx.AsyncClient,
    server: SpeedTestServer,
) -> tuple[float, float]:
    # Warm up DNS/TCP/TLS before sampling so the first request does not skew ping/jitter.
    with contextlib.suppress(httpx.HTTPError):
        await client.get(
            f"{server.ping_url}?x={time.time():.6f}-warmup",
            headers=_client_headers(),
            timeout=8.0,
        )

    samples: list[float] = []
    for index in range(4):
        started = time.perf_counter()
        try:
            response = await client.get(
                f"{server.ping_url}?x={time.time():.6f}-{index}",
                headers=_client_headers(),
                timeout=5.0,
            )
            response.raise_for_status()
        except httpx.HTTPError:
            continue
        samples.append((time.perf_counter() - started) * 1000)

    tcp_value = await _tcp_latency(server)
    if not samples:
        if tcp_value is None:
            raise SpeedTestError("No se pudo medir la latencia del servidor Speedtest.")
        return round(tcp_value, 2), 0.0

    ping = min(samples)
    if tcp_value is not None:
        ping = min(ping, tcp_value)
    if len(samples) < 2:
        jitter = 0.0
    else:
        jitter = sum(
            abs(samples[index] - samples[index - 1]) for index in range(1, len(samples))
        ) / (len(samples) - 1)
    return round(ping, 2), round(jitter, 2)


async def _download_stream(
    client: httpx.AsyncClient,
    server: SpeedTestServer,
    deadline: float,
) -> int:
    received = 0
    try:
        async with client.stream(
            "GET",
            server.download_url,
            headers=_client_headers(),
            timeout=httpx.Timeout(20.0, connect=6.0),
        ) as response:
            response.raise_for_status()
            async for chunk in response.aiter_bytes(262_144):
                received += len(chunk)
                if time.perf_counter() >= deadline:
                    break
    except (httpx.HTTPError, OSError):
        return received
    return received


async def _measure_download(client: httpx.AsyncClient, server: SpeedTestServer) -> float:
    duration = 7.0
    workers = 4
    started = time.perf_counter()
    deadline = started + duration
    tasks = [
        asyncio.create_task(_download_stream(client, server, deadline)) for _ in range(workers)
    ]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    elapsed = max(0.2, time.perf_counter() - started)
    total_bytes = sum(
        result for result in results if isinstance(result, int) and not isinstance(result, bool)
    )
    if total_bytes < 128_000:
        raise SpeedTestError(
            "El servidor Speedtest no entrego datos suficientes para medir la bajada."
        )
    return round((total_bytes * 8) / (elapsed * 1_000_000), 2)


async def _upload_worker(
    client: httpx.AsyncClient,
    server: SpeedTestServer,
    payload: bytes,
) -> int:
    try:
        response = await client.post(
            server.upload_url,
            content=payload,
            headers={**_client_headers(), "Content-Type": "application/octet-stream"},
            timeout=httpx.Timeout(30.0, connect=6.0),
        )
        response.raise_for_status()
    except (httpx.HTTPError, OSError):
        return 0
    return len(payload)


async def _measure_upload(client: httpx.AsyncClient, server: SpeedTestServer) -> float:
    payload = bytes(1_000_000)
    workers = 3
    started = time.perf_counter()
    tasks = [
        asyncio.create_task(_upload_worker(client, server, payload)) for _ in range(workers)
    ]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    elapsed = max(0.2, time.perf_counter() - started)
    total_bytes = sum(
        result for result in results if isinstance(result, int) and not isinstance(result, bool)
    )
    if total_bytes < 512_000:
        raise SpeedTestError(
            "El servidor Speedtest no acepto carga suficiente para medir la subida."
        )
    return round((total_bytes * 8) / (elapsed * 1_000_000), 2)


def _cli_version(path: Path) -> str | None:
    try:
        proc = subprocess.run(
            [str(path), "--version"],
            capture_output=True,
            text=True,
            errors="ignore",
            timeout=8,
            check=False,
            creationflags=hidden_process_creationflags(),
        )
    except (OSError, subprocess.SubprocessError):
        return None
    output = f"{proc.stdout}\n{proc.stderr}".strip()
    lowered = output.lower()
    if "speedtest by ookla" in lowered or ("ookla" in lowered and "speedtest-cli" not in lowered):
        first_line = output.splitlines()[0].strip() if output else "Speedtest by Ookla"
        return first_line[:120]
    return None


def find_ookla_cli(tools_dir: Path | None = None) -> tuple[Path, str] | None:
    """Locate and validate an official Ookla Speedtest CLI executable."""
    candidates: list[Path] = []
    env_path = os.environ.get("SCANWIFI_OOKLA_PATH")
    if env_path:
        candidates.append(Path(env_path))
    if tools_dir is not None:
        candidates.extend(
            [
                tools_dir / "speedtest.exe",
                tools_dir / "speedtest",
                tools_dir / "ookla-speedtest",
            ]
        )
    for command in ("speedtest.exe", "speedtest", "ookla-speedtest"):
        found = shutil.which(command)
        if found:
            candidates.append(Path(found))
    seen: set[str] = set()
    for candidate in candidates:
        key = str(candidate).lower()
        if key in seen or not candidate.is_file():
            continue
        seen.add(key)
        version = _cli_version(candidate)
        if version:
            return candidate, version
    return None


def _number(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _parse_ookla_json(payload: dict[str, Any], version: str, duration: float) -> SpeedTestResult:
    download_raw = payload.get("download")
    upload_raw = payload.get("upload")
    ping_raw = payload.get("ping")
    server_raw = payload.get("server")
    result_raw = payload.get("result")
    download: dict[str, Any] = download_raw if isinstance(download_raw, dict) else {}
    upload: dict[str, Any] = upload_raw if isinstance(upload_raw, dict) else {}
    ping: dict[str, Any] = ping_raw if isinstance(ping_raw, dict) else {}
    server: dict[str, Any] = server_raw if isinstance(server_raw, dict) else {}
    result: dict[str, Any] = result_raw if isinstance(result_raw, dict) else {}

    download_bps = _number(download.get("bandwidth"))
    upload_bps = _number(upload.get("bandwidth"))
    if download_bps is None or upload_bps is None:
        raise SpeedTestError("El CLI oficial devolvio un JSON sin ancho de banda valido.")

    download_bytes = _number(download.get("bytes")) or 0.0
    upload_bytes = _number(upload.get("bytes")) or 0.0
    data_used_mb = round((download_bytes + upload_bytes) / (1024 * 1024), 2)
    loaded_latency = None
    download_latency = download.get("latency")
    if isinstance(download_latency, dict):
        loaded_latency = _number(download_latency.get("iqm")) or _number(
            download_latency.get("high")
        )
    elif download_latency is not None:
        loaded_latency = _number(download_latency)

    packet_loss = _number(payload.get("packetLoss"))
    interface = payload.get("interface")
    public_ip = None
    if isinstance(interface, dict) and interface.get("externalIp"):
        public_ip = str(interface["externalIp"])
    return SpeedTestResult(
        download_mbps=round((download_bps * 8) / 1_000_000, 2),
        upload_mbps=round((upload_bps * 8) / 1_000_000, 2),
        ping_ms=round(_number(ping.get("latency")) or 0.0, 2),
        jitter_ms=round(_number(ping.get("jitter")) or 0.0, 2),
        isp=str(payload.get("isp")) if payload.get("isp") else None,
        server_name=str(server.get("name")) if server.get("name") else None,
        server_id=str(server.get("id")) if server.get("id") else None,
        public_ip=public_ip,
        source="speedtest.net",
        duration_seconds=duration,
        engine="ookla-cli",
        tool_version=version,
        packet_loss_percent=packet_loss,
        loaded_latency_ms=round(loaded_latency, 2) if loaded_latency is not None else None,
        data_used_mb=data_used_mb or None,
        result_url=str(result.get("url")) if result.get("url") else None,
    )


async def _run_ookla_cli(
    progress: PROGRESS_CALLBACK | None,
    tools_dir: Path | None,
) -> SpeedTestResult | None:
    found = find_ookla_cli(tools_dir)
    if found is None:
        return None
    path, version = found
    if progress is not None:
        progress(12, f"Ejecutando Speedtest CLI oficial ({version})")
    started = time.perf_counter()
    args = [
        str(path),
        "--format=json",
        "--accept-license",
        "--accept-gdpr",
        "--progress=no",
    ]
    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=str(path.parent),
            creationflags=hidden_process_creationflags(),
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=150)
    except (TimeoutError, OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0 or not stdout:
        _ = stderr
        return None
    try:
        payload = json.loads(stdout.decode("utf-8", errors="ignore"))
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict):
        return None
    if progress is not None:
        progress(92, "Resultado recibido del CLI oficial de Ookla")
    return _parse_ookla_json(payload, version, round(time.perf_counter() - started, 2))


async def install_ookla_cli(tools_dir: Path) -> tuple[Path, str]:
    """Download the official Windows CLI from Ookla after explicit user consent."""
    if platform.system().lower() != "windows":
        raise SpeedTestError(
            "La instalacion automatica del CLI de Ookla esta disponible solo en Windows x64. "
            "En Linux/macOS instala el paquete oficial de Ookla."
        )
    tools_dir.mkdir(parents=True, exist_ok=True)
    async with httpx.AsyncClient(
        timeout=httpx.Timeout(120.0, connect=15.0),
        follow_redirects=True,
        headers={"User-Agent": USER_AGENT},
    ) as client:
        response = await client.get(OOKLA_WINDOWS_URL)
        response.raise_for_status()
    content = response.content
    if len(content) < 100_000 or len(content) > 30_000_000:
        raise SpeedTestError("El paquete descargado de Ookla tiene un tamano inesperado.")
    try:
        archive = zipfile.ZipFile(io.BytesIO(content))
    except zipfile.BadZipFile as exc:
        raise SpeedTestError("El paquete descargado de Ookla no es un ZIP valido.") from exc
    member = next(
        (name for name in archive.namelist() if name.lower().endswith("speedtest.exe")),
        None,
    )
    if member is None:
        raise SpeedTestError("El paquete oficial no contiene speedtest.exe.")
    target = tools_dir / "speedtest.exe"
    target.write_bytes(archive.read(member))
    version = _cli_version(target)
    if version is None:
        target.unlink(missing_ok=True)
        raise SpeedTestError("El ejecutable descargado no se identifico como Ookla oficial.")
    return target, version



async def run_speedtest(
    progress: PROGRESS_CALLBACK | None = None,
    tools_dir: Path | None = None,
) -> SpeedTestResult:
    """Measure latency, download and upload using the best available engine."""
    started = time.perf_counter()

    def notify(percent: int, message: str) -> None:
        if progress is not None:
            progress(percent, message)

    notify(4, "Buscando el CLI oficial de Ookla")
    cli_result = await _run_ookla_cli(progress, tools_dir)
    if cli_result is not None:
        notify(96, "Test oficial completado")
        return cli_result

    notify(5, "CLI oficial no disponible; usando motor nativo verificado")
    async with httpx.AsyncClient(
        timeout=httpx.Timeout(20.0, connect=6.0),
        follow_redirects=True,
        headers=_client_headers(),
    ) as client:
        client_info: dict[str, str] = {}
        with contextlib.suppress(httpx.HTTPError, SpeedTestError):
            client_info = await fetch_client_config(client)

        notify(15, "Seleccionando el servidor Speedtest mas cercano")
        try:
            servers = await fetch_servers(client)
        except (httpx.HTTPError, SpeedTestError) as exc:
            raise SpeedTestError(f"No se pudieron obtener servidores Speedtest: {exc}") from exc
        server = servers[0]

        notify(25, f"Midiendo latencia contra {server.label}")
        ping_ms, jitter_ms = await _measure_latency(client, server)

        notify(40, "Midiendo velocidad de bajada")
        download_mbps = await _measure_download(client, server)

        notify(76, "Midiendo velocidad de subida")
        upload_mbps = await _measure_upload(client, server)

    info = client_info
    if not info.get("ip"):
        try:
            async with httpx.AsyncClient(timeout=5.0, follow_redirects=True) as fallback:
                response = await fallback.get("https://api.ipify.org?format=json")
                response.raise_for_status()
                payload = response.json()
                if isinstance(payload, dict) and payload.get("ip"):
                    info["ip"] = str(payload["ip"])
        except (httpx.HTTPError, ValueError):
            pass

    notify(95, "Guardando resultado del test de velocidad")
    return SpeedTestResult(
        download_mbps=download_mbps,
        upload_mbps=upload_mbps,
        ping_ms=ping_ms,
        jitter_ms=jitter_ms,
        isp=info.get("isp"),
        server_name=server.label,
        server_id=server.server_id,
        public_ip=info.get("ip"),
        source="speedtest.net",
        duration_seconds=round(time.perf_counter() - started, 2),
        engine="native-speedtest-http",
    )
