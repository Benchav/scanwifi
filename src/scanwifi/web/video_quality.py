"""Real video quality / streaming capacity probe over the current connection."""

from __future__ import annotations

import asyncio
import contextlib
import statistics
import time
from collections.abc import Callable
from dataclasses import dataclass

import httpx

from scanwifi.domain.models import (
    ConfidenceLevel,
    VideoQualityResult,
    VideoQualityTier,
    VideoTierStatus,
)
from scanwifi.web.schemas import WifiStatus
from scanwifi.web.speedtest import (
    SpeedTestError,
    SpeedTestServer,
    _tcp_latency,
    fetch_client_config,
    fetch_servers,
)
from scanwifi.web.wifi import get_wifi_status

PROGRESS_CALLBACK = Callable[[int, str], None]
DEFAULT_DOWNLOAD_SECONDS = 8.0
DEFAULT_UPLOAD_SECONDS = 4.0
DOWNLOAD_WORKERS = 4
UPLOAD_WORKERS = 3
SAMPLE_INTERVAL_SECONDS = 1.0
RAMP_SECONDS = 1.5
CHUNK_SIZE = 262_144
UPLOAD_PAYLOAD_BYTES = 1_000_000
VIDEO_HEADERS = {
    "User-Agent": "ScanWiFiJoshBen/0.6 (+local video quality probe)",
    "Cache-Control": "no-cache",
}


@dataclass(frozen=True, slots=True)
class TierSpec:
    """Reference profile for one streaming video tier."""

    key: str
    label: str
    resolution: str
    reference_mbps: float
    required_mbps: float


TIER_SPECS: tuple[TierSpec, ...] = (
    TierSpec("360p", "SD 360p", "360p", 1.5, 2.0),
    TierSpec("480p", "SD 480p", "480p", 2.5, 3.5),
    TierSpec("720p", "HD 720p", "720p", 5.0, 6.5),
    TierSpec("1080p", "Full HD 1080p", "1080p", 8.0, 10.5),
    TierSpec("1080p_high", "Full HD alta tasa", "1080p", 12.0, 15.5),
    TierSpec("1440p", "QHD 1440p", "1440p", 16.0, 21.0),
    TierSpec("2160p", "4K UHD", "2160p", 25.0, 32.5),
    TierSpec("2160p_hdr", "4K HDR / alta tasa", "2160p HDR", 50.0, 65.0),
    TierSpec("2160p_premium", "4K HDR premium", "2160p", 80.0, 104.0),
)


@dataclass(slots=True)
class _SharedBytes:
    total: int = 0


def _clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return max(low, min(high, value))


def percentile(values: list[float], pct: float) -> float:
    """Return a linearly interpolated percentile from a small sample."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    position = (len(ordered) - 1) * _clamp(pct, 0.0, 100.0) / 100.0
    lower = int(position)
    upper = min(len(ordered) - 1, lower + 1)
    fraction = position - lower
    return ordered[lower] + (ordered[upper] - ordered[lower]) * fraction


def compute_throughput_metrics(
    samples: list[tuple[float, int]],
    ramp_seconds: float = RAMP_SECONDS,
) -> tuple[float, float, float]:
    """Return (sustained_mbps, peak_mbps, p10_mbps) from (seconds, bytes) samples."""
    if len(samples) < 2:
        return 0.0, 0.0, 0.0
    ordered = sorted(samples, key=lambda item: item[0])
    duration = ordered[-1][0] - ordered[0][0]
    effective_ramp = ramp_seconds if duration > ramp_seconds + 0.5 else 0.0
    points = [item for item in ordered if item[0] >= effective_ramp]
    if len(points) < 2:
        points = ordered
    start_time, start_bytes = points[0]
    end_time, end_bytes = points[-1]
    elapsed = max(0.1, end_time - start_time)
    sustained = max(0.0, (end_bytes - start_bytes) * 8 / (elapsed * 1_000_000))
    buckets: list[float] = []
    for (t1, b1), (t2, b2) in zip(points, points[1:], strict=False):
        dt = t2 - t1
        if dt <= 0:
            continue
        buckets.append(max(0.0, (b2 - b1) * 8 / (dt * 1_000_000)))
    peak = max(buckets) if buckets else sustained
    p10 = percentile(buckets, 10) if buckets else sustained
    return round(sustained, 2), round(peak, 2), round(p10, 2)


def classify_quality(
    sustained_mbps: float,
    p10_mbps: float,
) -> tuple[list[VideoQualityTier], str, str]:
    """Evaluate every video quality tier and return (tiers, max_label, max_key)."""
    tiers: list[VideoQualityTier] = []
    max_label = "Sin calidad estable"
    max_key = "none"
    for spec in TIER_SPECS:
        if sustained_mbps >= spec.required_mbps:
            if p10_mbps >= spec.required_mbps:
                status = VideoTierStatus.SUPPORTED_WITH_MARGIN
                detail = (
                    f"{sustained_mbps:.1f} Mbps sostenidos y ventana mínima "
                    f"{p10_mbps:.1f} Mbps superan el requisito de {spec.required_mbps:.1f} Mbps."
                )
            elif p10_mbps >= spec.reference_mbps:
                status = VideoTierStatus.SUPPORTED
                detail = (
                    f"Cumple {spec.required_mbps:.1f} Mbps, pero la ventana mínima "
                    f"({p10_mbps:.1f} Mbps) queda por debajo del margen recomendado."
                )
            else:
                status = VideoTierStatus.BORDERLINE
                detail = (
                    f"La media es suficiente, pero la peor ventana ({p10_mbps:.1f} Mbps) "
                    f"cae por debajo del bitrate base de {spec.reference_mbps:.1f} Mbps."
                )
        elif sustained_mbps >= spec.reference_mbps:
            status = VideoTierStatus.BORDERLINE
            detail = (
                f"La media ({sustained_mbps:.1f} Mbps) alcanza el bitrate base, pero no "
                f"el margen recomendado de {spec.required_mbps:.1f} Mbps."
            )
        else:
            status = VideoTierStatus.UNSUPPORTED
            detail = (
                f"Requiere {spec.required_mbps:.1f} Mbps sostenidos; "
                f"se midieron {sustained_mbps:.1f} Mbps."
            )
        tiers.append(
            VideoQualityTier(
                quality_key=spec.key,
                label=spec.label,
                resolution=spec.resolution,
                reference_bitrate_mbps=spec.reference_mbps,
                required_mbps=spec.required_mbps,
                status=status,
                headroom_mbps=round(sustained_mbps - spec.required_mbps, 2),
                detail=detail,
            )
        )
        if status in (VideoTierStatus.SUPPORTED, VideoTierStatus.SUPPORTED_WITH_MARGIN):
            max_label = spec.label
            max_key = spec.key
    return tiers, max_label, max_key


def compute_stability_score(
    sustained_mbps: float,
    p10_mbps: float,
    jitter_ms: float,
    latency_increase_ms: float | None,
) -> int:
    """Compute a 0-100 stability score from throughput consistency and latency."""
    ratio = _clamp(p10_mbps / sustained_mbps) if sustained_mbps > 0 else 0.0
    ratio_score = 70.0 * ratio
    jitter_penalty = _clamp((max(0.0, jitter_ms) - 10.0) / 90.0)
    jitter_score = 15.0 * (1.0 - jitter_penalty)
    increase = max(0.0, latency_increase_ms or 0.0)
    loaded_penalty = _clamp((increase - 50.0) / 350.0)
    loaded_score = 15.0 * (1.0 - loaded_penalty)
    return int(round(_clamp((ratio_score + jitter_score + loaded_score) / 100.0) * 100))


def classify_video_call(
    upload_mbps: float | None,
    download_mbps: float,
    latency_ms: float,
    jitter_ms: float,
    latency_increase_ms: float | None,
) -> str:
    """Classify suitability for HD video calls / live video."""
    if upload_mbps is None:
        return "No determinada"
    increase = max(0.0, latency_increase_ms or 0.0)
    if (
        upload_mbps >= 4.0
        and download_mbps >= 4.0
        and latency_ms <= 80.0
        and jitter_ms <= 20.0
        and increase <= 150.0
    ):
        return "Buena"
    if (
        upload_mbps >= 2.0
        and download_mbps >= 2.0
        and latency_ms <= 150.0
        and jitter_ms <= 40.0
        and increase <= 300.0
    ):
        return "Aceptable"
    return "Limitada"


def _wifi_analysis(
    wifi: WifiStatus | None,
    sustained_mbps: float,
    stability_score: int,
    jitter_ms: float,
    latency_idle_ms: float,
    latency_increase_ms: float | None,
    upload_mbps: float | None,
) -> tuple[list[str], list[str], int, ConfidenceLevel]:
    warnings: list[str] = []
    recommendations: list[str] = []
    interference_count = 0
    if wifi is not None and wifi.connected:
        if wifi.signal_percent is not None:
            if wifi.signal_percent < 35:
                warnings.append(f"Señal Wi-Fi baja ({wifi.signal_percent}%).")
                recommendations.append("Acerca el equipo al router o reduce obstáculos.")
            elif wifi.signal_percent < 55:
                recommendations.append(
                    f"Señal Wi-Fi moderada ({wifi.signal_percent}%); acerca el equipo al router."
                )
        if wifi.channel is not None and wifi.networks:
            for network in wifi.networks:
                if network.channel is None:
                    continue
                if (
                    network.bssid
                    and wifi.bssid
                    and network.bssid.lower() == wifi.bssid.lower()
                ):
                    continue
                overlapping = False
                if wifi.band and wifi.band.startswith("2.4"):
                    overlapping = abs(network.channel - wifi.channel) <= 4
                else:
                    overlapping = network.channel == wifi.channel
                if overlapping:
                    interference_count += 1
            if interference_count >= 3:
                warnings.append(
                    f"Hay {interference_count} redes cercanas en el mismo canal o solapado."
                )
                recommendations.append(
                    "Cambia el canal Wi-Fi del router o usa la banda de 5 GHz si está disponible."
                )
        if wifi.band and wifi.band.startswith("2.4"):
            recommendations.append(
                "La conexión usa 2.4 GHz; si tu router ofrece 5 GHz, úsala para mayor estabilidad."
            )
    else:
        recommendations.append(
            "No se reportó conexión Wi-Fi activa; el resultado corresponde a la "
            "interfaz de red actual."
        )

    if stability_score < 50:
        warnings.append("La velocidad es inestable; puede provocar buffering o cortes.")
        recommendations.append(
            "Evita descargas o streaming en otros equipos durante la prueba y reproducción."
        )
    if jitter_ms > 40:
        warnings.append(f"Jitter alto ({jitter_ms:.0f} ms).")
        recommendations.append("El jitter alto afecta videollamadas y video en vivo.")
    if latency_increase_ms is not None and latency_increase_ms > 200:
        warnings.append(
            f"Latencia bajo carga alta (+{latency_increase_ms:.0f} ms respecto al reposo)."
        )
        recommendations.append(
            "Hay congestión/bufferbloat; limita descargas simultáneas o revisa QoS del router."
        )
    if latency_idle_ms > 150:
        warnings.append(f"Latencia en reposo alta ({latency_idle_ms:.0f} ms).")
    if upload_mbps is None:
        warnings.append(
            "No se pudo medir la subida; la calidad de videollamada queda sin determinar."
        )
    elif upload_mbps < 2.0:
        warnings.append(f"Subida baja ({upload_mbps:.1f} Mbps) para videollamadas HD.")
    if sustained_mbps < 3.5:
        warnings.append("La velocidad sostenida no alcanza ni el nivel SD 480p con margen.")

    if not warnings:
        recommendations.append(
            "La conexión se mantiene estable para streaming según las mediciones actuales."
        )
    recommendations.append(
        "Códecs H.265/AV1 pueden necesitar menos bitrate que H.264/VP9; esta estimación usa "
        "perfiles conservadores."
    )

    signal = wifi.signal_percent if wifi is not None and wifi.connected else None
    if (signal is not None and signal < 35) or stability_score < 40:
        confidence = ConfidenceLevel.LOW
    elif (signal is not None and signal < 55) or stability_score < 70:
        confidence = ConfidenceLevel.MEDIUM
    else:
        confidence = ConfidenceLevel.HIGH
    return warnings, recommendations, interference_count, confidence


def build_video_quality_result(
    *,
    server: SpeedTestServer | None,
    client_info: dict[str, str],
    sustained_download_mbps: float,
    peak_download_mbps: float,
    p10_download_mbps: float,
    sustained_upload_mbps: float | None,
    latency_idle_ms: float,
    latency_p95_ms: float,
    jitter_ms: float,
    loaded_latency_ms: float | None,
    latency_increase_ms: float | None,
    data_used_mb: float,
    duration_seconds: float,
    wifi: WifiStatus | None = None,
    extra_details: dict[str, object] | None = None,
) -> VideoQualityResult:
    """Build a transparent, persisted-ready video quality result."""
    tiers, max_label, max_key = classify_quality(
        sustained_download_mbps,
        p10_download_mbps,
    )
    stability = compute_stability_score(
        sustained_download_mbps,
        p10_download_mbps,
        jitter_ms,
        latency_increase_ms,
    )
    call_quality = classify_video_call(
        sustained_upload_mbps,
        sustained_download_mbps,
        latency_idle_ms,
        jitter_ms,
        latency_increase_ms,
    )
    warnings, recommendations, interference_count, confidence = _wifi_analysis(
        wifi,
        sustained_download_mbps,
        stability,
        jitter_ms,
        latency_idle_ms,
        latency_increase_ms,
        sustained_upload_mbps,
    )
    details: dict[str, object] = {
        "nearby_interference_count": interference_count,
        "ramp_seconds": RAMP_SECONDS,
        "download_workers": DOWNLOAD_WORKERS,
        "upload_workers": UPLOAD_WORKERS,
    }
    if extra_details:
        details.update(extra_details)
    return VideoQualityResult(
        engine="native-video-http",
        server_name=server.label if server is not None else None,
        server_id=server.server_id if server is not None else None,
        isp=client_info.get("isp"),
        public_ip=client_info.get("ip"),
        sustained_download_mbps=round(sustained_download_mbps, 2),
        peak_download_mbps=round(peak_download_mbps, 2),
        p10_download_mbps=round(p10_download_mbps, 2),
        sustained_upload_mbps=(
            round(sustained_upload_mbps, 2) if sustained_upload_mbps is not None else None
        ),
        latency_idle_ms=round(latency_idle_ms, 2),
        latency_p95_ms=round(latency_p95_ms, 2),
        jitter_ms=round(jitter_ms, 2),
        loaded_latency_ms=(
            round(loaded_latency_ms, 2) if loaded_latency_ms is not None else None
        ),
        latency_increase_ms=(
            round(latency_increase_ms, 2) if latency_increase_ms is not None else None
        ),
        stability_score=stability,
        confidence=confidence,
        max_quality=max_label,
        max_quality_key=max_key,
        video_call_quality=call_quality,
        data_used_mb=round(data_used_mb, 2),
        duration_seconds=round(duration_seconds, 2),
        wifi_ssid=wifi.ssid if wifi is not None and wifi.connected else None,
        wifi_band=wifi.band if wifi is not None and wifi.connected else None,
        wifi_channel=wifi.channel if wifi is not None and wifi.connected else None,
        wifi_signal_percent=(
            wifi.signal_percent if wifi is not None and wifi.connected else None
        ),
        wifi_rssi=wifi.rssi if wifi is not None and wifi.connected else None,
        wifi_link_rx_mbps=(
            wifi.link_rx_mbps if wifi is not None and wifi.connected else None
        ),
        wifi_radio_type=(
            wifi.radio_type if wifi is not None and wifi.connected else None
        ),
        warnings=warnings,
        recommendations=recommendations,
        tiers=tiers,
        details=details,
    )


async def _probe_latency(
    client: httpx.AsyncClient,
    server: SpeedTestServer,
    timeout: float = 4.0,
) -> float | None:
    started = time.perf_counter()
    try:
        response = await client.get(
            f"{server.ping_url}?x={time.time():.6f}",
            headers=VIDEO_HEADERS,
            timeout=timeout,
        )
        response.raise_for_status()
    except (httpx.HTTPError, OSError):
        return None
    return (time.perf_counter() - started) * 1000


async def _measure_idle_latency(
    client: httpx.AsyncClient,
    server: SpeedTestServer,
) -> tuple[float, float, float]:
    with contextlib.suppress(httpx.HTTPError):
        await client.get(
            f"{server.ping_url}?x={time.time():.6f}-warmup",
            headers=VIDEO_HEADERS,
            timeout=8.0,
        )
    samples: list[float] = []
    for _ in range(8):
        value = await _probe_latency(client, server, timeout=5.0)
        if value is not None:
            samples.append(value)
    tcp_value = await _tcp_latency(server)
    if not samples:
        if tcp_value is None:
            raise SpeedTestError("No se pudo medir la latencia del servidor de video.")
        return round(tcp_value, 2), round(tcp_value, 2), 0.0
    typical = statistics.median(samples)
    if tcp_value is not None:
        typical = min(typical, tcp_value)
    p95 = percentile(samples, 95)
    jitter = (
        sum(abs(samples[i] - samples[i - 1]) for i in range(1, len(samples)))
        / (len(samples) - 1)
        if len(samples) > 1
        else 0.0
    )
    return round(typical, 2), round(p95, 2), round(jitter, 2)


async def _download_worker(
    client: httpx.AsyncClient,
    server: SpeedTestServer,
    deadline: float,
    shared: _SharedBytes,
) -> None:
    while time.perf_counter() < deadline:
        try:
            async with client.stream(
                "GET",
                server.download_url,
                headers=VIDEO_HEADERS,
                timeout=httpx.Timeout(20.0, connect=6.0),
            ) as response:
                response.raise_for_status()
                async for chunk in response.aiter_bytes(CHUNK_SIZE):
                    shared.total += len(chunk)
                    if time.perf_counter() >= deadline:
                        return
        except (httpx.HTTPError, OSError):
            return


async def _measure_download_and_latency(
    client: httpx.AsyncClient,
    server: SpeedTestServer,
    duration: float,
    idle_latency_ms: float,
    progress: PROGRESS_CALLBACK | None,
) -> tuple[float, float, float, int, float | None, float | None]:
    shared = _SharedBytes()
    started = time.perf_counter()
    deadline = started + duration
    stop = asyncio.Event()
    samples: list[tuple[float, int]] = [(0.0, 0)]
    loaded_samples: list[float] = []

    async def sampler() -> None:
        while not stop.is_set():
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                break
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(
                    stop.wait(),
                    timeout=min(SAMPLE_INTERVAL_SECONDS, remaining),
                )
            if stop.is_set():
                break
            elapsed = time.perf_counter() - started
            samples.append((elapsed, shared.total))
            if progress is not None:
                mbps = shared.total * 8 / (max(0.1, elapsed) * 1_000_000)
                percent = 25 + int(45 * min(1.0, elapsed / max(0.1, duration)))
                progress(percent, f"Descarga sostenida: {mbps:.1f} Mbps...")

    async def latency_probe() -> None:
        while not stop.is_set():
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                break
            value = await _probe_latency(client, server, timeout=min(3.0, max(0.5, remaining)))
            if value is not None and time.perf_counter() <= deadline + 0.5:
                loaded_samples.append(value)
            if stop.is_set() or time.perf_counter() >= deadline:
                break
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(
                    stop.wait(),
                    timeout=min(1.0, max(0.0, deadline - time.perf_counter())),
                )

    workers = [
        asyncio.create_task(_download_worker(client, server, deadline, shared))
        for _ in range(DOWNLOAD_WORKERS)
    ]
    sampler_task = asyncio.create_task(sampler())
    probe_task = asyncio.create_task(latency_probe())
    try:
        await asyncio.gather(*workers)
    finally:
        stop.set()
        sampler_task.cancel()
        probe_task.cancel()
        await asyncio.gather(sampler_task, probe_task, return_exceptions=True)
    elapsed = max(0.2, time.perf_counter() - started)
    samples.append((elapsed, shared.total))
    if shared.total < 128_000:
        raise SpeedTestError(
            "El servidor no entregó datos suficientes para medir la descarga de video."
        )
    sustained, peak, p10 = compute_throughput_metrics(samples, RAMP_SECONDS)
    loaded_p95 = percentile(loaded_samples, 95) if loaded_samples else None
    increase = (
        max(0.0, loaded_p95 - idle_latency_ms) if loaded_p95 is not None else None
    )
    return (
        sustained,
        peak,
        p10,
        shared.total,
        round(loaded_p95, 2) if loaded_p95 is not None else None,
        round(increase, 2) if increase is not None else None,
    )


async def _measure_sustained_upload(
    client: httpx.AsyncClient,
    server: SpeedTestServer,
    duration: float,
    progress: PROGRESS_CALLBACK | None,
) -> tuple[float | None, int]:
    payload = bytes(UPLOAD_PAYLOAD_BYTES)
    shared = _SharedBytes()
    started = time.perf_counter()
    deadline = started + duration

    async def worker() -> None:
        while time.perf_counter() < deadline:
            try:
                response = await client.post(
                    server.upload_url,
                    content=payload,
                    headers={**VIDEO_HEADERS, "Content-Type": "application/octet-stream"},
                    timeout=httpx.Timeout(25.0, connect=6.0),
                )
                response.raise_for_status()
            except (httpx.HTTPError, OSError):
                return
            shared.total += len(payload)

    async def reporter() -> None:
        while not stop.is_set():
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                break
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(stop.wait(), timeout=min(0.8, remaining))
            if stop.is_set():
                break
            if progress is not None:
                elapsed = max(0.1, time.perf_counter() - started)
                mbps = shared.total * 8 / (elapsed * 1_000_000)
                percent = 76 + int(14 * min(1.0, elapsed / max(0.1, duration)))
                progress(percent, f"Subida sostenida: {mbps:.1f} Mbps...")

    stop = asyncio.Event()
    workers = [asyncio.create_task(worker()) for _ in range(UPLOAD_WORKERS)]
    reporter_task = asyncio.create_task(reporter())
    try:
        await asyncio.gather(*workers)
    finally:
        stop.set()
        reporter_task.cancel()
        await asyncio.gather(reporter_task, return_exceptions=True)
    elapsed = max(0.2, time.perf_counter() - started)
    if shared.total < 256_000:
        return None, shared.total
    return round(shared.total * 8 / (elapsed * 1_000_000), 2), shared.total


async def run_video_quality_test(
    progress: PROGRESS_CALLBACK | None = None,
    download_seconds: float = DEFAULT_DOWNLOAD_SECONDS,
    upload_seconds: float = DEFAULT_UPLOAD_SECONDS,
) -> VideoQualityResult:
    """Run an end-to-end video quality probe using real HTTP traffic."""
    started = time.perf_counter()

    def notify(percent: int, message: str) -> None:
        if progress is not None:
            progress(percent, message)

    notify(3, "Leyendo estado de la red Wi-Fi")
    wifi: WifiStatus | None = None
    with contextlib.suppress(Exception):
        wifi = await asyncio.to_thread(get_wifi_status, True, True)

    notify(8, "Seleccionando servidor de prueba cercano")
    async with httpx.AsyncClient(
        timeout=httpx.Timeout(20.0, connect=6.0),
        follow_redirects=True,
        headers=VIDEO_HEADERS,
    ) as client:
        client_info: dict[str, str] = {}
        with contextlib.suppress(httpx.HTTPError, SpeedTestError):
            client_info = await fetch_client_config(client)
        try:
            servers = await fetch_servers(client)
        except (httpx.HTTPError, SpeedTestError) as exc:
            raise SpeedTestError(
                f"No se pudieron obtener servidores para la prueba de video: {exc}"
            ) from exc
        server = servers[0]

        notify(14, f"Midiendo latencia en reposo contra {server.label}")
        latency_idle, latency_p95, jitter = await _measure_idle_latency(client, server)

        notify(25, f"Midiendo descarga sostenida durante {download_seconds:.0f} s")
        (
            sustained_download,
            peak_download,
            p10_download,
            download_bytes,
            loaded_latency,
            latency_increase,
        ) = await _measure_download_and_latency(
            client,
            server,
            download_seconds,
            latency_idle,
            progress,
        )

        notify(75, f"Midiendo subida sostenida durante {upload_seconds:.0f} s")
        upload_mbps, upload_bytes = await _measure_sustained_upload(
            client,
            server,
            upload_seconds,
            progress,
        )

    if not client_info.get("ip"):
        try:
            async with httpx.AsyncClient(timeout=5.0, follow_redirects=True) as fallback:
                response = await fallback.get("https://api.ipify.org?format=json")
                response.raise_for_status()
                payload = response.json()
                if isinstance(payload, dict) and payload.get("ip"):
                    client_info["ip"] = str(payload["ip"])
        except (httpx.HTTPError, ValueError):
            pass

    notify(92, "Analizando calidad de video y diagnóstico Wi-Fi")
    data_used_mb = (download_bytes + upload_bytes) / (1024 * 1024)
    result = build_video_quality_result(
        server=server,
        client_info=client_info,
        sustained_download_mbps=sustained_download,
        peak_download_mbps=peak_download,
        p10_download_mbps=p10_download,
        sustained_upload_mbps=upload_mbps,
        latency_idle_ms=latency_idle,
        latency_p95_ms=latency_p95,
        jitter_ms=jitter,
        loaded_latency_ms=loaded_latency,
        latency_increase_ms=latency_increase,
        data_used_mb=data_used_mb,
        duration_seconds=time.perf_counter() - started,
        wifi=wifi,
        extra_details={
            "download_seconds": download_seconds,
            "upload_seconds": upload_seconds,
            "download_bytes": download_bytes,
            "upload_bytes": upload_bytes,
        },
    )
    notify(97, "Prueba de calidad de video completada")
    return result
