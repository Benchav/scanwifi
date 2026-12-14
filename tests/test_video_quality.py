"""Tests for video quality estimation, storage, and API job orchestration."""

from __future__ import annotations

import time
from datetime import UTC, datetime
from pathlib import Path

from fastapi.testclient import TestClient

from scanwifi.domain.models import (
    ConfidenceLevel,
    VideoQualityResult,
    VideoTierStatus,
)
from scanwifi.storage.sqlite_repo import SqliteTrustRepository
from scanwifi.web.app import create_app
from scanwifi.web.schemas import WifiNetwork, WifiStatus
from scanwifi.web.speedtest import SpeedTestServer
from scanwifi.web.video_quality import (
    build_video_quality_result,
    classify_quality,
    classify_video_call,
    compute_stability_score,
    compute_throughput_metrics,
    percentile,
)

TEST_SERVER = SpeedTestServer(
    server_id="1234",
    name="Managua",
    country="Nicaragua",
    sponsor="Proveedor Prueba",
    url="http://speed.example.test:8080/speedtest/upload.php",
    distance=1.2,
    https_functional=False,
)


def _sample_result() -> VideoQualityResult:
    return build_video_quality_result(
        server=TEST_SERVER,
        client_info={"isp": "Proveedor Prueba", "ip": "1.2.3.4"},
        sustained_download_mbps=36.0,
        peak_download_mbps=40.0,
        p10_download_mbps=28.0,
        sustained_upload_mbps=8.0,
        latency_idle_ms=25.0,
        latency_p95_ms=35.0,
        jitter_ms=6.0,
        loaded_latency_ms=70.0,
        latency_increase_ms=45.0,
        data_used_mb=42.5,
        duration_seconds=13.5,
        wifi=WifiStatus(
            connected=True,
            ssid="Casa",
            band="5 GHz",
            channel=149,
            signal_percent=82,
            rssi=-58,
            link_rx_mbps=780.0,
            radio_type="802.11ac",
            bssid="AA:BB:CC:DD:EE:01",
            networks=[
                WifiNetwork(ssid="Casa", bssid="AA:BB:CC:DD:EE:01", channel=149, band="5 GHz")
            ],
        ),
        extra_details={"download_seconds": 8.0, "upload_seconds": 4.0},
    )


def test_percentile_and_throughput_metrics() -> None:
    assert percentile([], 10) == 0.0
    assert percentile([10.0], 90) == 10.0
    assert percentile([0.0, 10.0, 20.0, 30.0], 50) == 15.0
    samples = [
        (0.0, 0),
        (1.0, 1_250_000),
        (2.0, 2_500_000),
        (3.0, 3_750_000),
        (4.0, 5_000_000),
    ]
    sustained, peak, p10 = compute_throughput_metrics(samples, ramp_seconds=1.5)
    assert sustained == 10.0
    assert peak == 10.0
    assert p10 == 10.0


def test_quality_ladder_classification() -> None:
    tiers, max_label, max_key = classify_quality(7.0, 5.5)
    assert max_label == "HD 720p"
    assert max_key == "720p"
    by_key = {tier.quality_key: tier for tier in tiers}
    assert by_key["480p"].status == VideoTierStatus.SUPPORTED_WITH_MARGIN
    assert by_key["720p"].status == VideoTierStatus.SUPPORTED
    assert by_key["1080p"].status == VideoTierStatus.UNSUPPORTED

    tiers, max_label, max_key = classify_quality(12.0, 9.0)
    assert max_label == "Full HD 1080p"
    assert max_key == "1080p"
    by_key = {tier.quality_key: tier for tier in tiers}
    assert by_key["1080p"].status == VideoTierStatus.SUPPORTED
    assert by_key["1080p_high"].status == VideoTierStatus.BORDERLINE

    tiers, max_label, max_key = classify_quality(30.0, 9.0)
    assert max_label == "Full HD 1080p"
    assert max_key == "1080p"
    by_key = {tier.quality_key: tier for tier in tiers}
    assert by_key["1080p_high"].status == VideoTierStatus.BORDERLINE
    assert by_key["1440p"].status == VideoTierStatus.BORDERLINE
    assert by_key["2160p"].status == VideoTierStatus.BORDERLINE

    tiers, max_label, max_key = classify_quality(70.0, 60.0)
    assert max_label == "4K HDR / alta tasa"
    assert max_key == "2160p_hdr"
    by_key = {tier.quality_key: tier for tier in tiers}
    assert by_key["2160p_hdr"].status == VideoTierStatus.SUPPORTED
    assert by_key["2160p_premium"].status == VideoTierStatus.UNSUPPORTED

    _, max_label, max_key = classify_quality(110.0, 100.0)
    assert max_label == "4K HDR premium"
    assert max_key == "2160p_premium"

    _, max_label, max_key = classify_quality(2.0, 1.5)
    assert max_label == "SD 360p"
    assert max_key == "360p"

    tiers, max_label, max_key = classify_quality(1.0, 0.8)
    assert max_label == "Sin calidad estable"
    assert max_key == "none"
    assert all(tier.status == VideoTierStatus.UNSUPPORTED for tier in tiers)


def test_stability_and_video_call_classification() -> None:
    assert compute_stability_score(100.0, 100.0, 5.0, 0.0) == 100
    unstable = compute_stability_score(100.0, 20.0, 80.0, 500.0)
    assert unstable < 30
    assert classify_video_call(10.0, 50.0, 30.0, 5.0, 20.0) == "Buena"
    assert classify_video_call(3.0, 50.0, 100.0, 25.0, 200.0) == "Aceptable"
    assert classify_video_call(1.0, 50.0, 30.0, 5.0, 20.0) == "Limitada"
    assert classify_video_call(None, 50.0, 30.0, 5.0, 20.0) == "No determinada"


def test_build_result_includes_wifi_warnings_and_confidence() -> None:
    wifi = WifiStatus(
        connected=True,
        ssid="Casa 2.4",
        band="2.4 GHz",
        channel=6,
        signal_percent=24,
        bssid="AA:BB:CC:DD:EE:02",
        multi_band=True,
        networks=[
            WifiNetwork(ssid="Vecino1", bssid="11:11:11:11:11:01", channel=6, band="2.4 GHz"),
            WifiNetwork(ssid="Vecino2", bssid="11:11:11:11:11:02", channel=8, band="2.4 GHz"),
            WifiNetwork(ssid="Vecino3", bssid="11:11:11:11:11:03", channel=10, band="2.4 GHz"),
        ],
    )
    result = build_video_quality_result(
        server=TEST_SERVER,
        client_info={"isp": "Proveedor Prueba"},
        sustained_download_mbps=14.0,
        peak_download_mbps=16.0,
        p10_download_mbps=11.5,
        sustained_upload_mbps=5.0,
        latency_idle_ms=45.0,
        latency_p95_ms=70.0,
        jitter_ms=12.0,
        loaded_latency_ms=80.0,
        latency_increase_ms=35.0,
        data_used_mb=20.0,
        duration_seconds=12.0,
        wifi=wifi,
    )
    assert any("Señal Wi-Fi baja (24%)" in warning for warning in result.warnings)
    assert any("redes cercanas" in warning for warning in result.warnings)
    assert result.confidence == ConfidenceLevel.LOW
    assert any("5 GHz" in rec for rec in result.recommendations)
    assert len(result.tiers) == 9
    assert result.max_quality in {"Full HD 1080p", "Full HD alta tasa"}
    assert result.details["nearby_interference_count"] == 3


def test_video_test_repository_roundtrip(tmp_path: Path) -> None:
    repository = SqliteTrustRepository(tmp_path / "video.db")
    repository.initialize()
    assert repository.get_latest_video_test() is None
    saved = repository.save_video_test(_sample_result().model_copy(update={"id": None}))
    assert saved.id is not None
    latest = repository.get_latest_video_test()
    assert latest is not None
    assert latest.id == saved.id
    assert latest.max_quality == "4K UHD"
    assert latest.confidence == ConfidenceLevel.HIGH
    assert len(latest.tiers) == 9
    assert latest.server_name == "Proveedor Prueba - Managua"
    history = repository.list_video_tests(10)
    assert len(history) == 1
    assert history[0].sustained_download_mbps == 36.0


def test_video_test_api_job_history_and_latest(
    tmp_path: Path,
    monkeypatch,
) -> None:
    sample = _sample_result()

    async def fake_run(progress=None, **kwargs):
        del kwargs
        if progress is not None:
            progress(35, "Midiendo descarga")
            progress(95, "Analizando")
        return sample.model_copy(update={"tested_at": datetime.now(UTC), "id": None})

    monkeypatch.setattr("scanwifi.web.jobs.run_video_quality_test", fake_run)
    app = create_app(db_path=tmp_path / "video-api.db", static_dir=tmp_path / "no-static")
    with TestClient(app) as client:
        assert client.get("/api/video-test/latest").json() is None
        started = client.post("/api/video-test")
        assert started.status_code == 202
        job_id = started.json()["job_id"]
        job = {}
        for _ in range(60):
            job = client.get(f"/api/video-test/{job_id}").json()
            if job["status"] in ("completed", "failed", "cancelled"):
                break
            time.sleep(0.05)
        assert job["status"] == "completed"
        assert job["message"] == "Prueba de calidad de video completada"

        latest = client.get("/api/video-test/latest")
        assert latest.status_code == 200
        payload = latest.json()
        assert payload["max_quality"] == "4K UHD"
        assert payload["max_quality_key"] == "2160p"
        assert payload["engine"] == "native-video-http"
        assert len(payload["tiers"]) == 9
        assert payload["wifi_ssid"] == "Casa"
        assert payload["id"] is not None

        history = client.get("/api/video-test/history")
        assert history.status_code == 200
        history_payload = history.json()
        assert history_payload["latest"]["id"] == payload["id"]
        assert len(history_payload["history"]) == 1

        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["video_tests"] >= 1
