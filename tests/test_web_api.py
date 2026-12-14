"""Integration tests for the local dashboard API and persistence migrations."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from pathlib import Path

from fastapi.testclient import TestClient

from scanwifi.domain.models import (
    DeviceCategory,
    DeviceProfile,
    NetworkContext,
    OSFamily,
    ScanReport,
    SpeedTestResult,
    TrustRecord,
    TrustStatus,
)
from scanwifi.router import RouterClient
from scanwifi.storage.sqlite_repo import SqliteTrustRepository
from scanwifi.web.app import create_app
from scanwifi.web.presence import PresenceSession
from scanwifi.web.schemas import WifiStatus


def _build_report() -> ScanReport:
    now = datetime.now(UTC)
    return ScanReport(
        scan_id="scan-test-001",
        started_at=now,
        completed_at=now,
        duration_seconds=1.5,
        network=NetworkContext(
            interface_name="Wi-Fi",
            local_ip="192.168.1.10",
            local_mac="AA:BB:CC:DD:EE:10",
            subnet_cidr="192.168.1.0/24",
            gateway_ip="192.168.1.1",
        ),
        total_devices=3,
        authorized_count=0,
        intruder_count=0,
        suspicious_count=0,
        devices=[
            DeviceProfile(
                ip="192.168.1.1",
                mac="AA:BB:CC:DD:EE:01",
                is_gateway=True,
                category=DeviceCategory.ROUTER_AP,
                os_family=OSFamily.EMBEDDED,
                trust_status=TrustStatus.GATEWAY,
            ),
            DeviceProfile(
                ip="192.168.1.10",
                mac="AA:BB:CC:DD:EE:10",
                is_local_host=True,
                category=DeviceCategory.PC_LAPTOP,
                os_family=OSFamily.WINDOWS,
                trust_status=TrustStatus.AUTHORIZED,
            ),
            DeviceProfile(
                ip="192.168.1.25",
                mac="A4:83:E7:44:55:66",
                category=DeviceCategory.PHONE,
                os_family=OSFamily.IOS,
                trust_status=TrustStatus.UNVERIFIED,
            ),
        ],
    )


def _fake_wifi(include_nearby: bool = True, force: bool = False) -> WifiStatus:
    del include_nearby, force
    return WifiStatus(
        connected=True,
        interface_name="Wi-Fi",
        ssid="TestNet",
        band="5 GHz",
        channel=36,
        signal_percent=88,
        link_rx_mbps=866.0,
        link_tx_mbps=866.0,
    )


def test_dashboard_api_trust_baseline_and_export(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr("scanwifi.web.app.get_wifi_status", _fake_wifi)
    db_path = tmp_path / "dashboard.db"
    repository = SqliteTrustRepository(db_path)
    repository.initialize()
    repository.record_scan(_build_report())
    repository.save_speed_test(
        SpeedTestResult(
            download_mbps=120.5,
            upload_mbps=20.1,
            ping_ms=18.0,
            jitter_ms=2.5,
            isp="Claro",
            server_name="Claro - Managua",
            public_ip="1.2.3.4",
            engine="ookla-cli",
            packet_loss_percent=0.0,
            data_used_mb=12.5,
        )
    )

    app = create_app(db_path=db_path, static_dir=tmp_path / "no-static")
    with TestClient(app) as client:
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"

        root = client.get("/")
        assert root.status_code == 200
        assert "Scan WiFi JoshBen" in root.text

        rejected_scan = client.post("/api/scan", json={"subnet": "8.8.8.0/24"})
        assert rejected_scan.status_code == 400

        latest = client.get("/api/scans/latest")
        assert latest.status_code == 200
        payload = latest.json()
        assert payload["total_devices"] == 3
        phone = next(device for device in payload["devices"] if device["ip"] == "192.168.1.25")
        assert phone["trust_status"] == "SIN VALIDAR"
        assert phone["connection_type"] == "LAN"
        local = next(device for device in payload["devices"] if device["is_local_host"])
        assert local["connection_type"] == "Wi-Fi"
        assert local["band"] == "5 GHz"

        trust = client.post(
            "/api/devices/A4:83:E7:44:55:66/trust",
            json={"alias": "iPhone de prueba", "trusted": True},
        )
        assert trust.status_code == 200
        assert trust.json()["ok"] is True
        phone_after = next(
            device
            for device in trust.json()["report"]["devices"]
            if device["ip"] == "192.168.1.25"
        )
        assert phone_after["trust_status"] == "AUTORIZADO"
        assert phone_after["alias"] == "iPhone de prueba"

        renamed = client.put(
            "/api/devices/A4:83:E7:44:55:66/alias",
            json={"alias": "iPhone de Joshua"},
        )
        assert renamed.status_code == 200
        renamed_phone = next(
            device
            for device in renamed.json()["report"]["devices"]
            if device["ip"] == "192.168.1.25"
        )
        assert renamed_phone["display_name"] == "iPhone de Joshua"
        assert renamed_phone["name_source"] == "manual"
        assert repository.get_device_alias("A4:83:E7:44:55:66") == "iPhone de Joshua"

        blocked = client.post("/api/devices/AA:BB:CC:DD:EE:01/block")
        assert blocked.status_code == 200

        baseline = client.post("/api/baseline", json={"approve_all": True, "macs": []})
        assert baseline.status_code == 200
        assert baseline.json()["ok"] is True
        gateway_record = repository.get_by_mac("AA:BB:CC:DD:EE:01")
        assert gateway_record is not None
        assert gateway_record.trusted is False

        history = client.get("/api/speedtest/history")
        assert history.status_code == 200
        assert history.json()["latest"]["download_mbps"] == 120.5
        assert history.json()["latest"]["engine"] == "ookla-cli"
        assert history.json()["latest"]["data_used_mb"] == 12.5

        exported = client.get("/api/export?format=json")
        assert exported.status_code == 200
        assert "scan-test-001" in exported.text
        assert "attachment" in exported.headers["content-disposition"]

        removed = client.delete("/api/devices/A4:83:E7:44:55:66")
        assert removed.status_code == 200
        assert repository.get_by_mac("A4:83:E7:44:55:66") is None
        assert repository.get_device_alias("A4:83:E7:44:55:66") is None


def test_repository_migrates_legacy_schema(tmp_path: Path) -> None:
    import sqlite3

    db_path = tmp_path / "legacy.db"
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE scan_runs (
            scan_id TEXT PRIMARY KEY,
            started_at TEXT NOT NULL,
            completed_at TEXT NOT NULL,
            duration_seconds REAL NOT NULL,
            subnet_cidr TEXT NOT NULL,
            total_devices INTEGER NOT NULL,
            intruder_count INTEGER NOT NULL
        );
        """
    )
    conn.close()

    repository = SqliteTrustRepository(db_path)
    repository.initialize()
    assert repository.get_latest_report() is None
    assert repository.list_scan_runs() == []
    assert repository.get_latest_speed_test() is None

    with repository._connect() as check:  # noqa: SLF001 - schema assertion for migration test
        columns = {row["name"] for row in check.execute("PRAGMA table_info(scan_runs)")}
    assert {"authorized_count", "suspicious_count", "network_json", "report_json"} <= columns


def test_legacy_report_is_rebuilt_from_observations(tmp_path: Path) -> None:
    repository = SqliteTrustRepository(tmp_path / "legacy-report.db")
    repository.initialize()
    repository.record_scan(_build_report())
    with repository._connect() as conn:  # noqa: SLF001 - simulate pre-0.2 row
        conn.execute(
            "UPDATE scan_runs SET report_json = NULL WHERE scan_id = ?",
            ("scan-test-001",),
        )
    rebuilt = repository.get_report("scan-test-001")
    assert rebuilt is not None
    assert rebuilt.total_devices == 3
    assert len(rebuilt.devices) == 3
    assert rebuilt.network.interface_name == "Historico"


def test_router_clients_merge_without_inventing_names(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr("scanwifi.web.app.get_wifi_status", _fake_wifi)
    db_path = tmp_path / "router-merge.db"
    repository = SqliteTrustRepository(db_path)
    repository.initialize()
    repository.record_scan(_build_report())
    app = create_app(db_path=db_path, static_dir=tmp_path / "no-static")
    app.state.router_manager.import_clients(
        [
            RouterClient(
                mac="AA:BB:CC:DD:EE:77",
                ip="192.168.1.77",
                hostname="TV Sala",
                active=True,
                interface_type="802.11",
                band="5GHz",
                rssi=-58,
                source="tr064",
            ),
            RouterClient(
                mac="AA:BB:CC:DD:EE:78",
                ip="192.168.1.78",
                hostname="",
                active=False,
                interface_type="Ethernet",
                source="tr064",
            ),
        ]
    )
    with TestClient(app) as client:
        latest = client.get("/api/scans/latest")
        assert latest.status_code == 200
        devices = {device["ip"]: device for device in latest.json()["devices"]}
        assert "192.168.1.77" in devices
        assert devices["192.168.1.77"]["display_name"] == "TV Sala"
        assert devices["192.168.1.77"]["name_source"] == "router"
        assert devices["192.168.1.77"]["router_rssi"] == -58
        assert devices["192.168.1.78"]["display_name"] is None
        assert "Dispositivo" not in (devices["192.168.1.78"]["display_name"] or "")


async def test_presence_session_detects_disappearance() -> None:
    device = DeviceProfile(
        ip="192.168.1.77",
        mac="AA:BB:CC:DD:EE:77",
        display_name="TV Sala",
        category=DeviceCategory.TV,
        os_family=OSFamily.EMBEDDED,
    )
    online = True

    async def probe(ip: str) -> bool:
        del ip
        return online

    session = PresenceSession(
        [device],
        interval_seconds=0.01,
        duration_seconds=2,
        probe=probe,
        reliability="test",
    )
    session.start()
    await asyncio.sleep(0.05)
    first = session.snapshot()
    assert first.devices[0].online is True
    online = False
    await asyncio.sleep(0.05)
    second = session.snapshot()
    assert second.devices[0].online is False
    assert second.devices[0].disappeared_at is not None
    assert second.devices[0].events
    await session.stop()


def test_clean_legacy_generated_names_preserves_manual_names(tmp_path: Path) -> None:
    repository = SqliteTrustRepository(tmp_path / "legacy-names.db")
    repository.initialize()
    report = _build_report()
    phone = report.devices[2]
    phone.alias = "Dispositivo 192.168.1.25"
    phone.display_name = "Dispositivo 192.168.1.25"
    repository.record_scan(report)
    repository.upsert(
        TrustRecord(
            mac="A4:83:E7:44:55:66",
            alias="Dispositivo 192.168.1.25",
            trusted=True,
        )
    )
    repository.set_device_alias("A4:83:E7:44:55:66", "iPhone de Joshua")
    cleaned = repository.clean_legacy_generated_names()
    assert cleaned > 0
    restored = repository.get_report("scan-test-001")
    assert restored is not None
    restored_phone = next(device for device in restored.devices if device.ip == "192.168.1.25")
    assert restored_phone.display_name == "iPhone de Joshua"
    assert restored_phone.name_source == "manual"
    record = repository.get_by_mac("A4:83:E7:44:55:66")
    assert record is not None
    assert record.alias == "iPhone de Joshua"
