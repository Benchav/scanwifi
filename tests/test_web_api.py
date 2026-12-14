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
    Signal,
    SignalType,
    SpeedTestResult,
    TrustRecord,
    TrustStatus,
)
from scanwifi.router import (
    RouterClient,
    RouterInfo,
    RouterManager,
    RouterWifiNetwork,
)
from scanwifi.storage.sqlite_repo import SqliteTrustRepository
from scanwifi.web.app import create_app
from scanwifi.web.presence import PresenceSession
from scanwifi.web.schemas import WifiStatus
from scanwifi.web.wifi import WifiSecret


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
        known_columns = {
            row["name"] for row in check.execute("PRAGMA table_info(known_devices)")
        }
        identity_table = check.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'device_identities'"
        ).fetchone()
    assert {
        "authorized_count",
        "suspicious_count",
        "unrecognized_count",
        "network_json",
        "report_json",
    } <= columns
    assert "identity_id" in known_columns
    assert identity_table is not None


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


def test_unrecognized_phone_can_be_linked_to_existing_identity(
    tmp_path: Path,
    monkeypatch,
) -> None:
    monkeypatch.setattr("scanwifi.web.app.get_wifi_status", _fake_wifi)
    db_path = tmp_path / "identity-api.db"
    repository = SqliteTrustRepository(db_path)
    repository.initialize()
    report = _build_report()
    report.devices.append(
        DeviceProfile(
            ip="192.168.1.77",
            mac="36:F3:B3:B3:B9:D9",
            mac_randomized=True,
            category=DeviceCategory.PHONE,
            os_family=OSFamily.IOS,
            trust_status=TrustStatus.UNVERIFIED,
        )
    )
    repository.record_scan(report)
    repository.upsert(
        TrustRecord(
            mac="A4:83:E7:44:55:66",
            alias="iPhone de Joshua",
            expected_category=DeviceCategory.PHONE,
            expected_os=OSFamily.IOS,
            trusted=True,
        )
    )
    repository.set_device_alias("A4:83:E7:44:55:66", "iPhone de Joshua")

    app = create_app(db_path=db_path, static_dir=tmp_path / "no-static")
    with TestClient(app) as client:
        latest = client.get("/api/scans/latest")
        assert latest.status_code == 200
        initial = latest.json()
        new_phone = next(
            item for item in initial["devices"] if item["ip"] == "192.168.1.77"
        )
        assert new_phone["trust_status"] == "NO RECONOCIDO"
        assert initial["unrecognized_count"] == 1
        assert initial["intruder_count"] == 0
        assert any(
            item["protocol"] == "mdns" and item["status"] == "empty"
            for item in new_phone["name_diagnostics"]
        )

        identities = client.get("/api/identities")
        assert identities.status_code == 200
        assert any(
            "A4:83:E7:44:55:66" in identity["macs"] for identity in identities.json()
        )

        linked = client.post(
            "/api/devices/36:F3:B3:B3:B9:D9/trust",
            json={"trusted": True, "link_to_mac": "A4:83:E7:44:55:66"},
        )
        assert linked.status_code == 200
        assert linked.json()["message"] == "Dispositivo vinculado y autorizado"
        linked_report = linked.json()["report"]
        linked_phone = next(
            item for item in linked_report["devices"] if item["ip"] == "192.168.1.77"
        )
        assert linked_phone["trust_status"] == "AUTORIZADO"
        assert linked_phone["alias"] == "iPhone de Joshua"
        assert linked_phone["display_name"] == "iPhone de Joshua"
        assert linked_phone["name_source"] == "manual"
        assert linked_phone["identity_id"]
        assert set(linked_phone["linked_macs"]) == {
            "36:F3:B3:B3:B9:D9",
            "A4:83:E7:44:55:66",
        }

        renamed = client.put(
            "/api/devices/A4:83:E7:44:55:66/alias",
            json={"alias": "iPhone Personal"},
        )
        assert renamed.status_code == 200
        renamed_phone = next(
            item
            for item in renamed.json()["report"]["devices"]
            if item["ip"] == "192.168.1.77"
        )
        assert renamed_phone["display_name"] == "iPhone Personal"
        assert repository.get_device_alias("36:F3:B3:B3:B9:D9") == "iPhone Personal"

        blocked = client.post("/api/devices/36:F3:B3:B3:B9:D9/block")
        assert blocked.status_code == 200
        blocked_devices = {
            item["mac"]: item for item in blocked.json()["report"]["devices"]
        }
        assert blocked_devices["36:F3:B3:B3:B9:D9"]["trust_status"] == "INTRUSO"
        assert blocked_devices["A4:83:E7:44:55:66"]["trust_status"] == "INTRUSO"


def test_resolve_name_endpoint_persists_evidence_and_diagnostics(
    tmp_path: Path,
    monkeypatch,
) -> None:
    monkeypatch.setattr("scanwifi.web.app.get_wifi_status", _fake_wifi)
    db_path = tmp_path / "resolve-name.db"
    repository = SqliteTrustRepository(db_path)
    repository.initialize()
    repository.record_scan(_build_report())

    async def fake_probe(host, context, config):
        del context, config
        return (
            [
                Signal(
                    ip=host.ip,
                    source=SignalType.MDNS,
                    key="friendly_name",
                    value="Telefono de Ana",
                )
            ],
            {"snmp": "timeout simulado"},
        )

    monkeypatch.setattr("scanwifi.web.app.probe_device_names", fake_probe)
    app = create_app(db_path=db_path, static_dir=tmp_path / "no-static")
    with TestClient(app) as client:
        resolved = client.post("/api/devices/A4:83:E7:44:55:66/resolve-name")
        assert resolved.status_code == 200
        payload = resolved.json()
        assert "Telefono de Ana" in payload["message"]
        device = next(
            item for item in payload["report"]["devices"] if item["ip"] == "192.168.1.25"
        )
        assert device["display_name"] == "Telefono de Ana"
        assert device["name_source"] == "mdns"
        assert device["name_confidence"] == "Alta"
        diagnostics = {item["protocol"]: item for item in device["name_diagnostics"]}
        assert diagnostics["mdns"]["status"] == "found"
        assert diagnostics["mdns"]["value"] == "Telefono de Ana"
        assert diagnostics["snmp"]["status"] == "error"
        assert "timeout simulado" in diagnostics["snmp"]["detail"]

        latest = client.get("/api/scans/latest")
        assert latest.status_code == 200
        persisted = next(
            item for item in latest.json()["devices"] if item["ip"] == "192.168.1.25"
        )
        assert persisted["display_name"] == "Telefono de Ana"
        assert persisted["name_source"] == "mdns"


def test_wifi_credentials_endpoint_returns_qr_without_cache(
    tmp_path: Path,
    monkeypatch,
) -> None:
    monkeypatch.setattr("scanwifi.web.app.get_wifi_status", _fake_wifi)
    monkeypatch.setattr(
        "scanwifi.web.app.get_local_wifi_credentials",
        lambda force=True: WifiSecret(
            ssid="TestNet",
            password="Clave;Segura,1",
            security="WPA2-Personal",
            source="windows",
        ),
    )
    app = create_app(db_path=tmp_path / "wifi-credentials.db", static_dir=tmp_path / "no-static")
    with TestClient(app) as client:
        response = client.post("/api/wifi/credentials")
        assert response.status_code == 200
        assert "no-store" in response.headers["cache-control"]
        payload = response.json()
        assert payload["ssid"] == "TestNet"
        assert payload["password"] == "Clave;Segura,1"
        assert payload["security"] == "WPA2-Personal"
        assert payload["source"] == "windows"
        assert payload["qr_payload"] == r"WIFI:T:WPA;S:TestNet;P:Clave\;Segura\,1;H:false;;"
        assert payload["qr_svg_data_uri"].startswith("data:image/svg+xml")


def test_wifi_credentials_endpoint_falls_back_to_router(
    tmp_path: Path,
    monkeypatch,
) -> None:
    def fail_local(force: bool = True) -> WifiSecret:
        del force
        raise RuntimeError("No hay una conexión Wi-Fi activa en este equipo.")

    monkeypatch.setattr("scanwifi.web.app.get_local_wifi_credentials", fail_local)
    monkeypatch.setattr(
        "scanwifi.web.app.get_wifi_status",
        lambda include_nearby=True, force=False: WifiStatus(connected=False),
    )

    async def fake_networks(self: RouterManager) -> list[RouterWifiNetwork]:
        del self
        return [
            RouterWifiNetwork(
                ssid="RouterNet",
                password="RouterPass",
                security="WPA2-Personal",
                enabled=True,
            )
        ]

    monkeypatch.setattr(RouterManager, "get_wifi_networks", fake_networks)
    app = create_app(db_path=tmp_path / "wifi-router.db", static_dir=tmp_path / "no-static")
    with TestClient(app) as client:
        response = client.post("/api/wifi/credentials")
        assert response.status_code == 200
        payload = response.json()
        assert payload["ssid"] == "RouterNet"
        assert payload["password"] == "RouterPass"
        assert payload["source"] == "router"
        assert payload["qr_payload"] == "WIFI:T:WPA;S:RouterNet;P:RouterPass;H:false;;"


def test_router_block_and_unblock_updates_inventory_after_confirmation(
    tmp_path: Path,
    monkeypatch,
) -> None:
    monkeypatch.setattr("scanwifi.web.app.get_wifi_status", _fake_wifi)
    db_path = tmp_path / "router-block.db"
    repository = SqliteTrustRepository(db_path)
    repository.initialize()
    repository.record_scan(_build_report())
    app = create_app(db_path=db_path, static_dir=tmp_path / "no-static")
    manager: RouterManager = app.state.router_manager
    manager.info = RouterInfo(
        provider="hitron",
        base_url="http://192.168.1.1",
        model="CHITA3.1 (1B)",
        supports_client_list=True,
        supports_block=True,
        supports_unblock=True,
        supports_wifi_access_control=True,
    )
    target = "A4:83:E7:44:55:66"
    manager.clients = [
        RouterClient(
            mac=target,
            ip="192.168.1.25",
            hostname="iPhone",
            active=True,
            blocked=False,
            source="hitron",
        )
    ]

    async def fake_block(mac: str) -> bool:
        del mac
        manager.clients = [
            RouterClient(
                mac=target,
                ip="192.168.1.25",
                hostname="iPhone",
                active=True,
                blocked=True,
                block_method="wifi-acl",
                source="hitron",
            )
        ]
        return True

    async def fake_unblock(mac: str) -> bool:
        del mac
        manager.clients = [
            RouterClient(
                mac=target,
                ip="192.168.1.25",
                hostname="iPhone",
                active=True,
                blocked=False,
                source="hitron",
            )
        ]
        return True

    async def fake_refresh(gateway: str | None = None) -> RouterInfo | None:
        del gateway
        return manager.info

    monkeypatch.setattr(manager, "block_client", fake_block)
    monkeypatch.setattr(manager, "unblock_client", fake_unblock)
    monkeypatch.setattr(manager, "refresh", fake_refresh)
    with TestClient(app) as client:
        gateway_block = client.post(
            "/api/router/block",
            json={"mac": "AA:BB:CC:DD:EE:01"},
        )
        assert gateway_block.status_code == 400
        local_block = client.post(
            "/api/router/block",
            json={"mac": "AA:BB:CC:DD:EE:10"},
        )
        assert local_block.status_code == 400

        initial = client.get("/api/scans/latest").json()
        phone = next(item for item in initial["devices"] if item["mac"] == target)
        assert phone["router_blocked"] is False

        blocked = client.post("/api/router/block", json={"mac": target})
        assert blocked.status_code == 200
        assert "control de acceso Wi-Fi" in blocked.json()["message"]
        blocked_phone = next(
            item for item in blocked.json()["report"]["devices"] if item["mac"] == target
        )
        assert blocked_phone["trust_status"] == "INTRUSO"
        assert blocked_phone["router_blocked"] is True
        assert blocked_phone["router_block_method"] == "wifi-acl"
        record = repository.get_by_mac(target)
        assert record is not None
        assert record.trusted is False
        assert "Bloqueado en router" in (record.notes or "")

        unblocked = client.post("/api/router/unblock", json={"mac": target})
        assert unblocked.status_code == 200
        unblocked_phone = next(
            item for item in unblocked.json()["report"]["devices"] if item["mac"] == target
        )
        assert unblocked_phone["trust_status"] == "AUTORIZADO"
        assert unblocked_phone["router_blocked"] is False
        record = repository.get_by_mac(target)
        assert record is not None
        assert record.trusted is True
        assert "Desbloqueado en router" in (record.notes or "")

        async def failing_block(mac: str) -> bool:
            del mac
            manager._error = "El router rechazó la operación."  # noqa: SLF001
            return False

        monkeypatch.setattr(manager, "block_client", failing_block)
        failed = client.post("/api/router/block", json={"mac": target})
        assert failed.status_code == 502
        record = repository.get_by_mac(target)
        assert record is not None
        assert record.trusted is True

        assert manager.info is not None
        manager.info.supports_block = False
        unsupported = client.post("/api/router/block", json={"mac": target})
        assert unsupported.status_code == 409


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
