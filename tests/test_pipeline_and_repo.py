"""Integration tests for SQLite trust repository, pipeline reconciliation, and exporters."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from pathlib import Path

from scanwifi.config import ScanConfig
from scanwifi.domain.models import (
    DeviceCategory,
    DeviceProfile,
    HostCandidate,
    NetworkContext,
    OSFamily,
    ScanReport,
    Signal,
    SignalType,
    SortField,
    TrustRecord,
    TrustStatus,
)
from scanwifi.engine.pipeline import ScanOrchestrator, sort_devices
from scanwifi.output.exporters import CsvExporter, JsonExporter, MarkdownExporter
from scanwifi.storage.sqlite_repo import SqliteTrustRepository


class _FakeDiscovery:
    name = "fake_discovery"

    async def discover(self, context: NetworkContext, config: ScanConfig) -> list[HostCandidate]:
        del context, config
        return [
            HostCandidate(ip="192.168.1.1", mac="10:FE:ED:11:22:33", is_gateway=True),
            HostCandidate(ip="192.168.1.10", mac="00:14:22:01:02:03", is_local_host=True),
            HostCandidate(ip="192.168.1.25", mac="A4:83:E7:44:55:66"),
            HostCandidate(ip="192.168.1.99", mac="DE:AD:BE:EF:00:01"),
        ]


class _FakeCollector:
    name = "fake_collector"

    async def collect(
        self,
        hosts: list[HostCandidate],
        context: NetworkContext,
        config: ScanConfig,
    ) -> list[Signal]:
        del hosts, context, config
        return [
            Signal(ip="192.168.1.25", source=SignalType.OUI, key="vendor", value="Apple"),
            Signal(
                ip="192.168.1.25",
                source=SignalType.MDNS,
                key="apple_model_code",
                value="iPhone15,2",
            ),
            Signal(ip="192.168.1.99", source=SignalType.PORT_BANNER, key="open_port", value="22"),
        ]


def test_repository_crud_and_reconciliation(tmp_path: Path, monkeypatch) -> None:
    fake_ctx = NetworkContext(
        interface_name="Wi-Fi",
        local_ip="192.168.1.10",
        local_mac="00:14:22:01:02:03",
        subnet_cidr="192.168.1.0/24",
        gateway_ip="192.168.1.1",
    )
    monkeypatch.setattr(
        "scanwifi.engine.pipeline.detect_network_context",
        lambda subnet_override=None, interface_override=None: fake_ctx,
    )

    db_file = tmp_path / "test.db"
    repo = SqliteTrustRepository(db_file)
    repo.initialize()

    # First scan with empty baseline -> unknown non-gateway hosts are UNVERIFIED
    empty_repo = SqliteTrustRepository(tmp_path / "empty.db")
    empty_orch = ScanOrchestrator(
        repository=empty_repo,
        discovery=_FakeDiscovery(),
        collectors=[_FakeCollector()],
    )
    first_report = asyncio.run(
        empty_orch.run_scan(ScanConfig(db_path=tmp_path / "empty.db"), sort_by=SortField.STATUS)
    )
    assert first_report.intruder_count == 0
    assert any(d.trust_status == TrustStatus.UNVERIFIED for d in first_report.devices)

    repo.upsert(
        TrustRecord(
            mac="A4:83:E7:44:55:66",
            alias="iPhone Personal",
            owner="Joshua",
            expected_category=DeviceCategory.PHONE,
            expected_os=OSFamily.IOS,
            trusted=True,
        )
    )
    assert repo.get_by_mac("a4-83-e7-44-55-66") is not None
    assert len(repo.list_all()) == 1
    repo.set_device_alias("A4:83:E7:44:55:66", "iPhone de Joshua")
    assert repo.get_device_alias("A4:83:E7:44:55:66") == "iPhone de Joshua"

    orchestrator = ScanOrchestrator(
        repository=repo,
        discovery=_FakeDiscovery(),
        collectors=[_FakeCollector()],
    )
    config = ScanConfig(db_path=db_file)

    report = asyncio.run(orchestrator.run_scan(config, sort_by=SortField.STATUS))
    assert report.total_devices == 4
    assert report.intruder_count == 0
    assert report.unrecognized_count == 1
    assert report.authorized_count == 2  # local host + iPhone de Joshua

    # Unrecognized devices are listed first under SortField.STATUS, but are not called intruders.
    assert report.devices[0].ip == "192.168.1.99"
    assert report.devices[0].trust_status == TrustStatus.UNRECOGNIZED
    assert report.devices[0].name_diagnostics

    # Verify observation lookup by IP and MAC
    last_dev = repo.get_last_device("192.168.1.25")
    assert last_dev is not None
    assert last_dev.alias == "iPhone de Joshua"
    assert last_dev.display_name == "iPhone de Joshua"
    assert last_dev.name_source == "manual"

    # Verify exporters
    json_path = JsonExporter().export(report, tmp_path / "out.json")
    csv_path = CsvExporter().export(report, tmp_path / "out.csv")
    md_path = MarkdownExporter().export(report, tmp_path / "out.md")
    assert json_path.exists() and "192.168.1.99" in json_path.read_text(encoding="utf-8")
    assert csv_path.exists() and "NO RECONOCIDO" in csv_path.read_text(encoding="utf-8")
    assert md_path.exists() and "| NO RECONOCIDO |" in md_path.read_text(encoding="utf-8")

    assert repo.remove("A4:83:E7:44:55:66") is True
    assert repo.remove("A4:83:E7:44:55:66") is False


def test_explicit_block_is_the_only_automatic_intruder_state(tmp_path: Path) -> None:
    repository = SqliteTrustRepository(tmp_path / "blocked.db")
    repository.initialize()
    repository.upsert(
        TrustRecord(
            mac="DE:AD:BE:EF:00:01",
            alias="Equipo bloqueado",
            trusted=False,
        )
    )
    profile = DeviceProfile(ip="192.168.1.99", mac="DE:AD:BE:EF:00:01")
    from scanwifi.engine.pipeline import reconcile_profile_trust

    reconcile_profile_trust(
        profile,
        repository,
        ScanConfig(db_path=tmp_path / "blocked.db"),
        has_baseline=True,
    )
    assert profile.trust_status == TrustStatus.INTRUDER
    assert "explicitamente" in (profile.trust_note or "").lower()


def test_identity_links_multiple_macs_and_propagates_alias(tmp_path: Path) -> None:
    repository = SqliteTrustRepository(tmp_path / "identities.db")
    repository.initialize()
    repository.upsert(
        TrustRecord(
            mac="AA:BB:CC:DD:EE:01",
            alias="iPhone de Joshua",
            owner="Joshua",
            expected_category=DeviceCategory.PHONE,
            expected_os=OSFamily.MOBILE,
            trusted=True,
        )
    )
    repository.set_device_alias("AA:BB:CC:DD:EE:01", "iPhone de Joshua")
    identity_id = repository.ensure_identity("AA:BB:CC:DD:EE:01", label="iPhone de Joshua")
    repository.upsert(
        TrustRecord(
            mac="AA:BB:CC:DD:EE:02",
            alias="iPhone de Joshua",
            owner="Joshua",
            expected_category=DeviceCategory.PHONE,
            expected_os=OSFamily.MOBILE,
            trusted=True,
            identity_id=identity_id,
        )
    )
    assert repository.get_identity_macs("AA:BB:CC:DD:EE:02") == [
        "AA:BB:CC:DD:EE:01",
        "AA:BB:CC:DD:EE:02",
    ]
    groups = repository.list_identities()
    assert len(groups) == 1
    assert groups[0].identity_id == identity_id
    assert groups[0].macs == ["AA:BB:CC:DD:EE:01", "AA:BB:CC:DD:EE:02"]

    repository.set_device_alias("AA:BB:CC:DD:EE:02", "iPhone Personal")
    assert repository.get_device_alias("AA:BB:CC:DD:EE:01") == "iPhone Personal"
    assert repository.get_device_alias("AA:BB:CC:DD:EE:02") == "iPhone Personal"
    assert repository.get_by_mac("AA:BB:CC:DD:EE:01").alias == "iPhone Personal"

    repository.set_identity_trust(identity_id, False)
    assert repository.get_by_mac("AA:BB:CC:DD:EE:01").trusted is False
    assert repository.get_by_mac("AA:BB:CC:DD:EE:02").trusted is False


def test_sort_devices_by_os_and_type() -> None:
    d1 = DeviceProfile(
        ip="192.168.1.20", os_family=OSFamily.WINDOWS, category=DeviceCategory.PC_LAPTOP
    )
    d2 = DeviceProfile(ip="192.168.1.10", os_family=OSFamily.ANDROID, category=DeviceCategory.PHONE)
    d3 = DeviceProfile(ip="192.168.1.30", os_family=OSFamily.IOS, category=DeviceCategory.TV_BOX)

    by_os = sort_devices([d1, d2, d3], SortField.OS)
    assert [d.os_family for d in by_os] == [OSFamily.ANDROID, OSFamily.WINDOWS, OSFamily.IOS]

    by_type = sort_devices([d1, d2, d3], SortField.TYPE)
    assert [d.category for d in by_type] == [
        DeviceCategory.PC_LAPTOP,
        DeviceCategory.TV_BOX,
        DeviceCategory.PHONE,
    ]


def test_scan_report_model_roundtrip() -> None:
    now = datetime.now(UTC)
    report = ScanReport(
        scan_id="abc123",
        started_at=now,
        completed_at=now,
        duration_seconds=1.5,
        network=NetworkContext(
            interface_name="Ethernet",
            local_ip="10.0.0.5",
            subnet_cidr="10.0.0.0/24",
        ),
        total_devices=0,
        authorized_count=0,
        intruder_count=0,
        suspicious_count=0,
        devices=[],
    )
    assert report.scan_id == "abc123"
