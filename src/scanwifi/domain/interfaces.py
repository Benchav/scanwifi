"""Protocol interfaces enabling scalable plugin-like extension."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Protocol

from scanwifi.config import ScanConfig
from scanwifi.domain.models import (
    DeviceProfile,
    HostCandidate,
    NetworkContext,
    ScanReport,
    ScanRunSummary,
    Signal,
    SpeedTestResult,
    TrustRecord,
)


class DiscoveryProvider(Protocol):
    """Contract for Layer 2/3 host discovery modules."""

    name: str

    async def discover(
        self,
        context: NetworkContext,
        config: ScanConfig,
    ) -> list[HostCandidate]:
        """Discover active hosts on the target network."""
        ...


class SignalCollector(Protocol):
    """Contract for protocol-specific fingerprinting signal collectors."""

    name: str

    async def collect(
        self,
        hosts: list[HostCandidate],
        context: NetworkContext,
        config: ScanConfig,
    ) -> list[Signal]:
        """Collect fingerprinting signals for discovered hosts."""
        ...


class TrustRepository(Protocol):
    """Persistence contract for authorized devices and scan history."""

    def initialize(self) -> None:
        """Create schema/tables if absent."""
        ...

    def get_by_mac(self, mac: str) -> TrustRecord | None:
        """Fetch a trust record by normalized MAC address."""
        ...

    def get_by_fingerprint(self, fingerprint_id: str) -> TrustRecord | None:
        """Fetch a trust record by secondary L7 fingerprint."""
        ...

    def list_all(self) -> list[TrustRecord]:
        """Return all persisted device records."""
        ...

    def upsert(self, record: TrustRecord) -> None:
        """Insert or update a trust record."""
        ...

    def remove(self, mac: str) -> bool:
        """Delete a trust record by MAC address."""
        ...

    def set_device_alias(self, mac: str, alias: str, source: str = "manual") -> str:
        """Persist a custom name independently from the trust baseline."""
        ...

    def get_device_alias(self, mac: str) -> str | None:
        """Return the custom name assigned to a MAC address."""
        ...

    def get_identity_macs(self, mac: str) -> list[str]:
        """Return all MACs linked to the same identity as this MAC."""
        ...

    def record_scan(self, report: ScanReport) -> None:
        """Persist scan summary and per-device observation history."""
        ...

    def get_last_device(self, identifier: str) -> DeviceProfile | None:
        """Retrieve the latest observed profile by IP or MAC."""
        ...

    def get_first_seen(self, mac: str) -> datetime | None:
        """Return the first time a MAC was observed, including baseline records."""
        ...

    def get_last_seen(self, mac: str) -> datetime | None:
        """Return the most recent time a MAC was observed."""
        ...

    def list_scan_runs(self, limit: int = 50) -> list[ScanRunSummary]:
        """Return recent scan run summaries, newest first."""
        ...

    def get_report(self, scan_id: str) -> ScanReport | None:
        """Return a persisted scan report by scan id."""
        ...

    def get_latest_report(self) -> ScanReport | None:
        """Return the most recently persisted scan report."""
        ...

    def save_speed_test(self, result: SpeedTestResult) -> SpeedTestResult:
        """Persist and return a completed speed test result."""
        ...

    def list_speed_tests(self, limit: int = 50) -> list[SpeedTestResult]:
        """Return recent speed test results, newest first."""
        ...

    def get_latest_speed_test(self) -> SpeedTestResult | None:
        """Return the most recent speed test result."""
        ...


class ReportExporter(Protocol):
    """Contract for exporting scan reports into external formats."""

    format_name: str

    def export(self, report: ScanReport, output_path: Path) -> Path:
        """Serialize the report to output_path and return the written path."""
        ...
