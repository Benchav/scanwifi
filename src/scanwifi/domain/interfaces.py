"""Protocol interfaces enabling scalable plugin-like extension."""

from __future__ import annotations

from pathlib import Path
from typing import Protocol

from scanwifi.config import ScanConfig
from scanwifi.domain.models import (
    DeviceProfile,
    HostCandidate,
    NetworkContext,
    ScanReport,
    Signal,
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

    def record_scan(self, report: ScanReport) -> None:
        """Persist scan summary and per-device observation history."""
        ...

    def get_last_device(self, identifier: str) -> DeviceProfile | None:
        """Retrieve the latest observed profile by IP or MAC."""
        ...


class ReportExporter(Protocol):
    """Contract for exporting scan reports into external formats."""

    format_name: str

    def export(self, report: ScanReport, output_path: Path) -> Path:
        """Serialize the report to output_path and return the written path."""
        ...
