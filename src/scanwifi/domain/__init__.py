"""Domain models and extensibility contracts for ScanWiFi."""

from scanwifi.domain.interfaces import (
    DiscoveryProvider,
    ReportExporter,
    SignalCollector,
    TrustRepository,
)
from scanwifi.domain.models import (
    ConfidenceLevel,
    DeviceCategory,
    DeviceProfile,
    EvidenceItem,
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

__all__ = [
    "ConfidenceLevel",
    "DeviceCategory",
    "DeviceProfile",
    "DiscoveryProvider",
    "EvidenceItem",
    "HostCandidate",
    "NetworkContext",
    "OSFamily",
    "ReportExporter",
    "ScanReport",
    "Signal",
    "SignalCollector",
    "SignalType",
    "SortField",
    "TrustRecord",
    "TrustRepository",
    "TrustStatus",
]
