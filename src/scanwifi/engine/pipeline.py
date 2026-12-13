"""Orchestrates discovery, parallel signal collection, classification, and trust verification."""

from __future__ import annotations

import asyncio
import ipaddress
import uuid
from collections import defaultdict
from datetime import UTC, datetime

from scanwifi.collectors import (
    MdnsSignalCollector,
    NetbiosDnsCollector,
    OuiSignalCollector,
    PortBannerCollector,
    SsdpSignalCollector,
)
from scanwifi.config import ScanConfig
from scanwifi.discovery import HybridDiscoveryProvider, detect_network_context
from scanwifi.domain.interfaces import DiscoveryProvider, SignalCollector, TrustRepository
from scanwifi.domain.models import (
    DeviceCategory,
    DeviceProfile,
    OSFamily,
    ScanReport,
    Signal,
    SortField,
    TrustStatus,
)
from scanwifi.engine.classifier import DeviceClassifier

STATUS_ORDER = {
    TrustStatus.INTRUDER: 0,
    TrustStatus.SUSPICIOUS: 1,
    TrustStatus.AUTHORIZED: 2,
    TrustStatus.GATEWAY: 3,
}


def sort_devices(devices: list[DeviceProfile], sort_by: SortField) -> list[DeviceProfile]:
    """Return devices sorted deterministically according to the requested field."""
    if sort_by == SortField.STATUS:
        return sorted(
            devices,
            key=lambda d: (STATUS_ORDER.get(d.trust_status, 9), ipaddress.IPv4Address(d.ip)),
        )
    if sort_by == SortField.OS:
        return sorted(
            devices,
            key=lambda d: (d.os_family.value, d.category.value, ipaddress.IPv4Address(d.ip)),
        )
    if sort_by == SortField.TYPE:
        return sorted(
            devices,
            key=lambda d: (d.category.value, d.os_family.value, ipaddress.IPv4Address(d.ip)),
        )
    if sort_by == SortField.NAME:
        return sorted(
            devices,
            key=lambda d: (
                (d.alias or d.hostname or d.brand or "zzz").lower(),
                ipaddress.IPv4Address(d.ip),
            ),
        )
    return sorted(devices, key=lambda d: ipaddress.IPv4Address(d.ip))


class ScanOrchestrator:
    """High-level pipeline coordinating a complete network audit."""

    def __init__(
        self,
        repository: TrustRepository,
        discovery: DiscoveryProvider | None = None,
        collectors: list[SignalCollector] | None = None,
        classifier: DeviceClassifier | None = None,
    ) -> None:
        self.repository = repository
        self.discovery: DiscoveryProvider = discovery or HybridDiscoveryProvider()
        self.collectors: list[SignalCollector] = collectors or [
            OuiSignalCollector(),
            MdnsSignalCollector(),
            SsdpSignalCollector(),
            NetbiosDnsCollector(),
            PortBannerCollector(),
        ]
        self.classifier = classifier or DeviceClassifier()

    def _reconcile_trust(self, profile: DeviceProfile, config: ScanConfig) -> DeviceProfile:
        """Compare a classified DeviceProfile against the SQLite trust baseline."""
        if profile.is_local_host:
            profile.trust_status = TrustStatus.AUTHORIZED
            profile.trust_note = "Equipo local ejecutando el escaner"
            return profile

        if profile.mac:
            record = self.repository.get_by_mac(profile.mac)
            if record is not None:
                profile.alias = record.alias
                profile.owner = record.owner
                if not record.trusted:
                    profile.trust_status = TrustStatus.INTRUDER
                    profile.trust_note = "Marcado explicitamente como no autorizado"
                    return profile

                mismatch_reasons: list[str] = []
                if (
                    record.expected_os
                    and profile.os_family != OSFamily.UNKNOWN
                    and record.expected_os != profile.os_family
                ):
                    mismatch_reasons.append(
                        f"OS esperado {record.expected_os.value}, "
                        f"detectado {profile.os_family.value}"
                    )
                if (
                    record.expected_category
                    and profile.category != DeviceCategory.UNKNOWN
                    and record.expected_category != profile.category
                ):
                    mismatch_reasons.append(
                        f"Tipo esperado {record.expected_category.value}, "
                        f"detectado {profile.category.value}"
                    )
                if mismatch_reasons:
                    profile.trust_status = TrustStatus.SUSPICIOUS
                    profile.trust_note = "; ".join(mismatch_reasons)
                else:
                    profile.trust_status = TrustStatus.AUTHORIZED
                    profile.trust_note = "Dispositivo validado en inventario"
                return profile

        if (
            profile.mac_randomized
            and config.track_randomized_by_fingerprint
            and profile.fingerprint_id
        ):
            fp_record = self.repository.get_by_fingerprint(profile.fingerprint_id)
            if fp_record is not None:
                profile.alias = fp_record.alias
                profile.owner = fp_record.owner
                profile.trust_status = TrustStatus.SUSPICIOUS
                profile.trust_note = (
                    f"MAC aleatoria rotada; coincide con huella L7 de '{fp_record.alias}'"
                )
                return profile

        if profile.is_gateway:
            profile.trust_status = TrustStatus.GATEWAY
            profile.trust_note = "Puerta de enlace (ejecuta `scanwifi trust` para fijar MAC)"
            return profile

        profile.trust_status = TrustStatus.INTRUDER
        if profile.mac_randomized:
            profile.trust_note = "MAC aleatoria no registrada en inventario"
        elif not profile.mac:
            profile.trust_note = "Host sin MAC resuelta en tabla ARP"
        else:
            profile.trust_note = "MAC desconocida fuera de la lista autorizada"
        return profile

    async def run_scan(
        self,
        config: ScanConfig,
        sort_by: SortField = SortField.STATUS,
    ) -> ScanReport:
        """Execute discovery, parallel signal collection, classification, and persistence."""
        self.repository.initialize()
        started_at = datetime.now(UTC)
        context = detect_network_context(
            subnet_override=config.subnet,
            interface_override=config.interface,
        )

        hosts = await self.discovery.discover(context, config)
        signal_batches = await asyncio.gather(
            *(collector.collect(hosts, context, config) for collector in self.collectors)
        )

        signals_by_ip: dict[str, list[Signal]] = defaultdict(list)
        for batch in signal_batches:
            for sig in batch:
                signals_by_ip[sig.ip].append(sig)

        profiles: list[DeviceProfile] = []
        for host in hosts:
            profile = self.classifier.classify(host, signals_by_ip.get(host.ip, []))
            profile = self._reconcile_trust(profile, config)
            profiles.append(profile)

        sorted_profiles = sort_devices(profiles, sort_by)
        completed_at = datetime.now(UTC)
        duration = round((completed_at - started_at).total_seconds(), 2)

        report = ScanReport(
            scan_id=uuid.uuid4().hex[:12],
            started_at=started_at,
            completed_at=completed_at,
            duration_seconds=duration,
            network=context,
            total_devices=len(sorted_profiles),
            authorized_count=sum(
                1 for d in sorted_profiles if d.trust_status == TrustStatus.AUTHORIZED
            ),
            intruder_count=sum(
                1 for d in sorted_profiles if d.trust_status == TrustStatus.INTRUDER
            ),
            suspicious_count=sum(
                1 for d in sorted_profiles if d.trust_status == TrustStatus.SUSPICIOUS
            ),
            devices=sorted_profiles,
        )
        self.repository.record_scan(report)
        return report
