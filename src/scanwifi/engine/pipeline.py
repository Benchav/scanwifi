"""Orchestrates discovery, two-stage signal collection, classification, and reconciliation."""

from __future__ import annotations

import asyncio
import ipaddress
import uuid
from collections import defaultdict
from collections.abc import Callable
from datetime import UTC, datetime

from scanwifi.collectors import (
    MdnsSignalCollector,
    NetbiosDnsCollector,
    OuiSignalCollector,
    PortBannerCollector,
    SnmpSignalCollector,
    SsdpSignalCollector,
    WsDiscoveryCollector,
)
from scanwifi.config import ScanConfig
from scanwifi.discovery import HybridDiscoveryProvider, detect_network_context, read_arp_table
from scanwifi.discovery.active_sweep import _send_arp_windows_single
from scanwifi.domain.interfaces import DiscoveryProvider, SignalCollector, TrustRepository
from scanwifi.domain.models import (
    ConfidenceLevel,
    DeviceCategory,
    DeviceProfile,
    HostCandidate,
    OSFamily,
    ScanReport,
    Signal,
    SortField,
    TrustStatus,
)
from scanwifi.engine.classifier import DeviceClassifier
from scanwifi.engine.name_diagnostics import build_name_diagnostics
from scanwifi.engine.naming import add_manual_candidate, is_probable_generated_label

STATUS_ORDER = {
    TrustStatus.INTRUDER: 0,
    TrustStatus.SUSPICIOUS: 1,
    TrustStatus.UNRECOGNIZED: 2,
    TrustStatus.UNVERIFIED: 3,
    TrustStatus.AUTHORIZED: 4,
    TrustStatus.GATEWAY: 5,
}

ProgressCallback = Callable[[int, str], None]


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


def reconcile_profile_trust(
    profile: DeviceProfile,
    repository: TrustRepository,
    config: ScanConfig,
    has_baseline: bool,
) -> DeviceProfile:
    """Compare one classified profile against the persisted trust baseline."""
    if profile.is_local_host:
        profile.trust_status = TrustStatus.AUTHORIZED
        profile.trust_note = "Equipo local ejecutando el escaner"
        return profile

    if profile.mac:
        record = repository.get_by_mac(profile.mac)
        if record is not None:
            if (
                not profile.alias
                and record.alias
                and not is_probable_generated_label(record.alias)
            ):
                profile.alias = record.alias
            profile.owner = record.owner
            profile.identity_id = record.identity_id
            identity_macs = repository.get_identity_macs(profile.mac)
            profile.linked_macs = identity_macs if identity_macs else [profile.mac]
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
        fp_record = repository.get_by_fingerprint(profile.fingerprint_id)
        if fp_record is not None:
            profile.alias = fp_record.alias
            profile.owner = fp_record.owner
            profile.identity_id = fp_record.identity_id
            identity_macs = repository.get_identity_macs(fp_record.mac)
            if identity_macs:
                profile.linked_macs = identity_macs
            profile.trust_status = TrustStatus.SUSPICIOUS
            profile.trust_note = (
                "MAC aleatoria rotada; coincide con huella L7 de "
                f"'{fp_record.alias or fp_record.mac}'"
            )
            return profile

    if profile.is_gateway:
        profile.trust_status = TrustStatus.GATEWAY
        profile.trust_note = "Puerta de enlace del segmento"
        return profile

    if not has_baseline:
        profile.trust_status = TrustStatus.UNVERIFIED
        profile.trust_note = "Sin inventario base; autoriza dispositivos para crear la linea base"
        return profile

    profile.trust_status = TrustStatus.UNRECOGNIZED
    if profile.mac_randomized:
        profile.trust_note = (
            "MAC aleatoria nueva que no coincide con una identidad autorizada. "
            "Puede ser un equipo conocido que rotó su MAC privada; revísalo o vincúlalo."
        )
    elif not profile.mac:
        profile.trust_note = (
            "Host sin MAC resuelta en la tabla ARP; no se pudo verificar su identidad."
        )
    else:
        profile.trust_note = (
            "MAC desconocida fuera de la lista autorizada; no se pudo verificar su identidad."
        )
    return profile


def _enrich_observation_history(profile: DeviceProfile, repository: TrustRepository) -> None:
    """Attach first/last observation timestamps and a reliable new-device flag."""
    if not profile.mac:
        return
    now = datetime.now(UTC)
    first_seen = repository.get_first_seen(profile.mac)
    profile.first_seen = first_seen or now
    profile.last_seen = now
    profile.is_new = first_seen is None


def apply_manual_alias(profile: DeviceProfile, repository: TrustRepository) -> None:
    """Apply a user-assigned exact name, which always outranks protocol labels."""
    if not profile.mac:
        return
    alias = repository.get_device_alias(profile.mac)
    if not alias:
        return
    profile.alias = alias
    profile.display_name = alias
    profile.name_source = "manual"
    profile.name_confidence = ConfidenceLevel.HIGH
    profile.name_candidates = add_manual_candidate(profile.name_candidates, alias)


def recount_report(report: ScanReport) -> ScanReport:
    """Recompute summary counters after a trust status change."""
    report.total_devices = len(report.devices)
    report.authorized_count = sum(
        1 for d in report.devices if d.trust_status == TrustStatus.AUTHORIZED
    )
    report.intruder_count = sum(
        1 for d in report.devices if d.trust_status == TrustStatus.INTRUDER
    )
    report.suspicious_count = sum(
        1 for d in report.devices if d.trust_status == TrustStatus.SUSPICIOUS
    )
    report.unrecognized_count = sum(
        1 for d in report.devices if d.trust_status == TrustStatus.UNRECOGNIZED
    )
    return report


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
        self.custom_collectors = collectors
        self.classifier = classifier or DeviceClassifier()

    def _reconcile_trust(
        self,
        profile: DeviceProfile,
        config: ScanConfig,
        has_baseline: bool,
    ) -> DeviceProfile:
        """Backward-compatible wrapper around the public reconciliation helper."""
        return reconcile_profile_trust(profile, self.repository, config, has_baseline)

    async def run_scan(
        self,
        config: ScanConfig,
        sort_by: SortField = SortField.STATUS,
        progress: ProgressCallback | None = None,
    ) -> ScanReport:
        """Execute discovery, two-stage signal collection, classification, and persistence."""

        def notify(percent: int, message: str) -> None:
            if progress is not None:
                progress(percent, message)

        self.repository.initialize()
        has_baseline = len(self.repository.list_all()) > 0
        started_at = datetime.now(UTC)

        notify(4, "Detectando interfaz, subred y puerta de enlace")
        context = detect_network_context(
            subnet_override=config.subnet,
            interface_override=config.interface,
        )

        notify(10, f"Barriendo {context.subnet_cidr} en busca de hosts activos")
        hosts = await self.discovery.discover(context, config)
        hosts_by_ip: dict[str, HostCandidate] = {h.ip: h for h in hosts}
        signals_by_ip: dict[str, list[Signal]] = defaultdict(list)
        notify(28, f"{len(hosts)} hosts detectados; iniciando fingerprinting")

        if self.custom_collectors is not None:
            batches = await asyncio.gather(
                *(collector.collect(hosts, context, config) for collector in self.custom_collectors)
            )
            for batch in batches:
                for sig in batch:
                    signals_by_ip[sig.ip].append(sig)
            notify(68, "Senales personalizadas recolectadas")
        else:
            stage1: list[SignalCollector] = [
                MdnsSignalCollector(),
                SsdpSignalCollector(),
                WsDiscoveryCollector(),
            ]
            stage1_batches = await asyncio.gather(
                *(collector.collect(hosts, context, config) for collector in stage1)
            )
            extra_ips: set[str] = set()
            for batch in stage1_batches:
                for sig in batch:
                    signals_by_ip[sig.ip].append(sig)
                    if sig.ip not in hosts_by_ip:
                        extra_ips.add(sig.ip)

            if extra_ips:
                notify(42, f"{len(extra_ips)} hosts adicionales descubiertos por multicast")
                arp_cache = read_arp_table(context.subnet_cidr)
                for extra_ip in sorted(extra_ips, key=lambda x: ipaddress.IPv4Address(x)):
                    mac = arp_cache.get(extra_ip) or await asyncio.to_thread(
                        _send_arp_windows_single, extra_ip
                    )
                    hosts_by_ip[extra_ip] = HostCandidate(
                        ip=extra_ip,
                        mac=mac,
                        is_gateway=(extra_ip == context.gateway_ip),
                        is_local_host=(extra_ip == context.local_ip),
                        discovery_sources=["multicast_discovery"],
                    )

            all_hosts = sorted(
                hosts_by_ip.values(),
                key=lambda h: ipaddress.IPv4Address(h.ip),
            )

            notify(50, "Consultando puertos, banners, NetBIOS, SNMP y base OUI")
            stage2: list[SignalCollector] = [
                OuiSignalCollector(),
                NetbiosDnsCollector(),
                SnmpSignalCollector(),
                PortBannerCollector(),
            ]
            stage2_batches = await asyncio.gather(
                *(collector.collect(all_hosts, context, config) for collector in stage2)
            )
            for batch in stage2_batches:
                for sig in batch:
                    signals_by_ip[sig.ip].append(sig)
            notify(82, "Clasificando dispositivos y correlacionando evidencia")

        final_hosts = sorted(hosts_by_ip.values(), key=lambda h: ipaddress.IPv4Address(h.ip))
        skipped_protocols: set[str] = set()
        if not config.enable_mdns:
            skipped_protocols.add("mdns")
        if not config.enable_ssdp:
            skipped_protocols.update({"ssdp", "wsd"})
        if not config.enable_netbios:
            skipped_protocols.update({"netbios", "llmnr", "rdns"})
        if config.fast_mode:
            skipped_protocols.add("snmp")
        if not config.enable_port_probe:
            skipped_protocols.add("http")
        if not (config.use_nmap_if_available and config.deep_sweep):
            skipped_protocols.add("nmap")
        profiles: list[DeviceProfile] = []
        for host in final_hosts:
            profile = self.classifier.classify(host, signals_by_ip.get(host.ip, []))
            apply_manual_alias(profile, self.repository)
            _enrich_observation_history(profile, self.repository)
            profile = self._reconcile_trust(profile, config, has_baseline=has_baseline)
            profile.name_diagnostics = build_name_diagnostics(
                profile,
                router_has_data=False,
                skipped=skipped_protocols,
            )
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
            unrecognized_count=sum(
                1 for d in sorted_profiles if d.trust_status == TrustStatus.UNRECOGNIZED
            ),
            devices=sorted_profiles,
        )
        notify(94, "Guardando reporte e historial de observaciones")
        self.repository.record_scan(report)
        notify(100, "Escaneo completado")
        return report
