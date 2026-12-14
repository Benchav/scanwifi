"""Protocol-by-protocol name diagnostics and non-destructive name enrichment."""

from __future__ import annotations

from collections.abc import Iterable

from scanwifi.domain.models import (
    ConfidenceLevel,
    DeviceProfile,
    NameCandidate,
    NameDiagnostic,
    NameProbeStatus,
    Signal,
    SignalType,
)
from scanwifi.engine.naming import (
    clean_name,
    is_generic_name,
    is_probable_generated_label,
    rank_name_candidates,
    select_display_name,
)

PROTOCOL_ORDER: tuple[str, ...] = (
    "mdns",
    "ssdp",
    "wsd",
    "netbios",
    "llmnr",
    "rdns",
    "snmp",
    "http",
    "router",
    "nmap",
    "local",
)

HTTP_PORT_VALUES = frozenset({"80", "443", "8000", "8080", "8081", "8443", "8888", "9000", "9090"})

HIGH_CONFIDENCE_SOURCES = frozenset({"manual", "local", "mdns", "ssdp", "netbios", "llmnr", "snmp"})
MEDIUM_CONFIDENCE_SOURCES = frozenset({"rdns", "http", "router", "nmap"})


def confidence_for_name_source(source: str | None) -> ConfidenceLevel:
    """Map a name source to the same confidence scale used by the classifier."""
    if source in HIGH_CONFIDENCE_SOURCES:
        return ConfidenceLevel.HIGH
    if source in MEDIUM_CONFIDENCE_SOURCES:
        return ConfidenceLevel.MEDIUM
    return ConfidenceLevel.LOW


def _usable(value: str | None) -> str | None:
    cleaned = clean_name(value)
    if not cleaned:
        return None
    if is_generic_name(cleaned) or is_probable_generated_label(cleaned):
        return None
    return cleaned


def _signal_texts(profile: DeviceProfile, source: SignalType, keys: Iterable[str]) -> list[str]:
    wanted = set(keys)
    values: list[str] = []
    for signal in profile.raw_signals:
        if signal.source != source:
            continue
        if signal.key in wanted and signal.value.strip():
            values.append(signal.value.strip())
    return values


def _unique(values: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        cleaned = clean_name(value)
        if not cleaned:
            continue
        key = cleaned.casefold()
        if key in seen:
            continue
        seen.add(key)
        result.append(cleaned)
    return result


EMPTY_DETAILS = {
    "mdns": "Sin respuesta mDNS/Bonjour.",
    "ssdp": "Sin respuesta UPnP/SSDP.",
    "netbios": "Sin respuesta NetBIOS.",
    "llmnr": "Sin respuesta LLMNR.",
    "rdns": "Sin respuesta de DNS inverso.",
    "snmp": "Sin respuesta SNMP.",
    "http": "Sin título HTTP ni puerto web abierto.",
}


def _evaluate_names(protocol: str, names: list[str]) -> NameDiagnostic:
    cleaned = _unique(names)
    if not cleaned:
        return NameDiagnostic(
            protocol=protocol,
            status=NameProbeStatus.EMPTY,
            detail=EMPTY_DETAILS.get(protocol, "Sin respuesta de nombre."),
        )
    usable = next((value for value in cleaned if _usable(value)), None)
    if usable:
        return NameDiagnostic(
            protocol=protocol,
            status=NameProbeStatus.FOUND,
            value=usable,
            detail=f"Respondió: {usable}",
        )
    return NameDiagnostic(
        protocol=protocol,
        status=NameProbeStatus.GENERIC,
        value=cleaned[0],
        detail=f"Respondió '{cleaned[0]}' (genérico; descartado como nombre visible).",
    )


def _build_router_diagnostic(profile: DeviceProfile, router_has_data: bool) -> NameDiagnostic:
    hostname = (profile.router_hostname or "").strip()
    if hostname:
        cleaned = clean_name(hostname) or hostname
        usable = _usable(hostname)
        if usable:
            return NameDiagnostic(
                protocol="router",
                status=NameProbeStatus.FOUND,
                value=usable,
                detail=f"Hostname DHCP del router: {usable}",
            )
        return NameDiagnostic(
            protocol="router",
            status=NameProbeStatus.GENERIC,
            value=cleaned,
            detail=f"El router reportó '{cleaned}' (genérico; descartado como nombre visible).",
        )
    if router_has_data:
        return NameDiagnostic(
            protocol="router",
            status=NameProbeStatus.EMPTY,
            detail="El router no reportó hostname DHCP para este dispositivo.",
        )
    return NameDiagnostic(
        protocol="router",
        status=NameProbeStatus.SKIPPED,
        detail="Sin lista de clientes del router (no conectado o sin credenciales).",
    )


def _mdns_diagnostic(profile: DeviceProfile) -> NameDiagnostic:
    names = _signal_texts(profile, SignalType.MDNS, ("hostname", "friendly_name"))
    result = _evaluate_names("mdns", names)
    if result.status != NameProbeStatus.EMPTY:
        return result
    services = _unique(
        _signal_texts(profile, SignalType.MDNS, ("service",))
    )
    if services:
        shown = ", ".join(services[:4])
        return NameDiagnostic(
            protocol="mdns",
            status=NameProbeStatus.GENERIC,
            value=shown,
            detail=f"Respondió servicios mDNS ({shown}) sin nombre de equipo.",
        )
    return result


def _ssdp_diagnostic(profile: DeviceProfile) -> NameDiagnostic:
    names = _signal_texts(profile, SignalType.SSDP, ("friendly_name",))
    result = _evaluate_names("ssdp", names)
    if result.status != NameProbeStatus.EMPTY:
        return result
    model_values = _signal_texts(profile, SignalType.SSDP, ("model_name", "model_number"))
    if model_values:
        shown = model_values[0]
        return NameDiagnostic(
            protocol="ssdp",
            status=NameProbeStatus.GENERIC,
            value=shown,
            detail=f"Respondió UPnP sin nombre amigable (modelo: {shown}).",
        )
    return result


def _wsd_diagnostic(profile: DeviceProfile) -> NameDiagnostic:
    present = any(
        signal.source == SignalType.SSDP and signal.key.startswith("wsd_")
        for signal in profile.raw_signals
    )
    if present:
        return NameDiagnostic(
            protocol="wsd",
            status=NameProbeStatus.GENERIC,
            detail="Respondió WS-Discovery sin nombre de equipo.",
        )
    return NameDiagnostic(
        protocol="wsd",
        status=NameProbeStatus.EMPTY,
        detail="Sin respuesta WS-Discovery.",
    )


def _simple_diagnostic(
    profile: DeviceProfile,
    protocol: str,
    source: SignalType,
) -> NameDiagnostic:
    return _evaluate_names(protocol, _signal_texts(profile, source, ("hostname",)))


def _http_diagnostic(profile: DeviceProfile) -> NameDiagnostic:
    titles = [
        signal.value
        for signal in profile.raw_signals
        if signal.source == SignalType.PORT_BANNER and signal.key.startswith("http_title_")
    ]
    result = _evaluate_names("http", titles)
    if result.status != NameProbeStatus.EMPTY:
        return result
    ports = _signal_texts(profile, SignalType.PORT_BANNER, ("open_port",))
    web_ports = sorted({port for port in ports if port in HTTP_PORT_VALUES})
    banners = [
        signal.value
        for signal in profile.raw_signals
        if signal.source == SignalType.PORT_BANNER and signal.key.startswith("banner_")
    ]
    if web_ports or banners:
        detail = "Respondió un servicio web sin título HTTP utilizable."
        if web_ports:
            detail = f"Puerto web abierto ({', '.join(web_ports)}) sin título HTTP utilizable."
        if banners:
            detail = f"{detail[:-1]}; banner: {banners[0][:80]}."
        return NameDiagnostic(
            protocol="http",
            status=NameProbeStatus.GENERIC,
            detail=detail,
        )
    return result


def _candidate_diagnostic(profile: DeviceProfile, protocol: str) -> NameDiagnostic:
    names = [
        candidate.value
        for candidate in profile.name_candidates
        if candidate.source == protocol
    ]
    if not names:
        detail = (
            "Sin hostname Nmap en este escaneo."
            if protocol == "nmap"
            else "Sin nombre local disponible."
        )
        return NameDiagnostic(protocol=protocol, status=NameProbeStatus.SKIPPED, detail=detail)
    return _evaluate_names(protocol, names)


def _manual_diagnostic(profile: DeviceProfile) -> NameDiagnostic | None:
    has_manual = profile.name_source == "manual" or any(
        candidate.source == "manual" for candidate in profile.name_candidates
    )
    if not has_manual:
        return None
    value = clean_name(profile.display_name or profile.alias)
    if not value:
        return None
    return NameDiagnostic(
        protocol="manual",
        status=NameProbeStatus.FOUND,
        value=value,
        detail="Nombre asignado manualmente por el usuario.",
    )


def build_name_diagnostics(
    profile: DeviceProfile,
    router_has_data: bool = False,
    skipped: set[str] | None = None,
    errors: dict[str, str] | None = None,
) -> list[NameDiagnostic]:
    """Build a transparent per-protocol report of what was queried and returned."""
    skipped_set = skipped or set()
    errors = errors or {}
    diagnostics: list[NameDiagnostic] = []

    manual = _manual_diagnostic(profile)
    if manual is not None:
        diagnostics.append(manual)

    for protocol in PROTOCOL_ORDER:
        if protocol in skipped_set:
            diagnostics.append(
                NameDiagnostic(
                    protocol=protocol,
                    status=NameProbeStatus.SKIPPED,
                    detail="No consultado en este escaneo (modo o configuración).",
                )
            )
            continue
        if protocol in errors:
            diagnostics.append(
                NameDiagnostic(
                    protocol=protocol,
                    status=NameProbeStatus.ERROR,
                    detail=f"Error durante la consulta: {errors[protocol]}",
                )
            )
            continue
        if protocol == "mdns":
            diagnostics.append(_mdns_diagnostic(profile))
        elif protocol == "ssdp":
            diagnostics.append(_ssdp_diagnostic(profile))
        elif protocol == "wsd":
            diagnostics.append(_wsd_diagnostic(profile))
        elif protocol == "netbios":
            diagnostics.append(_simple_diagnostic(profile, "netbios", SignalType.NETBIOS))
        elif protocol == "llmnr":
            diagnostics.append(_simple_diagnostic(profile, "llmnr", SignalType.LLMNR))
        elif protocol == "rdns":
            diagnostics.append(_simple_diagnostic(profile, "rdns", SignalType.RDNS))
        elif protocol == "snmp":
            diagnostics.append(_simple_diagnostic(profile, "snmp", SignalType.SNMP))
        elif protocol == "http":
            diagnostics.append(_http_diagnostic(profile))
        elif protocol == "router":
            diagnostics.append(_build_router_diagnostic(profile, router_has_data))
        elif protocol == "nmap":
            diagnostics.append(_candidate_diagnostic(profile, "nmap"))
        elif protocol == "local":
            if profile.is_local_host:
                diagnostics.append(_candidate_diagnostic(profile, "local"))
            else:
                diagnostics.append(
                    NameDiagnostic(
                        protocol="local",
                        status=NameProbeStatus.SKIPPED,
                        detail="Solo aplica al equipo que ejecuta el escáner.",
                    )
                )
    return diagnostics


def replace_router_diagnostic(
    profile: DeviceProfile,
    router_has_data: bool,
) -> None:
    """Refresh only the router row, keeping the rest of the scan diagnostics intact."""
    if not profile.name_diagnostics:
        profile.name_diagnostics = build_name_diagnostics(profile, router_has_data=router_has_data)
        return
    router_row = _build_router_diagnostic(profile, router_has_data)
    updated: list[NameDiagnostic] = []
    replaced = False
    for item in profile.name_diagnostics:
        if item.protocol == "router":
            updated.append(router_row)
            replaced = True
        else:
            updated.append(item)
    if not replaced:
        updated.append(router_row)
    profile.name_diagnostics = updated


def name_candidates_from_signals(signals: Iterable[Signal]) -> list[NameCandidate]:
    """Convert raw signals into name candidates without inventing values."""
    mapping: list[tuple[SignalType, tuple[str, ...], str, int]] = [
        (SignalType.MDNS, ("friendly_name",), "mdns", 98),
        (SignalType.MDNS, ("hostname",), "mdns", 86),
        (SignalType.SSDP, ("friendly_name",), "ssdp", 94),
        (SignalType.NETBIOS, ("hostname",), "netbios", 90),
        (SignalType.LLMNR, ("hostname",), "llmnr", 88),
        (SignalType.SNMP, ("hostname",), "snmp", 92),
        (SignalType.RDNS, ("hostname",), "rdns", 60),
    ]
    candidates: list[NameCandidate] = []
    seen: set[tuple[str, str]] = set()

    def add(value: str, source: str, weight: int) -> None:
        cleaned = clean_name(value)
        if not cleaned:
            return
        key = (source, cleaned.casefold())
        if key in seen:
            return
        seen.add(key)
        candidates.append(NameCandidate(value=cleaned, source=source, weight=weight))

    for signal in signals:
        for source_type, keys, source_label, weight in mapping:
            if signal.source == source_type and signal.key in keys:
                add(signal.value, source_label, weight)
        if signal.source == SignalType.PORT_BANNER and signal.key.startswith("http_title_"):
            add(signal.value, "http", 72)
    return candidates


def merge_signals(existing: list[Signal], incoming: Iterable[Signal]) -> list[Signal]:
    """Append only new signals while preserving the original evidence order."""
    seen = {
        (signal.source, signal.key, signal.value, signal.ip)
        for signal in existing
    }
    merged = list(existing)
    for signal in incoming:
        key = (signal.source, signal.key, signal.value, signal.ip)
        if key in seen:
            continue
        seen.add(key)
        merged.append(signal)
    return merged


def apply_name_signals(profile: DeviceProfile, signals: list[Signal]) -> bool:
    """Merge live probe signals and update the visible name if stronger evidence exists."""
    if not signals:
        return False
    before_raw = len(profile.raw_signals)
    profile.raw_signals = merge_signals(profile.raw_signals, signals)
    new_candidates = name_candidates_from_signals(signals)
    existing_keys = {
        (candidate.source, candidate.value.casefold())
        for candidate in profile.name_candidates
    }
    combined = list(profile.name_candidates)
    for candidate in new_candidates:
        key = (candidate.source, candidate.value.casefold())
        if key not in existing_keys:
            existing_keys.add(key)
            combined.append(candidate)
    ranked = rank_name_candidates(combined)
    profile.name_candidates = ranked

    previous_display = profile.display_name
    previous_source = profile.name_source
    if profile.name_source != "manual":
        display_name, name_source, _ = select_display_name(ranked)
        if display_name and name_source:
            profile.display_name = display_name
            profile.name_source = name_source
            profile.name_confidence = confidence_for_name_source(name_source)
    if not profile.hostname:
        for candidate in ranked:
            if candidate.source in {"mdns", "ssdp", "netbios", "llmnr", "rdns", "snmp", "nmap"}:
                usable = _usable(candidate.value)
                if usable:
                    profile.hostname = usable
                    break
    return (
        len(profile.raw_signals) != before_raw
        or previous_display != profile.display_name
        or previous_source != profile.name_source
    )
