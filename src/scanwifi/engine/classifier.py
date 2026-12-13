"""Evidence-weighted device classification and fingerprinting engine."""

from __future__ import annotations

import hashlib
from collections import defaultdict

from scanwifi.discovery.arp_table import is_randomized_mac
from scanwifi.domain.models import (
    ConfidenceLevel,
    DeviceCategory,
    DeviceProfile,
    EvidenceItem,
    HostCandidate,
    OSFamily,
    Signal,
    SignalType,
)
from scanwifi.engine.rules import (
    KEYWORD_RULES,
    PORT_SIGNATURES,
    VENDOR_PRIORS,
    resolve_apple_model,
)


class DeviceClassifier:
    """Fuses multi-protocol signals into an auditable DeviceProfile."""

    def classify(self, host: HostCandidate, signals: list[Signal]) -> DeviceProfile:
        """Score OS, category, brand, model, and confidence from all collected signals."""
        os_scores: dict[OSFamily, int] = defaultdict(int)
        cat_scores: dict[DeviceCategory, int] = defaultdict(int)
        evidence: list[EvidenceItem] = []

        brand: str | None = None
        model: str | None = None
        hostname: str | None = None
        open_ports: set[int] = set()
        services: set[str] = set()
        udn_hint: str | None = None
        mac_randomized = is_randomized_mac(host.mac)

        def add_os(family: OSFamily | None, weight: int, source: str, detail: str) -> None:
            if family is not None and weight > 0:
                os_scores[family] += weight
                evidence.append(EvidenceItem(source=source, detail=detail, weight=weight))

        def add_cat(category: DeviceCategory | None, weight: int, source: str, detail: str) -> None:
            if category is not None and weight > 0:
                cat_scores[category] += weight
                evidence.append(EvidenceItem(source=source, detail=detail, weight=weight))

        if host.is_gateway:
            add_cat(DeviceCategory.ROUTER_AP, 90, "discovery", "Puerta de enlace predeterminada")
            add_os(OSFamily.EMBEDDED, 35, "discovery", "Router/Gateway local")

        # Pass 1: Extract structured fields & primary protocol signals
        hostname_candidates: list[tuple[int, str]] = []
        brand_candidates: list[tuple[int, str]] = []
        model_candidates: list[tuple[int, str]] = []

        for sig in signals:
            if sig.source == SignalType.OUI:
                if sig.key == "mac_randomized":
                    mac_randomized = True
                    evidence.append(
                        EvidenceItem(
                            source="oui", detail="MAC aleatoria/privada (bit LAA activo)", weight=0
                        )
                    )
                elif sig.key == "vendor":
                    brand_candidates.append((40, sig.value))
                    if sig.value in VENDOR_PRIORS:
                        os_f, os_w, cat_f, cat_w = VENDOR_PRIORS[sig.value]
                        add_os(os_f, os_w, "oui", f"Fabricante OUI: {sig.value}")
                        add_cat(cat_f, cat_w, "oui", f"Fabricante OUI: {sig.value}")

            elif sig.source == SignalType.MDNS:
                if sig.key == "service":
                    services.add(sig.value)
                    if sig.value in ("_ipp", "_ipps", "_printer", "_pdl-datastream"):
                        add_cat(
                            DeviceCategory.PRINTER,
                            85,
                            "mdns",
                            f"Servicio impresion mDNS {sig.value}",
                        )
                        add_os(OSFamily.EMBEDDED, 35, "mdns", f"Impresora mDNS {sig.value}")
                    elif sig.value in ("_googlecast", "_androidtvremote2"):
                        add_cat(
                            DeviceCategory.TV_BOX, 65, "mdns", f"Servicio Cast/TV mDNS {sig.value}"
                        )
                        add_os(OSFamily.ANDROID, 45, "mdns", f"Ecosistema Cast/Android {sig.value}")
                    elif sig.value == "_apple-mobdev2":
                        add_os(OSFamily.IOS, 75, "mdns", "Servicio Apple mobdev2")
                        add_cat(DeviceCategory.PHONE, 55, "mdns", "Dispositivo movil Apple")
                        brand_candidates.append((85, "Apple"))
                    elif sig.value in ("_airplay", "_raop", "_companion-link"):
                        brand_candidates.append((70, "Apple"))
                        add_os(OSFamily.IOS, 25, "mdns", f"Servicio Apple {sig.value}")
                    elif sig.value == "_smb":
                        add_cat(DeviceCategory.PC_LAPTOP, 20, "mdns", "Comparticion SMB mDNS")
                elif sig.key == "hostname":
                    hostname_candidates.append((90, sig.value))
                elif sig.key == "friendly_name":
                    hostname_candidates.append((85, sig.value))
                elif sig.key == "manufacturer":
                    brand_candidates.append((85, sig.value))
                elif sig.key in ("model", "apple_model_code"):
                    resolved = resolve_apple_model(sig.value)
                    if resolved:
                        pretty_model, a_os, a_cat = resolved
                        model_candidates.append((95, pretty_model))
                        brand_candidates.append((95, "Apple"))
                        add_os(a_os, 85, "mdns", f"Codigo hardware Apple: {sig.value}")
                        add_cat(a_cat, 85, "mdns", f"Modelo Apple: {pretty_model}")
                    else:
                        model_candidates.append((85, sig.value))

            elif sig.source == SignalType.SSDP:
                if sig.key == "manufacturer":
                    brand_candidates.append((95, sig.value))
                elif sig.key == "model_name":
                    model_candidates.append((95, sig.value))
                elif sig.key == "model_number" and not model_candidates:
                    model_candidates.append((70, sig.value))
                elif sig.key == "friendly_name":
                    hostname_candidates.append((75, sig.value))
                elif sig.key == "udn":
                    udn_hint = sig.value
                elif sig.key == "device_type":
                    services.add(sig.value)
                    lower_dt = sig.value.lower()
                    if "mediarenderer" in lower_dt or "tv" in lower_dt:
                        add_cat(DeviceCategory.TV, 55, "ssdp", f"UPnP deviceType: {sig.value}")
                    elif "internetgateway" in lower_dt or "wandevice" in lower_dt:
                        add_cat(DeviceCategory.ROUTER_AP, 75, "ssdp", f"UPnP Gateway: {sig.value}")
                    elif "printer" in lower_dt:
                        add_cat(DeviceCategory.PRINTER, 80, "ssdp", f"UPnP Printer: {sig.value}")
                elif sig.key == "server":
                    lower_srv = sig.value.lower()
                    if "linux" in lower_srv:
                        add_os(OSFamily.LINUX, 35, "ssdp", f"SSDP Server: {sig.value}")
                    elif "windows" in lower_srv:
                        add_os(OSFamily.WINDOWS, 45, "ssdp", f"SSDP Server: {sig.value}")

            elif sig.source == SignalType.NETBIOS:
                if sig.key == "hostname":
                    hostname_candidates.append((95, sig.value))
                    add_os(OSFamily.WINDOWS, 45, "netbios", f"Nombre NetBIOS: {sig.value}")
                    add_cat(DeviceCategory.PC_LAPTOP, 35, "netbios", "Responde NetBIOS NBSTAT")

            elif sig.source == SignalType.RDNS:
                if sig.key == "hostname":
                    hostname_candidates.append((60, sig.value))

            elif sig.source == SignalType.PORT_BANNER:
                if sig.key == "open_port":
                    port = int(sig.value)
                    open_ports.add(port)
                    if port in PORT_SIGNATURES:
                        p_os, p_os_w, p_cat, p_cat_w, desc = PORT_SIGNATURES[port]
                        add_os(p_os, p_os_w, "ports", desc)
                        add_cat(p_cat, p_cat_w, "ports", desc)
                elif sig.key.startswith("banner_"):
                    services.add(sig.value)
                    lower_b = sig.value.lower()
                    if "ubuntu" in lower_b or "debian" in lower_b or "openssh" in lower_b:
                        add_os(OSFamily.LINUX, 40, "banner", f"Banner SSH/HTTP: {sig.value}")
                    elif "microsoft-iis" in lower_b or "microsoft-httpapi" in lower_b:
                        add_os(OSFamily.WINDOWS, 55, "banner", f"Banner HTTP Windows: {sig.value}")

            elif sig.source == SignalType.TTL:
                ttl_val = int(sig.value)
                if 100 <= ttl_val <= 128:
                    add_os(OSFamily.WINDOWS, 30, "ttl", f"TTL={ttl_val} (patron Windows ~128)")
                elif 40 <= ttl_val <= 64:
                    add_os(
                        OSFamily.LINUX,
                        15,
                        "ttl",
                        f"TTL={ttl_val} (patron Unix/Linux/Android/iOS ~64)",
                    )
                elif ttl_val > 200:
                    add_os(
                        OSFamily.EMBEDDED, 25, "ttl", f"TTL={ttl_val} (patron equipo de red ~255)"
                    )

        if hostname_candidates:
            hostname = sorted(hostname_candidates, key=lambda x: x[0], reverse=True)[0][1]
        if brand_candidates:
            brand = sorted(brand_candidates, key=lambda x: x[0], reverse=True)[0][1]
        if model_candidates:
            model = sorted(model_candidates, key=lambda x: x[0], reverse=True)[0][1]

        # Pass 2: Semantic keyword analysis across combined descriptive text
        combined_text = " ".join(
            part for part in (hostname, brand, model, " ".join(services)) if part
        ).lower()
        for keywords, k_os, k_os_w, k_cat, k_cat_w, k_brand in KEYWORD_RULES:
            if any(kw in combined_text for kw in keywords):
                add_os(k_os, k_os_w, "keywords", f"Coincidencia en descriptor: {keywords[0]}")
                add_cat(k_cat, k_cat_w, "keywords", f"Coincidencia en descriptor: {keywords[0]}")
                if k_brand and not brand:
                    brand = k_brand

        # Disambiguate Android TV Box vs Phone if Google Cast + ADB or TV keywords are present
        if (
            (8008 in open_ports or 8009 in open_ports)
            and cat_scores[DeviceCategory.TV_BOX] > 0
            and any(
                token in combined_text for token in ("tv", "bravia", "webos", "tizen", "hisense")
            )
        ):
            add_cat(DeviceCategory.TV, 55, "heuristic", "Smart TV con Google Cast")

        # Choose top OS and Category
        best_os = (
            max(os_scores.items(), key=lambda item: item[1])[0] if os_scores else OSFamily.UNKNOWN
        )
        best_os_score = os_scores.get(best_os, 0)

        best_cat = (
            max(cat_scores.items(), key=lambda item: item[1])[0]
            if cat_scores
            else DeviceCategory.UNKNOWN
        )
        best_cat_score = cat_scores.get(best_cat, 0)

        total_score = max(best_os_score, best_cat_score)
        if total_score >= 70:
            confidence = ConfidenceLevel.HIGH
        elif total_score >= 35:
            confidence = ConfidenceLevel.MEDIUM
        else:
            confidence = ConfidenceLevel.LOW

        if mac_randomized and best_os == OSFamily.UNKNOWN and best_cat == DeviceCategory.UNKNOWN:
            best_cat = DeviceCategory.PHONE
            evidence.append(
                EvidenceItem(
                    source="heuristic",
                    detail=(
                        "MAC aleatoria sin servicios abiertos: "
                        "probable telefono movil en reposo"
                    ),
                    weight=15,
                )
            )

        fingerprint_id = _build_fingerprint_id(hostname, brand, model, udn_hint)

        return DeviceProfile(
            ip=host.ip,
            mac=host.mac,
            mac_randomized=mac_randomized,
            is_gateway=host.is_gateway,
            is_local_host=host.is_local_host,
            hostname=hostname,
            os_family=best_os,
            category=best_cat,
            brand=brand,
            model=model,
            confidence=confidence,
            confidence_score=total_score,
            open_ports=sorted(open_ports),
            services=sorted(services),
            fingerprint_id=fingerprint_id,
            evidence=sorted(evidence, key=lambda e: e.weight, reverse=True),
            raw_signals=signals,
        )


def _build_fingerprint_id(
    hostname: str | None,
    brand: str | None,
    model: str | None,
    udn: str | None,
) -> str | None:
    """Create a stable secondary identity hash from immutable L7 descriptors."""
    if udn:
        digest = hashlib.sha256(f"udn:{udn}".encode()).hexdigest()[:16]
        return f"fp_{digest}"
    parts = [p.strip().lower() for p in (hostname, brand, model) if p and p.strip()]
    if len(parts) >= 2:
        digest = hashlib.sha256("|".join(parts).encode()).hexdigest()[:16]
        return f"fp_{digest}"
    return None
