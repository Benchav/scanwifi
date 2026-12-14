"""Evidence-weighted device classification and fingerprinting engine."""

from __future__ import annotations

import hashlib
import platform
import socket
from collections import defaultdict

from scanwifi.discovery.arp_table import is_randomized_mac
from scanwifi.domain.models import (
    ConfidenceLevel,
    DeviceCategory,
    DeviceProfile,
    EvidenceItem,
    HostCandidate,
    NameCandidate,
    OSFamily,
    Signal,
    SignalType,
)
from scanwifi.engine.naming import clean_name, is_generic_name, select_display_name
from scanwifi.engine.rules import (
    KEYWORD_RULES,
    PORT_SIGNATURES,
    TV_MANUFACTURERS,
    VENDOR_PRIORS,
    normalize_vendor_key,
    resolve_apple_model,
    shorten_vendor_display,
)


def _read_local_hardware_info() -> tuple[OSFamily, str | None, str | None, str | None]:
    """Read OS, hostname, brand, and model directly for the local machine."""
    sys_name = platform.system().lower()
    os_family = {
        "windows": OSFamily.WINDOWS,
        "linux": OSFamily.LINUX,
        "darwin": OSFamily.MACOS,
    }.get(sys_name, OSFamily.UNKNOWN)
    hostname = socket.gethostname() or None
    brand: str | None = None
    model: str | None = None

    if sys_name == "windows":
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"HARDWARE\DESCRIPTION\System\BIOS",
            ) as key:
                mfg_val, _ = winreg.QueryValueEx(key, "SystemManufacturer")
                prod_val, _ = winreg.QueryValueEx(key, "SystemProductName")
                if isinstance(mfg_val, str) and mfg_val.strip():
                    brand = shorten_vendor_display(mfg_val.strip())
                if isinstance(prod_val, str) and prod_val.strip():
                    model = prod_val.strip()
        except OSError:
            pass

    return os_family, hostname, brand, model


class DeviceClassifier:
    """Fuses multi-protocol signals into an auditable DeviceProfile."""

    def classify(self, host: HostCandidate, signals: list[Signal]) -> DeviceProfile:
        """Score OS, category, brand, model, and confidence from all collected signals."""
        os_scores: dict[OSFamily, int] = defaultdict(int)
        cat_scores: dict[DeviceCategory, int] = defaultdict(int)
        evidence_map: dict[tuple[str, str], int] = {}

        brand: str | None = None
        model: str | None = None
        hostname: str | None = None
        open_ports: set[int] = set()
        services: set[str] = set()
        udn_hint: str | None = None
        integrator_hint: str | None = None
        ttl_hint: int | None = host.ttl
        mac_randomized = is_randomized_mac(host.mac)

        def record_evidence(source: str, detail: str, weight: int) -> None:
            key = (source, detail)
            evidence_map[key] = max(evidence_map.get(key, 0), weight)

        def add_os(family: OSFamily | None, weight: int, source: str, detail: str) -> None:
            if family is not None and weight > 0:
                os_scores[family] += weight
                record_evidence(source, detail, weight)

        def add_cat(category: DeviceCategory | None, weight: int, source: str, detail: str) -> None:
            if category is not None and weight > 0:
                cat_scores[category] += weight
                record_evidence(source, detail, weight)

        hostname_candidates: list[tuple[int, str]] = []
        name_candidates: list[NameCandidate] = []
        brand_candidates: list[tuple[int, str]] = []
        model_candidates: list[tuple[int, str]] = []

        def add_name(value: str | None, weight: int, source: str) -> None:
            cleaned = clean_name(value)
            if not cleaned:
                return
            hostname_candidates.append((weight, cleaned))
            name_candidates.append(
                NameCandidate(value=cleaned, source=source, weight=weight)
            )

        if host.hostname:
            add_name(host.hostname, 84, "nmap")

        if host.is_local_host:
            local_os, local_host, local_brand, local_model = _read_local_hardware_info()
            add_os(local_os, 95, "local_system", f"Sistema operativo local: {local_os.value}")
            add_cat(DeviceCategory.PC_LAPTOP, 85, "local_system", "Equipo local de ejecucion")
            if local_host:
                add_name(local_host, 100, "local")
            if local_brand:
                brand_candidates.append((100, local_brand))
            if local_model:
                model_candidates.append((100, local_model))

        if host.is_gateway:
            add_cat(DeviceCategory.ROUTER_AP, 90, "discovery", "Puerta de enlace predeterminada")
            add_os(OSFamily.EMBEDDED, 35, "discovery", "Router/Gateway local")

        for sig in signals:
            if sig.source == SignalType.OUI:
                if sig.key == "mac_randomized":
                    mac_randomized = True
                    record_evidence("oui", "MAC aleatoria/privada (bit LAA activo)", 0)
                elif sig.key == "vendor":
                    canonical = normalize_vendor_key(sig.value)
                    display_brand = shorten_vendor_display(sig.value)
                    brand_candidates.append((40, display_brand))
                    if canonical in VENDOR_PRIORS:
                        os_f, os_w, cat_f, cat_w = VENDOR_PRIORS[canonical]
                        add_os(os_f, os_w, "oui", f"Fabricante OUI: {display_brand}")
                        add_cat(cat_f, cat_w, "oui", f"Fabricante OUI: {display_brand}")

            elif sig.source == SignalType.MDNS:
                if sig.key == "service":
                    services.add(sig.value)
                    if sig.value in ("_ipp", "_ipps", "_printer", "_pdl-datastream", "_uscan"):
                        add_cat(
                            DeviceCategory.PRINTER,
                            85,
                            "mdns",
                            f"Servicio impresion mDNS {sig.value}",
                        )
                        add_os(OSFamily.EMBEDDED, 35, "mdns", f"Impresora mDNS {sig.value}")
                    elif sig.value in ("_googlecast", "_androidtvremote2"):
                        add_cat(
                            DeviceCategory.TV_BOX,
                            65,
                            "mdns",
                            f"Servicio Cast/TV mDNS {sig.value}",
                        )
                        add_os(
                            OSFamily.ANDROID,
                            45,
                            "mdns",
                            f"Ecosistema Cast/Android {sig.value}",
                        )
                    elif sig.value == "_apple-mobdev2":
                        add_os(OSFamily.IOS, 75, "mdns", "Servicio Apple mobdev2")
                        add_cat(DeviceCategory.PHONE, 55, "mdns", "Dispositivo movil Apple")
                        brand_candidates.append((85, "Apple"))
                    elif sig.value in ("_airplay", "_raop"):
                        add_cat(DeviceCategory.TV, 25, "mdns", f"Receptor AirPlay ({sig.value})")
                    elif sig.value == "_companion-link":
                        brand_candidates.append((70, "Apple"))
                        add_os(OSFamily.IOS, 25, "mdns", "Servicio Apple companion-link")
                    elif sig.value == "_smb":
                        add_cat(DeviceCategory.PC_LAPTOP, 20, "mdns", "Comparticion SMB mDNS")
                    elif sig.value == "_esphomelib":
                        add_os(OSFamily.EMBEDDED, 65, "mdns", "Firmware ESPHome IoT")
                        add_cat(DeviceCategory.IOT, 80, "mdns", "Dispositivo domotico ESPHome")
                elif sig.key == "hostname":
                    add_name(sig.value, 86, "mdns")
                elif sig.key == "friendly_name":
                    add_name(sig.value, 98, "mdns")
                elif sig.key == "manufacturer":
                    display_brand = shorten_vendor_display(sig.value)
                    brand_candidates.append((90, display_brand))
                    if normalize_vendor_key(sig.value).lower() in TV_MANUFACTURERS:
                        add_cat(
                            DeviceCategory.TV,
                            55,
                            "mdns",
                            f"Fabricante TV en mDNS: {display_brand}",
                        )
                elif sig.key == "integrator":
                    integrator_hint = sig.value
                    services.add(sig.value)
                    if sig.value.lower() == "roku":
                        add_os(OSFamily.EMBEDDED, 65, "mdns", "Sistema integrado Roku OS")
                        add_cat(DeviceCategory.TV, 50, "mdns", "Plataforma Roku TV")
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
                    display_brand = shorten_vendor_display(sig.value)
                    brand_candidates.append((95, display_brand))
                    if normalize_vendor_key(sig.value).lower() in TV_MANUFACTURERS:
                        add_cat(
                            DeviceCategory.TV,
                            45,
                            "ssdp",
                            f"Fabricante TV UPnP: {display_brand}",
                        )
                elif sig.key == "model_name":
                    model_candidates.append((95, sig.value))
                elif sig.key == "model_number" and not model_candidates:
                    model_candidates.append((70, sig.value))
                elif sig.key == "friendly_name":
                    add_name(sig.value, 94, "ssdp")
                elif sig.key == "udn":
                    udn_hint = sig.value
                elif sig.key == "device_type":
                    services.add(sig.value)
                    lower_dt = sig.value.lower()
                    if "mediarenderer" in lower_dt or "tv" in lower_dt:
                        add_cat(DeviceCategory.TV, 55, "ssdp", f"UPnP deviceType: {sig.value}")
                    elif "internetgateway" in lower_dt or "wandevice" in lower_dt:
                        add_cat(
                            DeviceCategory.ROUTER_AP,
                            75,
                            "ssdp",
                            f"UPnP Gateway: {sig.value}",
                        )
                    elif "printer" in lower_dt:
                        add_cat(DeviceCategory.PRINTER, 80, "ssdp", f"UPnP Printer: {sig.value}")
                elif sig.key == "wsd_types":
                    services.add(sig.value)
                    lower_wt = sig.value.lower()
                    if "print" in lower_wt:
                        add_cat(DeviceCategory.PRINTER, 80, "ws_discovery", "WSD PrintDeviceType")
                        add_os(OSFamily.EMBEDDED, 30, "ws_discovery", "Impresora WSD")
                    elif "networkvideotransmitter" in lower_wt:
                        add_cat(DeviceCategory.CAMERA, 80, "ws_discovery", "Camara ONVIF")
                        add_os(OSFamily.EMBEDDED, 45, "ws_discovery", "Firmware camara ONVIF")
                    elif "computer" in lower_wt:
                        add_os(OSFamily.WINDOWS, 40, "ws_discovery", "WSD Computer")
                        add_cat(DeviceCategory.PC_LAPTOP, 35, "ws_discovery", "WSD Computer")
                elif sig.key == "server":
                    lower_srv = sig.value.lower()
                    if "linux" in lower_srv:
                        add_os(OSFamily.LINUX, 35, "ssdp", f"SSDP Server: {sig.value}")
                    elif "windows" in lower_srv:
                        add_os(OSFamily.WINDOWS, 45, "ssdp", f"SSDP Server: {sig.value}")

            elif sig.source == SignalType.NETBIOS:
                if sig.key == "hostname":
                    add_name(sig.value, 90, "netbios")
                    add_os(OSFamily.WINDOWS, 45, "netbios", f"Nombre NetBIOS: {sig.value}")
                    add_cat(DeviceCategory.PC_LAPTOP, 35, "netbios", "Responde NetBIOS NBSTAT")

            elif sig.source == SignalType.LLMNR:
                if sig.key == "hostname":
                    add_name(sig.value, 88, "llmnr")
                    add_os(OSFamily.WINDOWS, 35, "llmnr", f"Nombre LLMNR: {sig.value}")

            elif sig.source == SignalType.SNMP:
                if sig.key == "hostname":
                    add_name(sig.value, 92, "snmp")
                elif sig.key == "sys_descr":
                    services.add(sig.value)
                    record_evidence("snmp", f"sysDescr: {sig.value}", 50)

            elif sig.source == SignalType.RDNS:
                if sig.key == "hostname":
                    add_name(sig.value, 60, "rdns")

            elif sig.source == SignalType.PORT_BANNER:
                if sig.key == "open_port":
                    port = int(sig.value)
                    open_ports.add(port)
                    if port in PORT_SIGNATURES:
                        p_os, p_os_w, p_cat, p_cat_w, desc = PORT_SIGNATURES[port]
                        add_os(p_os, p_os_w, "ports", desc)
                        add_cat(p_cat, p_cat_w, "ports", desc)
                elif sig.key.startswith(("banner_", "http_title_")):
                    services.add(sig.value)
                    if sig.key.startswith("http_title_"):
                        add_name(sig.value, 72, "http")
                    lower_b = sig.value.lower()
                    if "ubuntu" in lower_b or "debian" in lower_b or "openssh" in lower_b:
                        add_os(OSFamily.LINUX, 40, "banner", f"Banner SSH/HTTP: {sig.value}")
                    elif "microsoft-iis" in lower_b or "microsoft-httpapi" in lower_b:
                        add_os(OSFamily.WINDOWS, 55, "banner", f"Banner HTTP Windows: {sig.value}")

            elif sig.source == SignalType.TTL:
                ttl_hint = int(sig.value)
                if 100 <= ttl_hint <= 128:
                    add_os(OSFamily.WINDOWS, 30, "ttl", f"TTL={ttl_hint} (patron Windows ~128)")
                elif ttl_hint > 200:
                    add_os(
                        OSFamily.EMBEDDED,
                        25,
                        "ttl",
                        f"TTL={ttl_hint} (patron equipo de red ~255)",
                    )

        display_name, name_source, ranked_names = select_display_name(name_candidates)
        name_confidence: ConfidenceLevel | None = None
        if display_name:
            if name_source in {"local", "mdns", "ssdp", "netbios", "llmnr", "snmp"}:
                name_confidence = ConfidenceLevel.HIGH
            elif name_source in {"rdns", "http", "router", "nmap"}:
                name_confidence = ConfidenceLevel.MEDIUM
            else:
                name_confidence = ConfidenceLevel.LOW
        if hostname_candidates:
            ordered_names = sorted(hostname_candidates, key=lambda x: x[0], reverse=True)
            hostname = next(
                (value for _, value in ordered_names if not is_generic_name(value)),
                None,
            )
        if brand_candidates:
            brand = sorted(brand_candidates, key=lambda x: x[0], reverse=True)[0][1]
        if model_candidates:
            model = sorted(model_candidates, key=lambda x: x[0], reverse=True)[0][1]

        if integrator_hint and model and integrator_hint.lower() not in model.lower():
            model = f"{model} ({integrator_hint})"

        combined_text = " ".join(
            part for part in (hostname, brand, model, " ".join(services)) if part
        ).lower()
        for keywords, k_os, k_os_w, k_cat, k_cat_w, k_brand in KEYWORD_RULES:
            if any(kw in combined_text for kw in keywords):
                add_os(k_os, k_os_w, "keywords", f"Coincidencia en descriptor: {keywords[0]}")
                add_cat(k_cat, k_cat_w, "keywords", f"Coincidencia en descriptor: {keywords[0]}")
                if k_brand and not brand:
                    brand = k_brand

        if (
            (8008 in open_ports or 8009 in open_ports)
            and cat_scores[DeviceCategory.TV_BOX] > 0
            and any(
                token in combined_text for token in ("tv", "bravia", "webos", "tizen", "hisense")
            )
        ):
            add_cat(DeviceCategory.TV, 55, "heuristic", "Smart TV con Google Cast")

        # TTL=64 disambiguation: Android/iOS/macOS/Linux all use TTL=64
        if ttl_hint is not None and 40 <= ttl_hint <= 64 and not os_scores:
            if mac_randomized and not open_ports:
                add_os(
                    OSFamily.MOBILE,
                    35,
                    "heuristic",
                    f"TTL={ttl_hint} + MAC aleatoria sin puertos de servidor (movil Android/iOS)",
                )
                add_cat(
                    DeviceCategory.PHONE,
                    35,
                    "heuristic",
                    "Dispositivo movil con direccion Wi-Fi privada",
                )
            elif 22 in open_ports:
                add_os(OSFamily.LINUX, 30, "ttl", f"TTL={ttl_hint} + SSH (22)")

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
            best_os = OSFamily.MOBILE
            best_cat = DeviceCategory.PHONE
            record_evidence(
                "heuristic",
                "MAC aleatoria sin servicios abiertos: probable telefono movil",
                20,
            )

        evidence = [
            EvidenceItem(source=src, detail=det, weight=wt)
            for (src, det), wt in sorted(
                evidence_map.items(),
                key=lambda item: item[1],
                reverse=True,
            )
        ]

        fingerprint_id = _build_fingerprint_id(hostname, brand, model, udn_hint)

        return DeviceProfile(
            ip=host.ip,
            mac=host.mac,
            mac_randomized=mac_randomized,
            is_gateway=host.is_gateway,
            is_local_host=host.is_local_host,
            hostname=hostname,
            display_name=display_name,
            name_source=name_source,
            name_confidence=name_confidence,
            os_family=best_os,
            category=best_cat,
            brand=brand,
            model=model,
            confidence=confidence,
            confidence_score=total_score,
            open_ports=sorted(open_ports),
            services=sorted(services),
            fingerprint_id=fingerprint_id,
            evidence=evidence,
            raw_signals=signals,
            name_candidates=ranked_names,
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
