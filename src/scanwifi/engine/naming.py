"""Device-name normalization, ranking, and generic-name filtering."""

from __future__ import annotations

import ipaddress
import re
import unicodedata

from scanwifi.domain.models import NameCandidate

MAC_LIKE_RE = re.compile(r"^(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}$", re.IGNORECASE)
UUID_LIKE_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
HEX_LIKE_RE = re.compile(r"^[0-9a-f]{12,}$", re.IGNORECASE)
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

GENERIC_NAMES = frozenset(
    {
        "unknown",
        "desconocido",
        "desconocida",
        "localhost",
        "local",
        "device",
        "dispositivo",
        "android",
        "iphone",
        "ipad",
        "windows",
        "linux",
        "mac",
        "router",
        "gateway",
        "access point",
        "wps access point",
        "unspecified",
        "wap",
        "wlan",
        "network",
        "printer",
        "impresora",
        "smart tv",
        "tv",
        "chromecast",
        "roku",
        "generic",
        "none",
        "null",
        "n/a",
        "na",
        "default",
        "setup",
        "configuration",
        "configuracion",
        "login",
        "iniciar sesion",
        "inicio de sesion",
        "admin",
        "administrator",
        "dashboard",
        "panel de control",
        "home",
        "welcome",
        "bienvenido",
        "index",
        "web management",
        "management",
        "http server",
        "web server",
        "media renderer",
        "media server",
        "wireless router",
        "wireless access point",
    }
)

TECHNICAL_PREFIXES = (
    "desktop-",
    "laptop-",
    "android-",
    "iphone-",
    "ipad-",
    "macbook-",
    "raspberrypi",
    "raspberry-pi",
    "esp32",
    "esp8266",
    "esphome",
    "esp_",
    "esp-",
    "tuya",
    "generic-",
    "device-",
    "dispositivo-",
)

STRONG_NAME_SOURCES = frozenset(
    {
        "manual",
        "local",
        "mdns",
        "ssdp",
        "netbios",
        "llmnr",
        "snmp",
    }
)


def _plain(value: str) -> str:
    decomposed = unicodedata.normalize("NFKD", value)
    return "".join(ch for ch in decomposed if not unicodedata.combining(ch)).lower()


def clean_name(value: str | None) -> str | None:
    """Normalize a raw protocol name into a compact, displayable label."""
    if not value:
        return None
    cleaned = CONTROL_RE.sub("", value).replace("\u00a0", " ").strip()
    cleaned = cleaned.strip(" \t\r\n\"'`")
    if not cleaned:
        return None

    lowered = cleaned.lower().rstrip(".")
    if lowered.endswith(".local"):
        cleaned = cleaned[: -len(".local")].rstrip(".")
    elif lowered.endswith(".local."):
        cleaned = cleaned[: -len(".local.")].rstrip(".")
    elif "." in cleaned and not _looks_like_ip(cleaned):
        labels = [label for label in cleaned.split(".") if label]
        if len(labels) >= 2:
            cleaned = labels[0]

    cleaned = " ".join(cleaned.split())
    if len(cleaned) > 80:
        cleaned = cleaned[:80].rstrip()
    return cleaned or None


def _looks_like_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    return True


def is_generic_name(value: str | None) -> bool:
    """Return True for labels that do not identify a specific device."""
    cleaned = clean_name(value)
    if not cleaned:
        return True
    lowered = _plain(cleaned).strip(" .,:;-_")
    if not lowered or lowered in GENERIC_NAMES:
        return True
    if lowered.startswith(
        (
            "wps access point",
            "wireless access point",
            "generic device",
            "unknown device",
            "dispositivo desconocido",
        )
    ):
        return True
    if MAC_LIKE_RE.match(cleaned) or UUID_LIKE_RE.match(cleaned) or HEX_LIKE_RE.match(cleaned):
        return True
    if _looks_like_ip(cleaned):
        return True
    if re.fullmatch(r"[\d\W_]+", cleaned):
        return True
    return len(lowered) < 2


def is_technical_name(value: str | None) -> bool:
    """Return True for default/technical hostnames that are real but less friendly."""
    cleaned = clean_name(value)
    if not cleaned:
        return False
    lowered = _plain(cleaned)
    return lowered.startswith(TECHNICAL_PREFIXES)


def name_score(candidate: NameCandidate) -> int:
    """Score a candidate using its source confidence and human readability."""
    cleaned = clean_name(candidate.value)
    if not cleaned:
        return -1000
    if is_generic_name(cleaned):
        return -1000
    score = candidate.weight
    if candidate.source in STRONG_NAME_SOURCES:
        score += 6
    if " " in cleaned:
        score += 7
    if any(ch.islower() for ch in cleaned) and any(ch.isupper() for ch in cleaned):
        score += 4
    if cleaned.isupper():
        score -= 3
    if is_technical_name(cleaned):
        score -= 20
    if candidate.source == "http":
        score -= 12
    if len(cleaned) > 48:
        score -= 5
    return score


def rank_name_candidates(candidates: list[NameCandidate]) -> list[NameCandidate]:
    """Return unique candidates ordered from most to least useful."""
    best_by_key: dict[str, tuple[int, NameCandidate]] = {}
    for candidate in candidates:
        cleaned = clean_name(candidate.value)
        if not cleaned:
            continue
        normalized = cleaned.casefold()
        normalized_candidate = candidate.model_copy(update={"value": cleaned})
        score = name_score(normalized_candidate)
        previous = best_by_key.get(normalized)
        if previous is None or score > previous[0]:
            best_by_key[normalized] = (score, normalized_candidate)
    ranked = sorted(
        best_by_key.values(),
        key=lambda item: (item[0], item[1].weight, len(item[1].value)),
        reverse=True,
    )
    return [candidate for _, candidate in ranked]


def select_display_name(
    candidates: list[NameCandidate],
) -> tuple[str | None, str | None, list[NameCandidate]]:
    """Pick the best human-readable name while retaining the ranked evidence list."""
    ranked = rank_name_candidates(candidates)
    for candidate in ranked:
        if name_score(candidate) > 0 and not is_generic_name(candidate.value):
            return candidate.value, candidate.source, ranked
    return None, None, ranked


def add_manual_candidate(
    candidates: list[NameCandidate],
    alias: str | None,
) -> list[NameCandidate]:
    """Prepend a manual alias candidate when present, without duplicates."""
    cleaned = clean_name(alias)
    if not cleaned:
        return candidates
    filtered = [
        candidate
        for candidate in candidates
        if candidate.source != "manual" and candidate.value.casefold() != cleaned.casefold()
    ]
    return [NameCandidate(value=cleaned, source="manual", weight=130), *filtered]
