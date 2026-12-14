"""Cross-platform Wi-Fi status discovery with a detailed Windows/netsh parser."""

from __future__ import annotations

import locale
import platform
import re
import subprocess
import threading
import time
import unicodedata
from collections import defaultdict

from scanwifi.web.schemas import WifiNetwork, WifiStatus

_CACHE_LOCK = threading.Lock()
_CACHE: dict[bool, tuple[float, WifiStatus]] = {}
_CACHE_TTL_SECONDS = 8.0

SSID_RE = re.compile(r"^\s*SSID\s+(\d+)\s*:\s*(.*)$", re.IGNORECASE)
BSSID_RE = re.compile(r"^\s*BSSID\s+(\d+)\s*:\s*([0-9a-fA-F:.-]+)\s*$", re.IGNORECASE)
SIGNAL_RE = re.compile(r"(\d+)\s*%")
CHANNEL_RE = re.compile(r"(\d+)")
FLOAT_RE = re.compile(r"(\d+(?:[.,]\d+)?)")
BAND_RE = re.compile(r"(2[,.]?4|5|6)\s*GHz", re.IGNORECASE)


def _normalize_label(value: str) -> str:
    decomposed = unicodedata.normalize("NFKD", value)
    plain = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    return " ".join(plain.strip().lower().split())


def _normalize_band(value: str | None) -> str | None:
    if not value:
        return None
    match = BAND_RE.search(value.replace("\u00a0", " "))
    if not match:
        return value.strip() or None
    number = match.group(1).replace(",", ".")
    if number.startswith("2.4") or number == "2":
        return "2.4 GHz"
    return f"{number} GHz"


def _parse_percent(value: str | None) -> int | None:
    if not value:
        return None
    match = SIGNAL_RE.search(value)
    if not match:
        return None
    return max(0, min(100, int(match.group(1))))


def _parse_int(value: str | None) -> int | None:
    if not value:
        return None
    match = CHANNEL_RE.search(value)
    return int(match.group(1)) if match else None


def _parse_signed_int(value: str | None) -> int | None:
    if not value:
        return None
    match = re.search(r"-?\d+", value)
    return int(match.group(0)) if match else None


def _parse_float(value: str | None) -> float | None:
    if not value:
        return None
    match = FLOAT_RE.search(value)
    if not match:
        return None
    return float(match.group(1).replace(",", "."))


def _decode_netsh_output(raw: bytes) -> str:
    candidates = ["utf-8", locale.getpreferredencoding(False), "cp850", "cp1252"]
    for encoding in candidates:
        try:
            return raw.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", errors="ignore")


def _run_netsh(*args: str, timeout: float = 8.0) -> str:
    creationflags = 0x08000000 if platform.system().lower() == "windows" else 0
    proc = subprocess.run(
        ["netsh", "wlan", *args],
        capture_output=True,
        timeout=timeout,
        check=False,
        creationflags=creationflags,
    )
    return _decode_netsh_output(proc.stdout or b"")


def _key_value_pairs(output: str) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for raw_line in output.splitlines():
        if ":" not in raw_line:
            continue
        key, value = raw_line.split(":", 1)
        normalized_key = _normalize_label(key)
        cleaned_value = value.replace("\u00a0", " ").strip()
        if normalized_key:
            pairs.append((normalized_key, cleaned_value))
    return pairs


def parse_wifi_interfaces_output(output: str) -> WifiStatus:
    """Parse `netsh wlan show interfaces` in Spanish or English."""
    if "no hay" in _normalize_label(output) and "interfaz" in _normalize_label(output):
        return WifiStatus(connected=False, error="No se detecto una interfaz Wi-Fi inalambrica.")

    values: dict[str, str] = {}
    for key, value in _key_value_pairs(output):
        if key in values:
            continue
        values[key] = value

    def first(*keys: str) -> str | None:
        for key in keys:
            candidate = values.get(key)
            if candidate:
                return candidate
        return None

    ssid = first("ssid")
    state = first("estado", "state")
    normalized_state = _normalize_label(state or "")
    connected = bool(ssid) and not normalized_state.startswith("desconect")
    error: str | None = None
    if not connected and not ssid:
        error = "La interfaz Wi-Fi esta desconectada."

    return WifiStatus(
        supported=True,
        connected=connected,
        interface_name=first("nombre", "name", "nombre de interfaz", "interface name"),
        description=first("descripcion", "description"),
        ssid=ssid,
        bssid=first("ap bssid", "bssid"),
        band=_normalize_band(first("banda", "band")),
        channel=_parse_int(first("canal", "channel")),
        radio_type=first("tipo de radio", "radio type"),
        authentication=first("autenticacion", "authentication"),
        encryption=first("cifrado", "cipher", "encryption"),
        signal_percent=_parse_percent(first("senal", "signal")),
        rssi=_parse_signed_int(first("rssi")),
        link_rx_mbps=_parse_float(
            first(
                "velocidad de recepcion (mbps)",
                "receive rate (mbps)",
                "velocidad de recepcion",
                "receive rate",
            )
        ),
        link_tx_mbps=_parse_float(
            first(
                "velocidad de transmision (mbps)",
                "transmit rate (mbps)",
                "velocidad de transmision",
                "transmit rate",
            )
        ),
        error=error,
    )


def parse_wifi_networks_output(output: str) -> list[WifiNetwork]:
    """Parse `netsh wlan show networks mode=bssid` into one row per BSSID."""
    networks: list[WifiNetwork] = []
    current_ssid = ""
    current_auth: str | None = None
    current_encryption: str | None = None
    current: WifiNetwork | None = None
    network_limits = 100

    for raw_line in output.splitlines():
        line = raw_line.replace("\u00a0", " ")
        ssid_match = SSID_RE.match(line)
        if ssid_match:
            current_ssid = ssid_match.group(2).strip() or "(SSID oculto)"
            current_auth = None
            current_encryption = None
            current = None
            continue

        bssid_match = BSSID_RE.match(line)
        if bssid_match:
            if len(networks) >= network_limits:
                break
            current = WifiNetwork(
                ssid=current_ssid,
                bssid=bssid_match.group(2).upper().replace("-", ":"),
                authentication=current_auth,
                encryption=current_encryption,
            )
            networks.append(current)
            continue

        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        normalized_key = _normalize_label(key)
        cleaned_value = value.strip()
        if not cleaned_value:
            continue
        if normalized_key in ("autenticacion", "authentication"):
            current_auth = cleaned_value
            if current is not None:
                current.authentication = cleaned_value
        elif normalized_key in ("cifrado", "cipher", "encryption"):
            current_encryption = cleaned_value
            if current is not None:
                current.encryption = cleaned_value
        elif current is not None:
            if normalized_key in ("senal", "signal"):
                current.signal_percent = _parse_percent(cleaned_value)
            elif normalized_key in ("banda", "band"):
                current.band = _normalize_band(cleaned_value)
            elif normalized_key in ("canal", "channel"):
                current.channel = _parse_int(cleaned_value)
            elif normalized_key in ("tipo de radio", "radio type"):
                current.radio_type = cleaned_value

    deduplicated: dict[tuple[str, str | None], WifiNetwork] = {}
    for network in networks:
        dedupe_key = (network.ssid, network.bssid)
        previous = deduplicated.get(dedupe_key)
        if previous is None or (network.signal_percent or 0) > (previous.signal_percent or 0):
            deduplicated[dedupe_key] = network
    return sorted(
        deduplicated.values(),
        key=lambda item: item.signal_percent or 0,
        reverse=True,
    )


def _detect_windows_wifi(include_nearby: bool) -> WifiStatus:
    try:
        interfaces_output = _run_netsh("show", "interfaces")
    except (OSError, subprocess.SubprocessError) as exc:
        return WifiStatus(connected=False, error=f"No se pudo consultar netsh: {exc}")

    status = parse_wifi_interfaces_output(interfaces_output)
    if include_nearby:
        try:
            networks_output = _run_netsh("show", "networks", "mode=bssid", timeout=12.0)
            status.networks = parse_wifi_networks_output(networks_output)
        except (OSError, subprocess.SubprocessError):
            status.networks = []

    bands_by_ssid: dict[str, set[str]] = defaultdict(set)
    for network in status.networks:
        if network.band:
            bands_by_ssid[network.ssid].add(network.band)
    if status.ssid and status.band:
        bands_by_ssid[status.ssid].add(status.band)
    if status.ssid:
        status.available_bands = sorted(bands_by_ssid.get(status.ssid, set()))
        status.multi_band = len(status.available_bands) > 1
    else:
        status.available_bands = []
        status.multi_band = False
    return status


def _split_nmcli_line(line: str) -> list[str]:
    """Split nmcli terse output on unescaped colons."""
    parts: list[str] = []
    current: list[str] = []
    escaped = False
    for char in line:
        if escaped:
            current.append(char)
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == ":":
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
    parts.append("".join(current))
    return parts


def _detect_linux_wifi(include_nearby: bool) -> WifiStatus:
    del include_nearby
    try:
        proc = subprocess.run(
            [
                "nmcli",
                "-t",
                "-f",
                "IN-USE,SSID,BSSID,SIGNAL,FREQ,RATE,SECURITY",
                "device",
                "wifi",
                "list",
                "--rescan",
                "no",
            ],
            capture_output=True,
            timeout=8,
            check=False,
            text=True,
            errors="ignore",
        )
    except (OSError, subprocess.SubprocessError):
        return WifiStatus(
            supported=False,
            connected=False,
            error="La deteccion Wi-Fi detallada esta disponible en Windows con netsh.",
        )

    networks: list[WifiNetwork] = []
    current: WifiNetwork | None = None
    current_rate: float | None = None
    for line in (proc.stdout or "").splitlines():
        parts = _split_nmcli_line(line)
        if len(parts) < 7:
            continue
        in_use, ssid, bssid, signal, freq, rate, security = parts[:7]
        band = None
        if freq.isdigit():
            mhz = int(freq)
            if mhz < 3000:
                band = "2.4 GHz"
            elif mhz < 5925:
                band = "5 GHz"
            else:
                band = "6 GHz"
        channel = None
        if freq.isdigit() and int(freq) > 0:
            mhz = int(freq)
            channel = 14 if 2412 <= mhz <= 2484 else max(1, (mhz - 5000) // 5)
        network = WifiNetwork(
            ssid=ssid or "(SSID oculto)",
            bssid=bssid or None,
            signal_percent=_parse_percent(signal + "%") if signal else None,
            band=band,
            channel=channel,
            radio_type=None,
            authentication=security or None,
        )
        networks.append(network)
        if in_use.strip() == "*":
            current = network
            current_rate = _parse_float(rate)

    if current is None:
        return WifiStatus(supported=True, connected=False, error="Wi-Fi desconectado.")
    status = WifiStatus(
        supported=True,
        connected=True,
        interface_name="Wi-Fi",
        ssid=current.ssid,
        bssid=current.bssid,
        band=current.band,
        channel=current.channel,
        authentication=current.authentication,
        signal_percent=current.signal_percent,
        link_rx_mbps=current_rate,
        link_tx_mbps=current_rate,
        networks=networks,
    )
    status.available_bands = sorted({n.band for n in networks if n.band})
    status.multi_band = len(status.available_bands) > 1
    return status


def get_wifi_status(include_nearby: bool = True, force: bool = False) -> WifiStatus:
    """Return current Wi-Fi details and nearby BSSIDs, with a short TTL cache."""
    with _CACHE_LOCK:
        cached = _CACHE.get(include_nearby)
        if not force and cached is not None and time.monotonic() - cached[0] < _CACHE_TTL_SECONDS:
            return cached[1].model_copy(deep=True)

    system = platform.system().lower()
    if system == "windows":
        status = _detect_windows_wifi(include_nearby)
    elif system == "linux":
        status = _detect_linux_wifi(include_nearby)
    else:
        status = WifiStatus(
            supported=False,
            connected=False,
            error="Deteccion Wi-Fi detallada no implementada en este sistema.",
        )

    with _CACHE_LOCK:
        _CACHE[include_nearby] = (time.monotonic(), status.model_copy(deep=True))
    return status
