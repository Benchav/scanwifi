"""Unit tests for the Windows/netsh Wi-Fi parsers and Speedtest helpers."""

from __future__ import annotations

import pytest

from scanwifi.web import wifi as wifi_module
from scanwifi.web.schemas import WifiStatus
from scanwifi.web.speedtest import (
    SpeedTestError,
    SpeedTestServer,
    _parse_client_config,
    _parse_servers,
)
from scanwifi.web.wifi import (
    build_wifi_qr_payload,
    get_local_wifi_credentials,
    parse_wifi_interfaces_output,
    parse_wifi_networks_output,
    parse_wifi_profile_key,
    render_wifi_qr_data_uri,
    wifi_qr_security_type,
)

PROFILE_SAMPLE_SPANISH = """
    Configuracion de interfaz inalambrica "LauNetwork1"
        Conexion: Perfil
        Autenticacion          : WPA2-Personal
        Cifrado                : CCMP
        Contenido de la clave  : MiClave&Segura*2026
"""

PROFILE_SAMPLE_ENGLISH = """
    Wireless Profile "HomeNet"
        Authentication         : WPA3-Personal
        Cipher                 : CCMP
        Key Content            : MyEnglishPass!42
"""

PROFILE_SAMPLE_OPEN = """
    Wireless Profile "Cafe"
        Authentication         : Open
        Cipher                 : None
"""

INTERFACES_SAMPLE = """
    Nombre                   : Wi-Fi
    Descripcion            : Intel(R) Wi-Fi 6E AX211 160MHz
    Estado                  : conectado
    SSID                   : LauNetwork1
    AP BSSID               : 38:ad:2b:98:29:e8
    Banda                 : 2,4 GHz
    Canal: 11
    Tipo de radio          : 802.11n
    Autenticacion          : WPA2-Personal
    Cifrado                : CCMP
    Velocidad de recepcion (Mbps)   : 180
    Velocidad de transmision (Mbps) : 300
    Senal                           : 83%
    Rssi           : -58
"""

NETWORKS_SAMPLE = """
SSID 1 : LauNetwork1
    Tipo de red             : Infraestructura
    Autenticacion           : WPA2-Personal
    Cifrado                 : CCMP
    BSSID 1                 : 38:ad:2b:98:29:e8
         Senal             : 83%
         Tipo de radio         : 802.11ac
         Banda               : 2,4 GHz
         Canal            : 11
SSID 2 : LauNetwork1
    Autenticacion           : WPA2-Personal
    Cifrado                 : CCMP
    BSSID 1                 : 38:ad:2b:98:29:e9
         Senal             : 62%
         Tipo de radio         : 802.11ax
         Banda               : 5 GHz
         Canal            : 36
SSID 3 : RedOculta
    Autenticacion           : Abierta
    Cifrado                 : Ninguno
    BSSID 1                 : aa:bb:cc:dd:ee:ff
         Senal             : 21%
         Banda               : 2,4 GHz
         Canal            : 6
"""


def test_parse_wifi_interface_spanish() -> None:
    status = parse_wifi_interfaces_output(INTERFACES_SAMPLE)
    assert status.connected is True
    assert status.interface_name == "Wi-Fi"
    assert status.description == "Intel(R) Wi-Fi 6E AX211 160MHz"
    assert status.ssid == "LauNetwork1"
    assert status.bssid == "38:ad:2b:98:29:e8"
    assert status.band == "2.4 GHz"
    assert status.channel == 11
    assert status.radio_type == "802.11n"
    assert status.authentication == "WPA2-Personal"
    assert status.encryption == "CCMP"
    assert status.signal_percent == 83
    assert status.rssi == -58
    assert status.link_rx_mbps == 180.0
    assert status.link_tx_mbps == 300.0


def test_parse_wifi_networks_and_bands() -> None:
    networks = parse_wifi_networks_output(NETWORKS_SAMPLE)
    assert len(networks) == 3
    by_bssid = {network.bssid: network for network in networks}
    assert by_bssid["38:AD:2B:98:29:E8"].signal_percent == 83
    assert by_bssid["38:AD:2B:98:29:E8"].band == "2.4 GHz"
    assert by_bssid["38:AD:2B:98:29:E9"].band == "5 GHz"
    assert by_bssid["38:AD:2B:98:29:E9"].channel == 36
    assert by_bssid["AA:BB:CC:DD:EE:FF"].authentication == "Abierta"
    signals = [network.signal_percent or 0 for network in networks]
    assert signals == sorted(signals, reverse=True)


def test_parse_wifi_disconnected() -> None:
    status = parse_wifi_interfaces_output(
        """
        Nombre : Wi-Fi
        Estado : desconectado
        """
    )
    assert status.connected is False
    assert "desconectada" in (status.error or "").lower()


def test_parse_wifi_profile_key_spanish_and_english() -> None:
    key, auth, cipher = parse_wifi_profile_key(PROFILE_SAMPLE_SPANISH)
    assert key == "MiClave&Segura*2026"
    assert auth == "WPA2-Personal"
    assert cipher == "CCMP"
    key_en, auth_en, cipher_en = parse_wifi_profile_key(PROFILE_SAMPLE_ENGLISH)
    assert key_en == "MyEnglishPass!42"
    assert auth_en == "WPA3-Personal"
    assert cipher_en == "CCMP"
    key_open, auth_open, _ = parse_wifi_profile_key(PROFILE_SAMPLE_OPEN)
    assert key_open is None
    assert auth_open == "Open"


def test_get_local_wifi_credentials_windows(monkeypatch) -> None:
    status = WifiStatus(
        connected=True,
        ssid="LauNetwork1",
        authentication="WPA2-Personal",
    )
    monkeypatch.setattr(wifi_module, "get_wifi_status", lambda **kwargs: status)
    monkeypatch.setattr(wifi_module.platform, "system", lambda: "Windows")
    monkeypatch.setattr(
        wifi_module,
        "_run_netsh",
        lambda *args, **kwargs: PROFILE_SAMPLE_SPANISH,
    )
    secret = get_local_wifi_credentials()
    assert secret.ssid == "LauNetwork1"
    assert secret.password == "MiClave&Segura*2026"
    assert secret.security == "WPA2-Personal"
    assert secret.source == "windows"

    open_status = WifiStatus(connected=True, ssid="Cafe", authentication="Abierta")
    monkeypatch.setattr(wifi_module, "get_wifi_status", lambda **kwargs: open_status)
    monkeypatch.setattr(
        wifi_module,
        "_run_netsh",
        lambda *args, **kwargs: PROFILE_SAMPLE_OPEN,
    )
    open_secret = get_local_wifi_credentials()
    assert open_secret.password == ""
    assert wifi_qr_security_type(open_secret.security, open_secret.password) == "nopass"


def test_get_local_wifi_credentials_requires_active_wifi(monkeypatch) -> None:
    monkeypatch.setattr(
        wifi_module,
        "get_wifi_status",
        lambda **kwargs: WifiStatus(connected=False),
    )
    with pytest.raises(RuntimeError, match="No hay una conexión Wi-Fi activa"):
        get_local_wifi_credentials()


def test_wifi_qr_payload_escapes_fields_and_security_types() -> None:
    payload = build_wifi_qr_payload('Casa;WiFi', 'pass:123,4"5\\6', "WPA2-Personal")
    assert payload == r'WIFI:T:WPA;S:Casa\;WiFi;P:pass\:123\,4\"5\\6;H:false;;'
    assert build_wifi_qr_payload("Cafe", "", "Abierta").startswith("WIFI:T:nopass;")
    assert wifi_qr_security_type("WEP", "clave") == "WEP"
    assert wifi_qr_security_type("WPA3-Personal", "clave") == "WPA"
    data_uri = render_wifi_qr_data_uri(payload)
    assert data_uri.startswith("data:image/svg+xml")
    assert "svg" in data_uri.lower()


def test_speedtest_parse_client_config() -> None:
    info = _parse_client_config(
        '<?xml version="1.0"?><settings><client ip="1.2.3.4" isp="Claro" '
        'country="NI" lat="12.1" lon="-86.2" /></settings>'
    )
    assert info["ip"] == "1.2.3.4"
    assert info["isp"] == "Claro"
    assert info["country"] == "NI"


def test_speedtest_parse_client_config_rejects_doctype() -> None:
    with pytest.raises(SpeedTestError):
        _parse_client_config("<!DOCTYPE foo><settings/>")
    with pytest.raises(SpeedTestError):
        _parse_client_config("<settings/>")


def test_speedtest_parse_servers_and_urls() -> None:
    servers = _parse_servers(
        [
            {
                "url": "http://speed.example.test:8080/speedtest/upload.php",
                "lat": "12.1",
                "lon": "-86.2",
                "distance": 5,
                "name": "Managua",
                "country": "Nicaragua",
                "cc": "NI",
                "sponsor": "Claro Nicaragua",
                "id": "29762",
                "https_functional": 1,
            }
        ]
    )
    assert isinstance(servers[0], SpeedTestServer)
    assert servers[0].base_url == "http://speed.example.test:8080/speedtest"
    assert servers[0].ping_url.endswith("/latency.txt")
    assert "download?size=" in servers[0].download_url
    assert servers[0].label == "Claro Nicaragua - Managua"
    assert servers[0].https_functional is True


def test_speedtest_parse_servers_rejects_invalid() -> None:
    with pytest.raises(SpeedTestError):
        _parse_servers({"not": "a list"})
    with pytest.raises(SpeedTestError):
        _parse_servers([])
