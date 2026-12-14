"""Unit tests for the Windows/netsh Wi-Fi parsers and Speedtest helpers."""

from __future__ import annotations

import pytest

from scanwifi.web.speedtest import (
    SpeedTestError,
    SpeedTestServer,
    _parse_client_config,
    _parse_servers,
)
from scanwifi.web.wifi import parse_wifi_interfaces_output, parse_wifi_networks_output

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
