"""Tests for TR-064, Hitron parsing, and official Ookla JSON conversion."""

from __future__ import annotations

from scanwifi.discovery.nmap_provider import parse_nmap_xml
from scanwifi.router.hitron import _parse_client
from scanwifi.router.tr064 import parse_tr064_description, parse_tr064_response
from scanwifi.web.speedtest import _parse_ookla_json

TR064_DESC = """<?xml version="1.0"?>
<root xmlns="urn:dslforum-org:device-1-0">
  <device>
    <deviceType>urn:dslforum-org:device:InternetGatewayDevice:1</deviceType>
    <manufacturer>AVM</manufacturer>
    <modelName>FRITZ!Box 7590</modelName>
    <firmwareVersion>7.90</firmwareVersion>
    <serviceList>
      <service>
        <serviceType>urn:dslforum-org:service:Hosts:1</serviceType>
        <controlURL>/upnp/control/hosts</controlURL>
      </service>
    </serviceList>
  </device>
</root>
"""


def test_parse_tr064_description_and_response() -> None:
    parsed = parse_tr064_description(TR064_DESC, "http://192.168.1.1:49000")
    assert parsed is not None
    info, control = parsed
    assert info.provider == "tr064"
    assert info.manufacturer == "AVM"
    assert info.model == "FRITZ!Box 7590"
    assert control == "http://192.168.1.1:49000/upnp/control/hosts"

    response = """<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
      <s:Body><u:GetGenericHostEntryResponse xmlns:u="urn:dslforum-org:service:Hosts:1">
        <NewIPAddress>192.168.1.20</NewIPAddress>
        <NewMACAddress>AA:BB:CC:DD:EE:FF</NewMACAddress>
        <NewHostName>TV Sala</NewHostName>
        <NewActive>1</NewActive>
      </u:GetGenericHostEntryResponse></s:Body>
    </s:Envelope>"""
    values = parse_tr064_response(response)
    assert values["NewHostName"] == "TV Sala"
    assert values["NewActive"] == "1"


def test_hitron_client_parser_only_uses_router_fields() -> None:
    client = _parse_client(
        {
            "MACAddress": "AA-BB-CC-DD-EE-FF",
            "IPAddress": "192.168.1.20",
            "HostName": "Sala TV",
            "Active": 1,
            "InterfaceType": "802.11",
            "RSSI": -61,
            "Band": "5GHz",
        }
    )
    assert client is not None
    assert client.mac == "AA:BB:CC:DD:EE:FF"
    assert client.ip == "192.168.1.20"
    assert client.hostname == "Sala TV"
    assert client.active is True
    assert client.rssi == -61
    assert client.band == "5GHz"


def test_ookla_json_is_converted_from_bytes_per_second_to_mbps() -> None:
    payload = {
        "type": "result",
        "ping": {"latency": 14.44, "jitter": 2.02},
        "download": {"bandwidth": 30_855_000, "bytes": 200_000_000, "elapsed": 6500},
        "upload": {"bandwidth": 2_593_750, "bytes": 20_000_000, "elapsed": 5000},
        "isp": "Claro Nicaragua",
        "server": {"id": "51587", "name": "IDEAY - Managua"},
        "interface": {"externalIp": "186.77.205.94"},
    }
    result = _parse_ookla_json(payload, "Speedtest by Ookla 1.2.0.84", 30.0)
    assert result.download_mbps == 246.84
    assert result.upload_mbps == 20.75
    assert result.ping_ms == 14.44
    assert result.jitter_ms == 2.02
    assert result.isp == "Claro Nicaragua"
    assert result.engine == "ookla-cli"
    assert result.server_id == "51587"
    assert result.public_ip == "186.77.205.94"


def test_parse_nmap_xml_host_and_hostname() -> None:
    xml = """<?xml version="1.0"?>
    <nmaprun>
      <host>
        <status state="up" />
        <address addr="192.168.1.20" addrtype="ipv4" />
        <address addr="AA:BB:CC:DD:EE:FF" addrtype="mac" />
        <hostnames><hostname name="tv-sala.local" type="PTR" /></hostnames>
      </host>
      <host><status state="down" /></host>
    </nmaprun>"""
    hosts = parse_nmap_xml(xml)
    assert len(hosts) == 1
    assert hosts[0].ip == "192.168.1.20"
    assert hosts[0].mac == "AA:BB:CC:DD:EE:FF"
    assert hosts[0].hostname == "tv-sala.local"
    assert hosts[0].discovery_sources == ["nmap"]
