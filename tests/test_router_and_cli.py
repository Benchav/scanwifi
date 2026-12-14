"""Tests for TR-064, Hitron parsing, and official Ookla JSON conversion."""

from __future__ import annotations

import asyncio
import json
from urllib.parse import parse_qs

import httpx
import pytest

from scanwifi.discovery.nmap_provider import parse_nmap_xml
from scanwifi.router.base import (
    RouterActionError,
    RouterCredentials,
    RouterWifiNetwork,
)
from scanwifi.router.hitron import (
    HitronProvider,
    _js_escape,
    _parse_client,
    decode_router_text,
    parse_client_payloads,
)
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


def test_hitron_hosts_list_parser_uses_real_names_only() -> None:
    payload = {
        "errCode": "000",
        "HostNumberOfEntries": "3",
        "Hosts_List": [
            {
                "hostName": "iPhone%20de%20Joshua",
                "ip": "192.168.1.20",
                "macAddr": "AA:BB:CC:DD:EE:20",
                "addressSource": "DHCP-IP",
                "connectType": "Wireless",
                "status": "1",
                "hostNum": 3,
            },
            {
                "hostName": "unknown",
                "ip": "192.168.1.21",
                "macAddr": "AA:BB:CC:DD:EE:21",
                "addressSource": "DHCP-IP",
                "connectType": "Ethernet",
                "status": "0",
                "hostNum": 3,
            },
            {
                "hostName": "Android",
                "ip": "fe80::1",
                "macAddr": "AA:BB:CC:DD:EE:22",
                "status": "1",
            },
        ],
    }
    clients = parse_client_payloads(payload)
    assert len(clients) == 3
    first = clients[0]
    assert first.mac == "AA:BB:CC:DD:EE:20"
    assert first.ip == "192.168.1.20"
    assert first.hostname == "iPhone de Joshua"
    assert first.active is True
    assert first.interface_type == "Wireless"
    assert first.source == "hitron"
    second = clients[1]
    assert second.hostname is None
    assert second.active is False
    assert second.interface_type == "Ethernet"
    third = clients[2]
    assert third.hostname == "Android"
    assert third.ip is None
    assert third.mac == "AA:BB:CC:DD:EE:22"


def test_hitron_wifi_client_list_parses_rssi_and_band() -> None:
    clients = parse_client_payloads(
        {
            "Client_List": [
                {
                    "hostname": "TV%20Sala",
                    "mac": "aa:bb:cc:dd:ee:30",
                    "band": "5G",
                    "rssi": "-58dBm",
                }
            ]
        }
    )
    assert len(clients) == 1
    assert clients[0].hostname == "TV Sala"
    assert clients[0].band == "5G"
    assert clients[0].rssi == -58
    assert clients[0].active is None


def test_hitron_login_escape_matches_browser_behavior() -> None:
    assert decode_router_text("Sala%20TV%20%u00f1") == "Sala TV ñ"
    assert _js_escape("clave segura!") == "clave%20segura%21"
    assert _js_escape("user@example.com") == "user@example.com"


def test_hitron_provider_authenticates_and_reads_real_hosts() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/":
            return httpx.Response(200, text="<html>HitronEXT CHITA3.1</html>")
        if path == "/1/Device/CM/Version":
            return httpx.Response(
                200,
                json={
                    "modelName": "CHITA3.1",
                    "Model": "CHITA3.1 (1B)",
                    "SoftwareVersion": "7.3.5.3.1b2",
                    "SerialNum": "TEST",
                },
            )
        if path == "/1/Device/Users/Login" and request.method == "POST":
            body = request.content.decode("utf-8")
            assert "admin" in body and "secret" in body
            return httpx.Response(200, json={"result": "success"})
        if path == "/1/Device/Hosts":
            return httpx.Response(
                200,
                json={
                    "HostNumberOfEntries": "2",
                    "Hosts_List": [
                        {
                            "hostName": "iPhone%20de%20Joshua",
                            "ip": "192.168.1.20",
                            "macAddr": "AA:BB:CC:DD:EE:20",
                            "addressSource": "DHCP-IP",
                            "connectType": "Wireless",
                            "status": "1",
                        },
                        {
                            "hostName": "unknown",
                            "ip": "192.168.1.21",
                            "macAddr": "AA:BB:CC:DD:EE:21",
                            "addressSource": "DHCP-IP",
                            "connectType": "Ethernet",
                            "status": "1",
                        },
                    ],
                },
            )
        if path == "/1/Device/WiFi/Client":
            return httpx.Response(
                200,
                json={
                    "Client_List": [
                        {
                            "hostname": "iPhone%20de%20Joshua",
                            "mac": "AA:BB:CC:DD:EE:20",
                            "band": "5G",
                            "rssi": "-55",
                        }
                    ]
                },
            )
        if path.startswith("/1/Device/"):
            return httpx.Response(
                200,
                text="<html>login</html>",
                headers={"content-type": "text/html"},
            )
        return httpx.Response(404)

    async def scenario() -> None:
        provider = HitronProvider("192.168.1.1")
        provider._client = httpx.AsyncClient(  # noqa: SLF001 - inject deterministic transport
            base_url="http://192.168.1.1",
            transport=httpx.MockTransport(handler),
        )
        info = await provider.detect()
        assert info is not None
        assert info.model == "CHITA3.1 (1B)"
        assert await provider.authenticate(
            RouterCredentials(username="admin", password="secret")
        )
        clients = await provider.get_clients()
        assert len(clients) == 2
        iphone = next(client for client in clients if client.mac == "AA:BB:CC:DD:EE:20")
        assert iphone.hostname == "iPhone de Joshua"
        assert iphone.ip == "192.168.1.20"
        assert iphone.band == "5G"
        assert iphone.rssi == -55
        assert iphone.interface_type == "Wireless"
        assert iphone.active is True
        unnamed = next(client for client in clients if client.mac == "AA:BB:CC:DD:EE:21")
        assert unnamed.hostname is None
        assert info.error is None
        await provider.close()

    asyncio.run(scenario())


class _FakeHitron:
    """Stateful mock of the Hitron JSON API used by block/unblock tests."""

    def __init__(self) -> None:
        self.hosts: list[dict[str, object]] = [
            {
                "hostName": "iPhone%20de%20Joshua",
                "ip": "192.168.1.20",
                "macAddr": "AA:BB:CC:DD:EE:20",
                "addressSource": "DHCP-IP",
                "connectType": "Wireless",
                "status": "1",
                "appEnable": "TRUE",
                "action": "Resume",
            }
        ]
        self.wifi_clients: list[dict[str, object]] = [
            {
                "hostname": "iPhone%20de%20Joshua",
                "mac": "AA:BB:CC:DD:EE:20",
                "band": "5G",
                "rssi": "-55",
            }
        ]
        self.block_type = "Allow All"
        self.rules: list[dict[str, object]] = [
            {
                "hostName": "otro",
                "macAddr": "AA:BB:CC:DD:EE:99",
                "managed": "YES",
                "allowChange": True,
            }
        ]
        self.mesh = "0"
        self.ac_available = True
        self.csrf = "csrf-test-token"
        self.ac_writes: list[dict[str, object]] = []
        self.pause_writes: list[dict[str, object]] = []

    def _read_write_form(self, request: httpx.Request) -> dict[str, object]:
        form = parse_qs(request.content.decode("utf-8"))
        assert form["_method"] == ["PUT"]
        assert form["csrf"] == [self.csrf]
        assert request.headers.get("X-HTTP-Method-Override") == "PUT"
        assert request.headers.get("X-Requested-With") == "XMLHttpRequest"
        return json.loads(form["model"][0])

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        method = request.method
        if path == "/":
            return httpx.Response(200, text="<html>HitronEXT CHITA3.1</html>")
        if path == "/1/Device/CM/Version":
            return httpx.Response(
                200,
                json={"Model": "CHITA3.1 (1B)", "SoftwareVersion": "7.3.5.3.1b2"},
            )
        if path == "/1/Device/Users/Login" and method == "POST":
            return httpx.Response(200, json={"result": "success"})
        if path == "/1/Device/Users/CSRF":
            return httpx.Response(200, json={"errCode": "000", "CSRF": self.csrf})
        if path == "/1/Device/Hosts" and method == "GET":
            return httpx.Response(
                200,
                json={
                    "Hosts_List": self.hosts,
                    "HostNumberOfEntries": str(len(self.hosts)),
                },
            )
        if path == "/1/Device/WiFi/Client" and method == "GET":
            return httpx.Response(
                200,
                json={
                    "Client_List": self.wifi_clients,
                    "ClientNumberOfEntries": len(self.wifi_clients),
                },
            )
        if path == "/1/Device/WiFi/AccessControl/Status":
            if not self.ac_available:
                return httpx.Response(404)
            return httpx.Response(
                200,
                json={
                    "errCode": "000",
                    "blockType": self.block_type,
                    "MeshEnable": self.mesh,
                },
            )
        if path == "/1/Device/WiFi/AccessControl" and method == "GET":
            if not self.ac_available:
                return httpx.Response(404)
            return httpx.Response(
                200,
                json={
                    "errCode": "000",
                    "blockType": self.block_type,
                    "Rules_List": self.rules,
                },
            )
        if path == "/1/Device/WiFi/AccessControl" and method == "POST":
            model = self._read_write_form(request)
            self.ac_writes.append(model)
            self.block_type = str(model["blockType"])
            self.rules = [
                dict(item)
                for item in model["Rules_List"]  # type: ignore[union-attr]
                if isinstance(item, dict)
            ]
            return httpx.Response(200, json={"errCode": "000"})
        if path == "/1/Device/Hosts/Pause" and method == "POST":
            model = self._read_write_form(request)
            self.pause_writes.append(model)
            mac = str(model.get("macAddr", "")).upper()
            for host in self.hosts:
                if str(host.get("macAddr", "")).upper() == mac:
                    host["action"] = model["action"]
            return httpx.Response(200, json={"errCode": "000"})
        if path == "/1/Device/WiFi/SSIDs":
            return httpx.Response(
                200,
                json={
                    "errCode": "000",
                    "SSIDs_List": [
                        {
                            "ssidName": "LauNetwork1",
                            "passPhrase": "Clave%20Segura%21",
                            "band": "5G",
                            "authMode": "WPA2-Personal",
                            "wlsEnable": "ON",
                        },
                        {
                            "ssidName": "Invitados",
                            "passPhrase": "Otra%20Clave",
                            "band": "2.4G",
                            "authMode": "WPA2-Personal",
                            "wlsEnable": "OFF",
                        },
                    ],
                },
            )
        return httpx.Response(404)


async def _make_fake_provider(fake: _FakeHitron) -> HitronProvider:
    provider = HitronProvider("192.168.1.1")
    provider._client = httpx.AsyncClient(  # noqa: SLF001 - deterministic test transport
        base_url="http://192.168.1.1",
        transport=httpx.MockTransport(fake.handler),
    )
    assert await provider.detect() is not None
    assert await provider.authenticate(RouterCredentials(username="admin", password="secret"))
    return provider


def test_hitron_access_control_blocks_and_unblocks_with_readback() -> None:
    async def scenario() -> None:
        fake = _FakeHitron()
        provider = await _make_fake_provider(fake)
        clients = await provider.get_clients()
        assert len(clients) == 1
        assert clients[0].blocked is False
        assert provider.info is not None
        assert provider.info.supports_wifi_access_control is True
        assert provider.info.supports_pause is True
        assert provider.info.supports_block is True
        assert provider.info.supports_unblock is True

        assert await provider.block_client("AA:BB:CC:DD:EE:20") is True
        assert fake.block_type == "Block Listed"
        assert any(rule.get("macAddr") == "AA:BB:CC:DD:EE:20" for rule in fake.rules)
        assert any(rule.get("macAddr") == "AA:BB:CC:DD:EE:99" for rule in fake.rules)
        assert fake.ac_writes and fake.ac_writes[-1]["id"] == 1
        clients = await provider.get_clients()
        assert clients[0].blocked is True
        assert clients[0].block_method == "wifi-acl"

        assert await provider.unblock_client("AA:BB:CC:DD:EE:20") is True
        assert fake.block_type == "Block Listed"
        assert all(rule.get("macAddr") != "AA:BB:CC:DD:EE:20" for rule in fake.rules)
        assert any(rule.get("macAddr") == "AA:BB:CC:DD:EE:99" for rule in fake.rules)
        clients = await provider.get_clients()
        assert clients[0].blocked is False
        assert clients[0].block_method is None

        fake.block_type = "Allow Listed"
        fake.rules = [
            {
                "hostName": "iphone",
                "macAddr": "AA:BB:CC:DD:EE:20",
                "managed": "YES",
                "allowChange": True,
            }
        ]
        assert await provider.block_client("AA:BB:CC:DD:EE:20") is True
        assert fake.block_type == "Allow Listed"
        assert all(rule.get("macAddr") != "AA:BB:CC:DD:EE:20" for rule in fake.rules)
        clients = await provider.get_clients()
        assert clients[0].blocked is True
        assert clients[0].block_method == "wifi-acl"

        assert await provider.unblock_client("AA:BB:CC:DD:EE:20") is True
        assert any(rule.get("macAddr") == "AA:BB:CC:DD:EE:20" for rule in fake.rules)
        clients = await provider.get_clients()
        assert clients[0].blocked is False

        networks = await provider.get_wifi_networks()
        assert networks == [
            RouterWifiNetwork(
                ssid="LauNetwork1",
                password="Clave Segura!",
                security="WPA2-Personal",
                band="5G",
                enabled=True,
            ),
            RouterWifiNetwork(
                ssid="Invitados",
                password="Otra Clave",
                security="WPA2-Personal",
                band="2.4G",
                enabled=False,
            ),
        ]
        await provider.close()

    asyncio.run(scenario())


def test_hitron_pause_fallback_and_read_only_mesh() -> None:
    async def scenario() -> None:
        fake = _FakeHitron()
        fake.hosts[0]["connectType"] = "Ethernet"
        fake.hosts[0]["hostName"] = "PC%20Cable"
        fake.wifi_clients = []
        fake.ac_available = False
        provider = await _make_fake_provider(fake)
        clients = await provider.get_clients()
        assert clients[0].interface_type == "Ethernet"
        assert provider.info is not None
        assert provider.info.supports_pause is True
        assert provider.info.supports_wifi_access_control is False
        assert provider.info.supports_block is True

        assert await provider.block_client("AA:BB:CC:DD:EE:20") is True
        assert fake.pause_writes
        assert fake.pause_writes[-1]["action"] == "Pause"
        assert fake.pause_writes[-1]["id"] == "1"
        assert fake.hosts[0]["action"] == "Pause"
        clients = await provider.get_clients()
        assert clients[0].blocked is True
        assert clients[0].block_method == "pause"

        assert await provider.unblock_client("AA:BB:CC:DD:EE:20") is True
        assert fake.pause_writes[-1]["action"] == "Resume"
        clients = await provider.get_clients()
        assert clients[0].blocked is False

        fake.mesh = "1"
        fake.ac_available = True
        fake.hosts[0]["appEnable"] = "FALSE"
        clients = await provider.get_clients()
        assert provider.info is not None
        assert provider.info.supports_block is False
        with pytest.raises(RouterActionError):
            await provider.block_client("AA:BB:CC:DD:EE:20")
        await provider.close()

    asyncio.run(scenario())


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
