"""Unit tests for SSDP XML, NetBIOS NBSTAT, and ARP table parsers."""

from __future__ import annotations

import ipaddress

from scanwifi.collectors.netbios_dns_collector import (
    _build_ptr_query,
    parse_nbstat_response,
    parse_ptr_response,
)
from scanwifi.collectors.snmp_collector import parse_snmp_octet_string
from scanwifi.collectors.ssdp_collector import parse_upnp_xml
from scanwifi.collectors.ws_discovery_collector import parse_wsd_response
from scanwifi.discovery.arp_table import _parse_arp_output


def test_parse_upnp_xml_valid() -> None:
    xml = """<?xml version="1.0"?>
    <root xmlns="urn:schemas-upnp-org:device-1-0">
      <device>
        <deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>
        <friendlyName>[LG] webOS TV OLED55C2</friendlyName>
        <manufacturer>LG Electronics</manufacturer>
        <modelName>OLED55C2PSA</modelName>
        <modelNumber>55C2</modelNumber>
        <UDN>uuid:12345678-abcd-ef00-1234-56789abcdef0</UDN>
      </device>
    </root>
    """
    parsed = parse_upnp_xml(xml)
    assert parsed["manufacturer"] == "LG Electronics"
    assert parsed["model_name"] == "OLED55C2PSA"
    assert parsed["friendly_name"] == "[LG] webOS TV OLED55C2"
    assert "MediaRenderer" in parsed["device_type"]
    assert parsed["udn"].startswith("uuid:")


def test_parse_upnp_xml_rejects_doctype() -> None:
    malicious = (
        '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root/>'
    )
    assert parse_upnp_xml(malicious) == {}


def test_parse_arp_output_windows_and_linux() -> None:
    win_output = """
    Interfaz: 192.168.1.50 --- 0x9
      Direccion de Internet          Direccion fisica      Tipo
      192.168.1.1           10-fe-ed-11-22-33     dinamico
      192.168.1.25          a4-83-e7-44-55-66     dinamico
      192.168.1.255         ff-ff-ff-ff-ff-ff     estatico
      224.0.0.22            01-00-5e-00-00-16     estatico
    """
    subnet = ipaddress.IPv4Network("192.168.1.0/24")
    parsed = _parse_arp_output(win_output, subnet)
    assert parsed == {
        "192.168.1.1": "10:FE:ED:11:22:33",
        "192.168.1.25": "A4:83:E7:44:55:66",
    }


def test_parse_nbstat_response() -> None:
    # Build minimal valid NBSTAT response: 56 bytes header + 1 name entry (18 bytes)
    header = b"\x00" * 56 + b"\x01"
    name_padded = b"DESKTOP-OFICINA"[:15].ljust(15, b" ")
    entry = name_padded + b"\x00" + b"\x00\x00"
    machine, workgroup = parse_nbstat_response(header + entry)
    assert machine == "DESKTOP-OFICINA"
    assert workgroup is None


def test_parse_wsd_response() -> None:
    xml = """<?xml version="1.0" encoding="utf-8"?>
    <soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"
                   xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery">
      <soap:Body>
        <wsd:ProbeMatches>
          <wsd:ProbeMatch>
            <wsd:Types>dn:NetworkVideoTransmitter</wsd:Types>
            <wsd:Scopes>onvif://www.onvif.org/hardware/DS-2CD2143G2</wsd:Scopes>
          </wsd:ProbeMatch>
        </wsd:ProbeMatches>
      </soap:Body>
    </soap:Envelope>
    """
    parsed = parse_wsd_response(xml)
    assert "NetworkVideoTransmitter" in parsed["types"]
    assert parsed["onvif_hint"] == "DS-2CD2143G2"


def test_parse_ptr_and_snmp_helpers() -> None:
    query = _build_ptr_query("192.168.1.20")
    assert b"in-addr" in query

    # Minimal DNS PTR response pointing to "iPhone-Juan.local"
    header = b"\x00\x00\x84\x00\x00\x00\x00\x01\x00\x00\x00\x00"
    owner = b"\x0220\x011\x03168\x03192\x07in-addr\x04arpa\x00"
    rdata = b"\x0biPhone-Juan\x05local\x00"
    rr = b"\x00\x0c\x00\x01\x00\x00\x00\x3c" + len(rdata).to_bytes(2, "big") + rdata
    assert parse_ptr_response(header + owner + rr) == "iPhone-Juan"

    # Minimal SNMPv1 GetResponse with OCTET STRING "HP LaserJet"
    val = b"HP LaserJet"
    varbind = (
        b"\x30" + bytes([4 + 2 + len(val)]) + b"\x06\x02\x2b\x06\x04" + bytes([len(val)]) + val
    )
    vblist = b"\x30" + bytes([len(varbind)]) + varbind
    pdu_body = b"\x02\x01\x01\x02\x01\x00\x02\x01\x00" + vblist
    pdu = b"\xa2" + bytes([len(pdu_body)]) + pdu_body
    msg_body = b"\x02\x01\x00\x04\x06public" + pdu
    snmp_pkt = b"\x30" + bytes([len(msg_body)]) + msg_body
    assert parse_snmp_octet_string(snmp_pkt) == "HP LaserJet"
