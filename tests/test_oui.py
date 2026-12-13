"""Unit tests for MAC normalization, LAA randomization detection, and OUI lookup."""

from __future__ import annotations

from pathlib import Path

from scanwifi.collectors.oui_collector import load_oui_database, lookup_vendor
from scanwifi.discovery.arp_table import is_randomized_mac, normalize_mac


def test_normalize_mac_formats() -> None:
    assert normalize_mac("aa-bb-cc-dd-ee-ff") == "AA:BB:CC:DD:EE:FF"
    assert normalize_mac("00:1c:62:11:22:33") == "00:1C:62:11:22:33"
    assert normalize_mac("FF:FF:FF:FF:FF:FF") is None
    assert normalize_mac("01:00:5E:00:00:FB") is None
    assert normalize_mac("invalid") is None


def test_randomized_mac_detection() -> None:
    # Bit 1 (0x02) of first byte set -> Locally Administered Address (randomized)
    assert is_randomized_mac("02:11:22:33:44:55") is True
    assert is_randomized_mac("DA:A1:19:00:11:22") is True
    # Globally unique Apple OUI (A4 = 10100100 -> bit 0x02 is 0)
    assert is_randomized_mac("A4:83:E7:11:22:33") is False


def test_lookup_vendor_builtin_and_cache(tmp_path: Path) -> None:
    cache = tmp_path / "oui.json"
    cache.write_text('{"AABBCC": "Custom Lab Vendor"}', encoding="utf-8")
    db = load_oui_database(cache)

    vendor, randomized = lookup_vendor("A4:83:E7:12:34:56", db)
    assert vendor == "Apple"
    assert randomized is False

    custom_vendor, _ = lookup_vendor("AA:BB:CC:00:00:01", db)
    assert custom_vendor == "Custom Lab Vendor"

    laa_vendor, laa_flag = lookup_vendor("02:00:00:11:22:33", db)
    assert laa_vendor is None
    assert laa_flag is True
