"""Tests for protocol-by-protocol name diagnostics and live name enrichment."""

from __future__ import annotations

from scanwifi.domain.models import (
    DeviceProfile,
    NameCandidate,
    NameProbeStatus,
    Signal,
    SignalType,
)
from scanwifi.engine.name_diagnostics import (
    apply_name_signals,
    build_name_diagnostics,
    name_candidates_from_signals,
)


def test_generic_mdns_name_is_reported_as_generic_not_visible() -> None:
    profile = DeviceProfile(
        ip="192.168.1.7",
        mac="36:F3:B3:B3:B9:D9",
        mac_randomized=True,
        raw_signals=[
            Signal(
                ip="192.168.1.7",
                source=SignalType.MDNS,
                key="hostname",
                value="Android",
            )
        ],
        name_candidates=[NameCandidate(value="Android", source="mdns", weight=86)],
    )
    diagnostics = {item.protocol: item for item in build_name_diagnostics(profile)}
    assert profile.display_name is None
    assert diagnostics["mdns"].status == NameProbeStatus.GENERIC
    assert diagnostics["mdns"].value == "Android"
    assert "genérico" in diagnostics["mdns"].detail
    assert diagnostics["netbios"].status == NameProbeStatus.EMPTY
    assert diagnostics["router"].status == NameProbeStatus.SKIPPED
    assert diagnostics["http"].status == NameProbeStatus.EMPTY
    assert diagnostics["netbios"].detail == "Sin respuesta NetBIOS."
    assert "manual" not in diagnostics

    auto_named = DeviceProfile(
        ip="192.168.1.48",
        mac="E4:AA:EA:62:65:21",
        alias="jb-2",
        display_name="jb-2",
        name_source="mdns",
    )
    auto_diags = {item.protocol: item for item in build_name_diagnostics(auto_named)}
    assert "manual" not in auto_diags


def test_router_diagnostic_uses_real_hostname_or_reports_absence() -> None:
    profile = DeviceProfile(
        ip="192.168.1.20",
        mac="AA:BB:CC:DD:EE:20",
        router_hostname="iPhone de Joshua",
        router_source="hitron",
    )
    found = {item.protocol: item for item in build_name_diagnostics(profile, router_has_data=True)}
    assert found["router"].status == NameProbeStatus.FOUND
    assert found["router"].value == "iPhone de Joshua"

    unnamed = DeviceProfile(ip="192.168.1.21", mac="AA:BB:CC:DD:EE:21")
    empty = {item.protocol: item for item in build_name_diagnostics(unnamed, router_has_data=True)}
    assert empty["router"].status == NameProbeStatus.EMPTY


def test_apply_name_signals_upgrades_unnamed_device_and_preserves_manual_alias() -> None:
    profile = DeviceProfile(ip="192.168.1.30", mac="AA:BB:CC:DD:EE:30")
    signals = [
        Signal(
            ip="192.168.1.30",
            source=SignalType.MDNS,
            key="friendly_name",
            value="TV Sala",
        )
    ]
    assert name_candidates_from_signals(signals)[0].value == "TV Sala"
    assert apply_name_signals(profile, signals) is True
    assert profile.display_name == "TV Sala"
    assert profile.name_source == "mdns"
    assert profile.hostname == "TV Sala"

    manual = DeviceProfile(
        ip="192.168.1.31",
        mac="AA:BB:CC:DD:EE:31",
        alias="Equipo de Ana",
        display_name="Equipo de Ana",
        name_source="manual",
    )
    apply_name_signals(
        manual,
        [
            Signal(
                ip="192.168.1.31",
                source=SignalType.MDNS,
                key="hostname",
                value="Otro-Nombre",
            )
        ],
    )
    assert manual.display_name == "Equipo de Ana"
    assert manual.name_source == "manual"
