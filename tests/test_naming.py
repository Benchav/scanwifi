"""Unit tests for device-name normalization, ranking, and manual aliases."""

from __future__ import annotations

from scanwifi.domain.models import NameCandidate
from scanwifi.engine.naming import (
    add_manual_candidate,
    clean_name,
    is_generic_name,
    is_probable_generated_label,
    name_score,
    rank_name_candidates,
    select_display_name,
)


def test_clean_name_strips_local_and_fqdn_suffixes() -> None:
    assert clean_name("ChavLau.local.") == "ChavLau"
    assert clean_name("JB.ht.home") == "JB"
    assert clean_name("  TV   Sala  ") == "TV Sala"
    assert clean_name("") is None


def test_generic_upnp_labels_are_rejected() -> None:
    assert is_generic_name("WPS Access Point")
    assert is_generic_name("Unspecified")
    assert is_generic_name("Iniciar sesión")
    assert is_generic_name("aa:bb:cc:dd:ee:ff")
    assert is_generic_name("550e8400-e29b-41d4-a716-446655440000")
    assert not is_generic_name("ChavLau")
    assert not is_generic_name("TIC-MCHAVEZ")
    assert not is_generic_name("JB")


def test_rank_prefers_friendly_name_over_technical_hostname() -> None:
    candidates = [
        NameCandidate(value="X029004RENM9", source="mdns", weight=86),
        NameCandidate(value="ChavLau", source="ssdp", weight=94),
        NameCandidate(value="WPS Access Point", source="ssdp", weight=94),
    ]
    display, source, ranked = select_display_name(candidates)
    assert display == "ChavLau"
    assert source == "ssdp"
    assert ranked[0].value == "ChavLau"
    assert all(
        candidate.value != "WPS Access Point" or name_score(candidate) < 0
        for candidate in ranked
    )


def test_manual_alias_outranks_everything() -> None:
    candidates = add_manual_candidate(
        [NameCandidate(value="ChavLau", source="mdns", weight=98)],
        "TV de la sala",
    )
    display, source, _ = select_display_name(candidates)
    assert display == "TV de la sala"
    assert source == "manual"


def test_rank_deduplicates_same_name_from_multiple_sources() -> None:
    candidates = [
        NameCandidate(value="ChavLau.local", source="mdns", weight=98),
        NameCandidate(value="ChavLau", source="ssdp", weight=94),
    ]
    ranked = rank_name_candidates(candidates)
    assert [item.value for item in ranked].count("ChavLau") == 1


def test_legacy_generated_labels_are_detected() -> None:
    assert is_probable_generated_label("Dispositivo 192.168.1.7")
    assert is_probable_generated_label("Router principal")
    assert is_probable_generated_label("Hui Zhou Gaoshengda Desconocido")
    assert is_probable_generated_label("Intel Desconocido")
    assert is_probable_generated_label("Samsung Telefono")
    assert not is_probable_generated_label("ChavLau")
    assert not is_probable_generated_label("TV Sala")
    assert not is_probable_generated_label("TIC-MCHAVEZ")
