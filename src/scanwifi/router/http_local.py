"""Helpers for safe local-only HTTP router adapters."""

from __future__ import annotations

import ipaddress
from urllib.parse import urlparse

LOCAL_SUFFIXES = (".local", ".lan", ".home", ".internal", ".arpa")


def gateway_host(value: str) -> str:
    """Return a bare host from a gateway IP/hostname or base URL."""

    if "://" in value:
        parsed = urlparse(value)
        return parsed.hostname or value
    return value.strip().strip("[]")


def normalize_base_url(value: str) -> str | None:
    """Normalize an http(s) base URL without embedded credentials."""

    candidate = value.strip()
    if not candidate:
        return None
    if "://" not in candidate:
        candidate = "http://" + candidate
    parsed = urlparse(candidate)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    if parsed.username or parsed.password:
        return None
    return candidate.rstrip("/")


def is_private_host(host: str) -> bool:
    """Return True only for localhost, private/link-local IPs or local names."""

    lowered = host.lower().strip("[]")
    if lowered == "localhost":
        return True
    try:
        address = ipaddress.ip_address(lowered)
    except ValueError:
        return lowered.endswith(LOCAL_SUFFIXES) or "." not in lowered
    return bool(address.is_private or address.is_loopback or address.is_link_local)


def allowed_local_url(url: str) -> bool:
    """Reject non-http(s), credentialed or non-local/private URLs."""

    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    if parsed.username or parsed.password:
        return False
    return is_private_host(parsed.hostname)
