"""Targeted live name probing used by the device drawer."""

from __future__ import annotations

import asyncio

from scanwifi.collectors import (
    MdnsSignalCollector,
    NetbiosDnsCollector,
    PortBannerCollector,
    SnmpSignalCollector,
    SsdpSignalCollector,
    WsDiscoveryCollector,
)
from scanwifi.config import ScanConfig
from scanwifi.domain.interfaces import SignalCollector
from scanwifi.domain.models import HostCandidate, NetworkContext, Signal

CollectorEntry = tuple[str, SignalCollector]


def default_name_collectors() -> list[CollectorEntry]:
    """Return the active protocol collectors used for an on-demand name refresh."""
    return [
        ("mdns", MdnsSignalCollector()),
        ("ssdp", SsdpSignalCollector()),
        ("wsd", WsDiscoveryCollector()),
        ("netbios", NetbiosDnsCollector()),
        ("snmp", SnmpSignalCollector()),
        ("http", PortBannerCollector()),
    ]


async def probe_device_names(
    host: HostCandidate,
    context: NetworkContext,
    config: ScanConfig,
    collectors: list[CollectorEntry] | None = None,
) -> tuple[list[Signal], dict[str, str]]:
    """Run targeted collectors concurrently and return signals for one IP plus errors."""
    entries = collectors if collectors is not None else default_name_collectors()
    hosts = [host]
    results = await asyncio.gather(
        *(collector.collect(hosts, context, config) for _, collector in entries),
        return_exceptions=True,
    )
    signals: list[Signal] = []
    errors: dict[str, str] = {}
    seen: set[tuple[object, str, str]] = set()
    for (protocol, _), result in zip(entries, results, strict=True):
        if isinstance(result, BaseException):
            message = str(result) or result.__class__.__name__
            if protocol == "netbios":
                errors.update({"netbios": message, "llmnr": message, "rdns": message})
            elif protocol == "wsd":
                errors["wsd"] = message
            else:
                errors[protocol] = message
            continue
        for signal in result:
            if signal.ip != host.ip:
                continue
            key = (signal.source, signal.key, signal.value)
            if key in seen:
                continue
            seen.add(key)
            signals.append(signal)
    return signals, errors
