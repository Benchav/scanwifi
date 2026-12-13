"""mDNS / DNS-SD (Zeroconf) collector for Apple, Google Cast, Printers, and IoT metadata."""

from __future__ import annotations

import asyncio
import contextlib
from typing import Any

from zeroconf import IPVersion, ServiceStateChange, Zeroconf
from zeroconf.asyncio import AsyncServiceBrowser, AsyncServiceInfo, AsyncZeroconf

from scanwifi.config import ScanConfig
from scanwifi.domain.models import HostCandidate, NetworkContext, Signal, SignalType

MDNS_SERVICE_TYPES = [
    "_airplay._tcp.local.",
    "_raop._tcp.local.",
    "_companion-link._tcp.local.",
    "_apple-mobdev2._tcp.local.",
    "_googlecast._tcp.local.",
    "_androidtvremote2._tcp.local.",
    "_ipp._tcp.local.",
    "_ipps._tcp.local.",
    "_printer._tcp.local.",
    "_pdl-datastream._tcp.local.",
    "_smb._tcp.local.",
    "_ssh._tcp.local.",
    "_http._tcp.local.",
    "_hap._tcp.local.",
    "_spotify-connect._tcp.local.",
]


def _decode_txt_properties(raw_props: dict[bytes, bytes | None]) -> dict[str, str]:
    """Decode mDNS TXT binary key-value pairs cleanly."""
    decoded: dict[str, str] = {}
    for raw_k, raw_v in raw_props.items():
        key = raw_k.decode("utf-8", errors="ignore").strip()
        if not key:
            continue
        val = "" if raw_v is None else raw_v.decode("utf-8", errors="ignore").strip()
        decoded[key] = val
    return decoded


class MdnsSignalCollector:
    """Browses local mDNS services to extract hostnames, models, and device capabilities."""

    name = "mdns"

    async def collect(
        self,
        hosts: list[HostCandidate],
        context: NetworkContext,
        config: ScanConfig,
    ) -> list[Signal]:
        """Listen for mDNS announcements and map service records back to known host IPs."""
        del context
        if not config.enable_mdns:
            return []

        known_ips = {h.ip for h in hosts}
        discovered_items: list[tuple[str, str]] = []
        seen_pairs: set[tuple[str, str]] = set()
        signals: list[Signal] = []

        def on_state_change(
            zeroconf: Zeroconf,
            service_type: str,
            name: str,
            state_change: ServiceStateChange,
        ) -> None:
            del zeroconf
            if state_change in (ServiceStateChange.Added, ServiceStateChange.Updated):
                pair = (service_type, name)
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    discovered_items.append(pair)

        azc: AsyncZeroconf | None = None
        browser: AsyncServiceBrowser | None = None
        try:
            azc = AsyncZeroconf(ip_version=IPVersion.V4Only)
            browser = AsyncServiceBrowser(
                azc.zeroconf,
                MDNS_SERVICE_TYPES,
                handlers=[on_state_change],
            )
            await asyncio.sleep(config.effective_mdns_sec())

            async def inspect_service(service_type: str, name: str) -> None:
                if azc is None:
                    return
                info = AsyncServiceInfo(service_type, name)
                try:
                    loaded = await info.async_request(azc.zeroconf, 900)
                except Exception:
                    return
                if not loaded:
                    return
                addresses = info.parsed_addresses(IPVersion.V4Only)
                target_ips = [ip for ip in addresses if ip in known_ips]
                if not target_ips:
                    return

                txt = _decode_txt_properties(info.properties)
                server_name = (info.server or "").rstrip(".")
                clean_host = server_name[:-6] if server_name.endswith(".local") else server_name

                service_label = service_type.replace("._tcp.local.", "")
                for ip in target_ips:
                    meta: dict[str, Any] = {
                        "instance": name,
                        "port": info.port,
                        "txt": txt,
                    }
                    signals.append(
                        Signal(
                            ip=ip,
                            source=SignalType.MDNS,
                            key="service",
                            value=service_label,
                            metadata=meta,
                        )
                    )
                    if clean_host:
                        signals.append(
                            Signal(
                                ip=ip,
                                source=SignalType.MDNS,
                                key="hostname",
                                value=clean_host,
                            )
                        )

                    # Extract rich model / brand / friendly name hints from TXT
                    model_val = txt.get("model") or txt.get("am") or txt.get("md") or txt.get("ty")
                    if not model_val and txt.get("usb_MDL"):
                        model_val = txt["usb_MDL"]
                    if model_val:
                        signals.append(
                            Signal(
                                ip=ip,
                                source=SignalType.MDNS,
                                key="model",
                                value=model_val,
                                metadata={"service": service_label},
                            )
                        )

                    friendly_val = txt.get("fn")
                    if friendly_val:
                        signals.append(
                            Signal(
                                ip=ip,
                                source=SignalType.MDNS,
                                key="friendly_name",
                                value=friendly_val,
                            )
                        )

                    mfg_val = txt.get("usb_MFG") or txt.get("manufacturer")
                    if mfg_val:
                        signals.append(
                            Signal(
                                ip=ip,
                                source=SignalType.MDNS,
                                key="manufacturer",
                                value=mfg_val,
                            )
                        )

                    if txt.get("rpMd"):
                        signals.append(
                            Signal(
                                ip=ip,
                                source=SignalType.MDNS,
                                key="apple_model_code",
                                value=txt["rpMd"],
                            )
                        )

            await asyncio.gather(*(inspect_service(st, nm) for st, nm in discovered_items))
        except OSError:
            return signals
        finally:
            if browser is not None:
                with contextlib.suppress(Exception):
                    await browser.async_cancel()
            if azc is not None:
                with contextlib.suppress(Exception):
                    await azc.async_close()

        return signals
