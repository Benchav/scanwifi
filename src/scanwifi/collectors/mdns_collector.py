"""mDNS / DNS-SD (Zeroconf) collector for Apple, Google Cast, Roku, Printers, and IoT metadata."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
from typing import TYPE_CHECKING, Any

from scanwifi.config import ScanConfig
from scanwifi.domain.models import HostCandidate, NetworkContext, Signal, SignalType

if TYPE_CHECKING:
    from zeroconf import ServiceStateChange, Zeroconf
    from zeroconf.asyncio import AsyncServiceBrowser, AsyncZeroconf

MDNS_SERVICE_TYPES = [
    "_services._dns-sd._udp.local.",
    "_airplay._tcp.local.",
    "_raop._tcp.local.",
    "_companion-link._tcp.local.",
    "_apple-mobdev2._tcp.local.",
    "_mediaremotetv._tcp.local.",
    "_sleep-proxy._udp.local.",
    "_homekit._tcp.local.",
    "_hap._tcp.local.",
    "_matter._tcp.local.",
    "_googlecast._tcp.local.",
    "_googlezone._tcp.local.",
    "_androidtvremote2._tcp.local.",
    "_androidtvremote._tcp.local.",
    "_samsungmsf._tcp.local.",
    "_samsungmsf._udp.local.",
    "_viziocast._tcp.local.",
    "_roku-rcp._tcp.local.",
    "_roku-ecp._tcp.local.",
    "_amzn-wplay._tcp.local.",
    "_amzn-wplay._udp.local.",
    "_amzn._tcp.local.",
    "_ipp._tcp.local.",
    "_ipps._tcp.local.",
    "_printer._tcp.local.",
    "_pdl-datastream._tcp.local.",
    "_uscan._tcp.local.",
    "_scanner._tcp.local.",
    "_smb._tcp.local.",
    "_ssh._tcp.local.",
    "_workstation._tcp.local.",
    "_device-info._tcp.local.",
    "_http._tcp.local.",
    "_esphomelib._tcp.local.",
    "_sonos._tcp.local.",
    "_spotify-connect._tcp.local.",
    "_hue._tcp.local.",
    "_mqtt._tcp.local.",
    "_home-assistant._tcp.local.",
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


def _extract_instance_label(instance_name: str, service_type: str) -> str | None:
    """Extract readable instance prefix from `ChavLau._airplay._tcp.local.`."""
    suffix = f".{service_type}"
    if instance_name.endswith(suffix):
        prefix = instance_name[: -len(suffix)].strip()
        # Ignore pure UUID instance names (e.g. Spotify Connect GUIDs)
        if prefix and len(prefix) < 40 and prefix.count("-") < 4:
            if "@" in prefix:
                # RAOP instances use `MAC@FriendlyName`
                prefix = prefix.split("@", 1)[1].strip()
            return prefix or None
    return None


class MdnsSignalCollector:
    """Browses local mDNS services to extract hostnames, models, and device capabilities."""

    name = "mdns"

    async def collect(
        self,
        hosts: list[HostCandidate],
        context: NetworkContext,
        config: ScanConfig,
    ) -> list[Signal]:
        """Listen for mDNS announcements across the active subnet."""
        del hosts
        if not config.enable_mdns:
            return []

        try:
            from zeroconf import IPVersion, ServiceStateChange
            from zeroconf.asyncio import AsyncServiceBrowser, AsyncServiceInfo, AsyncZeroconf
        except (ImportError, OSError):
            # Extension modules without signature can be blocked by Smart App Control.
            return []

        subnet = ipaddress.IPv4Network(context.subnet_cidr, strict=False)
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
                if service_type == "_services._dns-sd._udp.local.":
                    return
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
                if azc is None or service_type == "_services._dns-sd._udp.local.":
                    return
                try:
                    info = AsyncServiceInfo(service_type, name)
                    loaded = await info.async_request(azc.zeroconf, 900)
                except Exception:
                    return
                if not loaded:
                    return
                addresses = info.parsed_addresses(IPVersion.V4Only)
                target_ips = [ip for ip in addresses if ipaddress.IPv4Address(ip) in subnet]
                if not target_ips:
                    return

                txt = _decode_txt_properties(info.properties)
                server_name = (info.server or "").rstrip(".")
                clean_host = server_name[:-6] if server_name.endswith(".local") else server_name

                service_label = service_type.replace("._tcp.local.", "")
                instance_label = _extract_instance_label(name, service_type)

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

                    friendly_val = (
                        txt.get("fn")
                        or txt.get("name")
                        or txt.get("n")
                        or txt.get("nickname")
                        or instance_label
                    )
                    if friendly_val:
                        signals.append(
                            Signal(
                                ip=ip,
                                source=SignalType.MDNS,
                                key="friendly_name",
                                value=friendly_val,
                                metadata={"service": service_label},
                            )
                        )

                    mfg_val = (
                        txt.get("usb_MFG")
                        or txt.get("manufacturer")
                        or txt.get("mf")
                    )
                    if mfg_val:
                        signals.append(
                            Signal(
                                ip=ip,
                                source=SignalType.MDNS,
                                key="manufacturer",
                                value=mfg_val,
                            )
                        )

                    integrator_val = txt.get("integrator")
                    if integrator_val:
                        signals.append(
                            Signal(
                                ip=ip,
                                source=SignalType.MDNS,
                                key="integrator",
                                value=integrator_val,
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
