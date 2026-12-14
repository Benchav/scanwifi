"""Unit tests for multi-protocol device classification and OS/category scoring."""

from __future__ import annotations

from scanwifi.domain.models import (
    ConfidenceLevel,
    DeviceCategory,
    HostCandidate,
    OSFamily,
    Signal,
    SignalType,
)
from scanwifi.engine.classifier import DeviceClassifier


def test_classify_iphone_with_randomized_mac() -> None:
    classifier = DeviceClassifier()
    host = HostCandidate(ip="192.168.1.21", mac="DA:A1:19:22:33:44", ttl=64)
    signals = [
        Signal(ip=host.ip, source=SignalType.OUI, key="mac_randomized", value="true"),
        Signal(ip=host.ip, source=SignalType.MDNS, key="service", value="_apple-mobdev2"),
        Signal(ip=host.ip, source=SignalType.MDNS, key="apple_model_code", value="iPhone15,2"),
        Signal(ip=host.ip, source=SignalType.MDNS, key="hostname", value="iPhone-de-Ana"),
        Signal(ip=host.ip, source=SignalType.PORT_BANNER, key="open_port", value="62078"),
    ]
    profile = classifier.classify(host, signals)
    assert profile.mac_randomized is True
    assert profile.os_family == OSFamily.IOS
    assert profile.category == DeviceCategory.PHONE
    assert profile.brand == "Apple"
    assert profile.model == "iPhone 14 Pro (iPhone15,2)"
    assert profile.hostname == "iPhone-de-Ana"
    assert profile.display_name == "iPhone-de-Ana"
    assert profile.name_source == "mdns"
    assert profile.confidence == ConfidenceLevel.HIGH


def test_classify_android_tv_box() -> None:
    classifier = DeviceClassifier()
    host = HostCandidate(ip="192.168.1.33", mac="50:64:2B:AA:BB:CC", ttl=64)
    signals = [
        Signal(ip=host.ip, source=SignalType.OUI, key="vendor", value="Xiaomi"),
        Signal(ip=host.ip, source=SignalType.MDNS, key="service", value="_googlecast"),
        Signal(ip=host.ip, source=SignalType.MDNS, key="model", value="Mi Box S"),
        Signal(ip=host.ip, source=SignalType.MDNS, key="friendly_name", value="TV Box Sala"),
        Signal(ip=host.ip, source=SignalType.PORT_BANNER, key="open_port", value="8008"),
        Signal(ip=host.ip, source=SignalType.PORT_BANNER, key="open_port", value="5555"),
    ]
    profile = classifier.classify(host, signals)
    assert profile.os_family == OSFamily.ANDROID
    assert profile.category == DeviceCategory.TV_BOX
    assert profile.brand == "Xiaomi"
    assert profile.model == "Mi Box S"
    assert profile.hostname == "TV Box Sala"
    assert profile.confidence == ConfidenceLevel.HIGH


def test_classify_lg_smart_tv_via_ssdp() -> None:
    classifier = DeviceClassifier()
    host = HostCandidate(ip="192.168.1.40", mac="78:5D:90:11:22:33")
    signals = [
        Signal(ip=host.ip, source=SignalType.OUI, key="vendor", value="LG Electronics"),
        Signal(ip=host.ip, source=SignalType.SSDP, key="manufacturer", value="LG Electronics"),
        Signal(ip=host.ip, source=SignalType.SSDP, key="model_name", value="OLED55C2PSA"),
        Signal(ip=host.ip, source=SignalType.SSDP, key="friendly_name", value="[LG] webOS TV"),
        Signal(
            ip=host.ip,
            source=SignalType.SSDP,
            key="device_type",
            value="urn:schemas-upnp-org:device:MediaRenderer:1",
        ),
    ]
    profile = classifier.classify(host, signals)
    assert profile.category == DeviceCategory.TV
    assert profile.brand == "LG Electronics"
    assert profile.model == "OLED55C2PSA"


def test_classify_hp_printer() -> None:
    classifier = DeviceClassifier()
    host = HostCandidate(ip="192.168.1.60", mac="3C:52:82:10:20:30")
    signals = [
        Signal(ip=host.ip, source=SignalType.OUI, key="vendor", value="HP"),
        Signal(ip=host.ip, source=SignalType.MDNS, key="service", value="_ipp"),
        Signal(ip=host.ip, source=SignalType.MDNS, key="model", value="HP LaserJet Pro M404"),
        Signal(ip=host.ip, source=SignalType.PORT_BANNER, key="open_port", value="9100"),
        Signal(ip=host.ip, source=SignalType.PORT_BANNER, key="open_port", value="631"),
    ]
    profile = classifier.classify(host, signals)
    assert profile.category == DeviceCategory.PRINTER
    assert profile.brand == "HP"
    assert profile.model == "HP LaserJet Pro M404"
    assert profile.confidence == ConfidenceLevel.HIGH


def test_classify_windows_and_linux_hosts() -> None:
    classifier = DeviceClassifier()

    win_host = HostCandidate(ip="192.168.1.10", mac="00:14:22:01:02:03", ttl=128)
    win_signals = [
        Signal(ip=win_host.ip, source=SignalType.OUI, key="vendor", value="Dell"),
        Signal(ip=win_host.ip, source=SignalType.NETBIOS, key="hostname", value="DESKTOP-CASA"),
        Signal(ip=win_host.ip, source=SignalType.PORT_BANNER, key="open_port", value="445"),
        Signal(ip=win_host.ip, source=SignalType.PORT_BANNER, key="open_port", value="3389"),
        Signal(ip=win_host.ip, source=SignalType.TTL, key="ttl", value="128"),
    ]
    win_profile = classifier.classify(win_host, win_signals)
    assert win_profile.os_family == OSFamily.WINDOWS
    assert win_profile.category == DeviceCategory.PC_LAPTOP

    linux_host = HostCandidate(ip="192.168.1.70", mac="DC:A6:32:11:22:33", ttl=64)
    linux_signals = [
        Signal(ip=linux_host.ip, source=SignalType.OUI, key="vendor", value="Raspberry Pi"),
        Signal(ip=linux_host.ip, source=SignalType.PORT_BANNER, key="open_port", value="22"),
        Signal(
            ip=linux_host.ip,
            source=SignalType.PORT_BANNER,
            key="banner_22",
            value="SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13",
        ),
        Signal(ip=linux_host.ip, source=SignalType.TTL, key="ttl", value="64"),
    ]
    linux_profile = classifier.classify(linux_host, linux_signals)
    assert linux_profile.os_family == OSFamily.LINUX
    assert linux_profile.brand == "Raspberry Pi"


def test_classify_rca_roku_tv_with_airplay_not_ios() -> None:
    classifier = DeviceClassifier()
    host = HostCandidate(ip="192.168.1.4", mac="24:3F:75:FE:8F:C1", ttl=64)
    signals = [
        Signal(ip=host.ip, source=SignalType.MDNS, key="service", value="_airplay"),
        Signal(ip=host.ip, source=SignalType.MDNS, key="friendly_name", value="ChavLau"),
        Signal(ip=host.ip, source=SignalType.MDNS, key="manufacturer", value="RCA"),
        Signal(ip=host.ip, source=SignalType.MDNS, key="model", value="LD08X"),
        Signal(ip=host.ip, source=SignalType.MDNS, key="integrator", value="Roku"),
        Signal(ip=host.ip, source=SignalType.PORT_BANNER, key="open_port", value="7000"),
        Signal(ip=host.ip, source=SignalType.TTL, key="ttl", value="64"),
    ]
    profile = classifier.classify(host, signals)
    assert profile.os_family == OSFamily.EMBEDDED
    assert profile.category == DeviceCategory.TV
    assert profile.brand == "RCA"
    assert profile.model == "LD08X (Roku)"
    assert profile.hostname == "ChavLau"
    assert profile.display_name == "ChavLau"
    assert profile.name_source == "mdns"


def test_classify_samsung_oui_and_randomized_mobile() -> None:
    classifier = DeviceClassifier()

    samsung_host = HostCandidate(ip="192.168.1.155", mac="60:A4:D0:2B:9D:24")
    samsung_signals = [
        Signal(
            ip=samsung_host.ip,
            source=SignalType.OUI,
            key="vendor",
            value="Samsung Electronics Co.,Ltd",
        ),
    ]
    samsung_profile = classifier.classify(samsung_host, samsung_signals)
    assert samsung_profile.brand == "Samsung"
    assert samsung_profile.os_family == OSFamily.ANDROID
    assert samsung_profile.category == DeviceCategory.PHONE

    mobile_host = HostCandidate(ip="192.168.1.157", mac="1E:B0:4C:DF:30:F5", ttl=64)
    mobile_signals = [
        Signal(ip=mobile_host.ip, source=SignalType.OUI, key="mac_randomized", value="true"),
        Signal(ip=mobile_host.ip, source=SignalType.TTL, key="ttl", value="64"),
    ]
    mobile_profile = classifier.classify(mobile_host, mobile_signals)
    assert mobile_profile.os_family == OSFamily.MOBILE
    assert mobile_profile.category == DeviceCategory.PHONE
