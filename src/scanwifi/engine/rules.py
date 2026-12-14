"""Declarative classification rules, port signatures, and device model tables."""

from __future__ import annotations

from scanwifi.domain.models import DeviceCategory, OSFamily

TV_MANUFACTURERS: frozenset[str] = frozenset(
    {
        "lg",
        "lg electronics",
        "samsung",
        "sony",
        "rca",
        "tcl",
        "hisense",
        "vizio",
        "philips",
        "sharp",
        "insignia",
        "onn",
        "sanyo",
        "jvc",
        "element",
        "westinghouse",
        "toshiba",
        "panasonic",
        "skyworth",
    }
)

APPLE_MODEL_PREFIXES: tuple[tuple[str, str, OSFamily, DeviceCategory], ...] = (
    ("iPhone17,", "iPhone 16 Series", OSFamily.IOS, DeviceCategory.PHONE),
    ("iPhone16,", "iPhone 15 Series", OSFamily.IOS, DeviceCategory.PHONE),
    ("iPhone15,4", "iPhone 15", OSFamily.IOS, DeviceCategory.PHONE),
    ("iPhone15,5", "iPhone 15 Plus", OSFamily.IOS, DeviceCategory.PHONE),
    ("iPhone15,2", "iPhone 14 Pro", OSFamily.IOS, DeviceCategory.PHONE),
    ("iPhone15,3", "iPhone 14 Pro Max", OSFamily.IOS, DeviceCategory.PHONE),
    ("iPhone14,", "iPhone 13 / 14 Series", OSFamily.IOS, DeviceCategory.PHONE),
    ("iPhone13,", "iPhone 12 Series", OSFamily.IOS, DeviceCategory.PHONE),
    ("iPhone12,", "iPhone 11 Series", OSFamily.IOS, DeviceCategory.PHONE),
    ("iPhone", "iPhone", OSFamily.IOS, DeviceCategory.PHONE),
    ("iPad", "iPad", OSFamily.IOS, DeviceCategory.TABLET),
    ("AppleTV", "Apple TV", OSFamily.IOS, DeviceCategory.TV_BOX),
    ("MacBookPro", "MacBook Pro", OSFamily.MACOS, DeviceCategory.PC_LAPTOP),
    ("MacBookAir", "MacBook Air", OSFamily.MACOS, DeviceCategory.PC_LAPTOP),
    ("Macmini", "Mac mini", OSFamily.MACOS, DeviceCategory.PC_LAPTOP),
    ("MacPro", "Mac Pro", OSFamily.MACOS, DeviceCategory.PC_LAPTOP),
    ("iMac", "iMac", OSFamily.MACOS, DeviceCategory.PC_LAPTOP),
    ("AudioAccessory", "HomePod", OSFamily.IOS, DeviceCategory.IOT),
)

PORT_SIGNATURES: dict[int, tuple[OSFamily | None, int, DeviceCategory | None, int, str]] = {
    62078: (OSFamily.IOS, 80, DeviceCategory.PHONE, 60, "Puerto Apple lockdownd (62078)"),
    3389: (OSFamily.WINDOWS, 60, DeviceCategory.PC_LAPTOP, 45, "Puerto RDP Windows (3389)"),
    5985: (OSFamily.WINDOWS, 60, DeviceCategory.PC_LAPTOP, 40, "Puerto WinRM Windows (5985)"),
    5357: (OSFamily.WINDOWS, 45, DeviceCategory.PC_LAPTOP, 30, "Puerto WSDAPI Windows (5357)"),
    445: (OSFamily.WINDOWS, 25, DeviceCategory.PC_LAPTOP, 15, "Servicio SMB (445)"),
    5555: (OSFamily.ANDROID, 65, DeviceCategory.TV_BOX, 30, "Puerto Android ADB (5555)"),
    8008: (OSFamily.ANDROID, 25, DeviceCategory.TV_BOX, 45, "Servicio Google Cast (8008)"),
    8009: (OSFamily.ANDROID, 25, DeviceCategory.TV_BOX, 45, "Servicio Google Cast TLS (8009)"),
    7000: (None, 0, DeviceCategory.TV, 25, "Puerto AirPlay 2 (7000)"),
    9100: (OSFamily.EMBEDDED, 35, DeviceCategory.PRINTER, 80, "Puerto impresion JetDirect (9100)"),
    631: (OSFamily.EMBEDDED, 20, DeviceCategory.PRINTER, 65, "Servicio impresion IPP (631)"),
    515: (OSFamily.EMBEDDED, 25, DeviceCategory.PRINTER, 65, "Servicio impresion LPD (515)"),
    554: (OSFamily.EMBEDDED, 30, DeviceCategory.CAMERA, 60, "Stream RTSP (554)"),
    22: (OSFamily.LINUX, 25, None, 0, "Servicio SSH (22)"),
    548: (None, 0, DeviceCategory.NAS_SERVER, 35, "Apple Filing Protocol (548)"),
    1883: (OSFamily.EMBEDDED, 30, DeviceCategory.IOT, 55, "Broker MQTT (1883)"),
    5000: (None, 0, DeviceCategory.NAS_SERVER, 40, "Panel web NAS/UPnP (5000)"),
    5001: (None, 0, DeviceCategory.NAS_SERVER, 50, "Panel HTTPS NAS (5001)"),
    9090: (None, 0, DeviceCategory.NAS_SERVER, 25, "Panel de administracion (9090)"),
    32400: (None, 0, DeviceCategory.NAS_SERVER, 55, "Plex Media Server (32400)"),
}

KEYWORD_RULES: tuple[
    tuple[tuple[str, ...], OSFamily | None, int, DeviceCategory | None, int, str | None], ...
] = (
    (("iphone",), OSFamily.IOS, 75, DeviceCategory.PHONE, 75, "Apple"),
    (("ipad",), OSFamily.IOS, 75, DeviceCategory.TABLET, 75, "Apple"),
    (
        ("macbook", "imac", "mac mini", "macstudio"),
        OSFamily.MACOS,
        75,
        DeviceCategory.PC_LAPTOP,
        75,
        "Apple",
    ),
    (("apple tv", "appletv"), OSFamily.IOS, 65, DeviceCategory.TV_BOX, 80, "Apple"),
    (("roku",), OSFamily.EMBEDDED, 60, DeviceCategory.TV, 50, None),
    (
        (
            "chromecast",
            "mi box",
            "mibox",
            "shield tv",
            "android tv",
            "googletv",
            "fire tv",
            "tvbox",
            "tv box",
        ),
        OSFamily.ANDROID,
        55,
        DeviceCategory.TV_BOX,
        80,
        None,
    ),
    (
        (
            "webos",
            "tizen",
            "bravia",
            "smarttv",
            "smart tv",
            "samsung tv",
            "lg tv",
            "hisense",
            "tcl",
        ),
        OSFamily.EMBEDDED,
        35,
        DeviceCategory.TV,
        80,
        None,
    ),
    (
        (
            "laserjet",
            "deskjet",
            "officejet",
            "ecotank",
            "pixma",
            "brother",
            "epson",
            "canon",
            "printer",
            "impresora",
        ),
        OSFamily.EMBEDDED,
        30,
        DeviceCategory.PRINTER,
        80,
        None,
    ),
    (
        (
            "galaxy",
            "redmi",
            "poco",
            "xiaomi",
            "moto g",
            "motorola",
            "pixel",
            "oneplus",
            "oppo",
            "realme",
            "huawei",
        ),
        OSFamily.ANDROID,
        65,
        DeviceCategory.PHONE,
        70,
        None,
    ),
    (
        ("desktop-", "laptop-", "win10", "win11", "windows"),
        OSFamily.WINDOWS,
        65,
        DeviceCategory.PC_LAPTOP,
        65,
        None,
    ),
    (
        (
            "ubuntu",
            "debian",
            "fedora",
            "arch",
            "raspberry",
            "raspbian",
            "proxmox",
            "synology",
            "truenas",
        ),
        OSFamily.LINUX,
        65,
        DeviceCategory.NAS_SERVER,
        40,
        None,
    ),
    (
        ("playstation", "ps4", "ps5", "xbox", "nintendo", "switch"),
        OSFamily.EMBEDDED,
        60,
        DeviceCategory.CONSOLE,
        85,
        None,
    ),
    (
        ("hikvision", "dahua", "reolink", "tapo", "ezviz", "ipcam", "onvif"),
        OSFamily.EMBEDDED,
        55,
        DeviceCategory.CAMERA,
        80,
        None,
    ),
    (
        (
            "router",
            "gateway",
            "docsis",
            "hitron",
            "arris",
            "mikrotik",
            "openwrt",
            "ubiquiti",
            "unifi",
            "archer",
            "deco",
        ),
        OSFamily.EMBEDDED,
        45,
        DeviceCategory.ROUTER_AP,
        75,
        None,
    ),
    (
        ("esp32", "esp8266", "tuya", "sonoff", "shelly", "hue", "alexa", "echo", "nest"),
        OSFamily.EMBEDDED,
        55,
        DeviceCategory.IOT,
        75,
        None,
    ),
)

VENDOR_PRIORS: dict[str, tuple[OSFamily | None, int, DeviceCategory | None, int]] = {
    "Apple": (OSFamily.IOS, 20, None, 0),
    "Google": (OSFamily.ANDROID, 20, DeviceCategory.TV_BOX, 20),
    "Xiaomi": (OSFamily.ANDROID, 25, DeviceCategory.PHONE, 20),
    "Motorola": (OSFamily.ANDROID, 35, DeviceCategory.PHONE, 35),
    "OnePlus": (OSFamily.ANDROID, 40, DeviceCategory.PHONE, 40),
    "Huawei": (OSFamily.ANDROID, 25, DeviceCategory.PHONE, 20),
    "Samsung": (OSFamily.ANDROID, 15, DeviceCategory.PHONE, 10),
    "LG Electronics": (OSFamily.EMBEDDED, 20, DeviceCategory.TV, 30),
    "RCA": (OSFamily.EMBEDDED, 30, DeviceCategory.TV, 50),
    "Roku": (OSFamily.EMBEDDED, 55, DeviceCategory.TV_BOX, 55),
    "Epson": (OSFamily.EMBEDDED, 35, DeviceCategory.PRINTER, 60),
    "Brother": (OSFamily.EMBEDDED, 35, DeviceCategory.PRINTER, 60),
    "Canon": (OSFamily.EMBEDDED, 35, DeviceCategory.PRINTER, 55),
    "TP-Link": (OSFamily.EMBEDDED, 30, DeviceCategory.ROUTER_AP, 35),
    "Ubiquiti": (OSFamily.LINUX, 35, DeviceCategory.ROUTER_AP, 55),
    "MikroTik": (OSFamily.LINUX, 40, DeviceCategory.ROUTER_AP, 65),
    "Netgear": (OSFamily.EMBEDDED, 35, DeviceCategory.ROUTER_AP, 50),
    "Arris": (OSFamily.EMBEDDED, 40, DeviceCategory.ROUTER_AP, 60),
    "Technicolor": (OSFamily.EMBEDDED, 40, DeviceCategory.ROUTER_AP, 60),
    "D-Link": (OSFamily.EMBEDDED, 35, DeviceCategory.ROUTER_AP, 50),
    "Cisco-Linksys": (OSFamily.EMBEDDED, 35, DeviceCategory.ROUTER_AP, 55),
    "Raspberry Pi": (OSFamily.LINUX, 55, DeviceCategory.NAS_SERVER, 30),
    "Synology": (OSFamily.LINUX, 55, DeviceCategory.NAS_SERVER, 75),
    "Espressif": (OSFamily.EMBEDDED, 60, DeviceCategory.IOT, 70),
    "Tuya Smart": (OSFamily.EMBEDDED, 60, DeviceCategory.IOT, 70),
    "Philips Hue": (OSFamily.EMBEDDED, 60, DeviceCategory.IOT, 75),
    "Sonos": (OSFamily.EMBEDDED, 50, DeviceCategory.IOT, 65),
    "Hikvision": (OSFamily.EMBEDDED, 55, DeviceCategory.CAMERA, 70),
    "Dahua": (OSFamily.EMBEDDED, 55, DeviceCategory.CAMERA, 70),
    "Nintendo": (OSFamily.EMBEDDED, 60, DeviceCategory.CONSOLE, 80),
    "Sony PlayStation": (OSFamily.EMBEDDED, 60, DeviceCategory.CONSOLE, 80),
    "Microsoft Xbox": (OSFamily.EMBEDDED, 60, DeviceCategory.CONSOLE, 80),
    "Dell": (OSFamily.WINDOWS, 25, DeviceCategory.PC_LAPTOP, 45),
    "Lenovo": (OSFamily.WINDOWS, 25, DeviceCategory.PC_LAPTOP, 45),
    "HP": (None, 0, None, 0),
}


def resolve_apple_model(code: str) -> tuple[str, OSFamily, DeviceCategory] | None:
    """Resolve an Apple hardware identifier like `iPhone15,2` to readable model + OS + category."""
    cleaned = code.strip()
    for prefix, label, os_fam, category in APPLE_MODEL_PREFIXES:
        if cleaned.startswith(prefix):
            return f"{label} ({cleaned})", os_fam, category
    return None


VENDOR_ALIAS_PREFIXES: tuple[tuple[str, str], ...] = (
    ("samsung", "Samsung"),
    ("apple", "Apple"),
    ("xiaomi", "Xiaomi"),
    ("google", "Google"),
    ("motorola", "Motorola"),
    ("oneplus", "OnePlus"),
    ("huawei", "Huawei"),
    ("lg electronics", "LG Electronics"),
    ("roku", "Roku"),
    ("epson", "Epson"),
    ("seiko epson", "Epson"),
    ("brother", "Brother"),
    ("canon", "Canon"),
    ("tp-link", "TP-Link"),
    ("ubiquiti", "Ubiquiti"),
    ("mikrotik", "MikroTik"),
    ("netgear", "Netgear"),
    ("arris", "Arris"),
    ("technicolor", "Technicolor"),
    ("d-link", "D-Link"),
    ("cisco", "Cisco-Linksys"),
    ("linksys", "Cisco-Linksys"),
    ("raspberry pi", "Raspberry Pi"),
    ("synology", "Synology"),
    ("espressif", "Espressif"),
    ("tuya", "Tuya Smart"),
    ("philips", "Philips Hue"),
    ("sonos", "Sonos"),
    ("hikvision", "Hikvision"),
    ("dahua", "Dahua"),
    ("nintendo", "Nintendo"),
    ("sony interactive", "Sony PlayStation"),
    ("dell", "Dell"),
    ("lenovo", "Lenovo"),
    ("hewlett", "HP"),
    ("hp inc", "HP"),
    ("asus", "Asus"),
    ("intel", "Intel"),
    ("realtek", "Realtek"),
)


def normalize_vendor_key(raw_vendor: str) -> str:
    """Map verbose Wireshark/IEEE legal company names to canonical VENDOR_PRIORS keys."""
    lowered = raw_vendor.strip().lower()
    for token, canonical in VENDOR_ALIAS_PREFIXES:
        if token in lowered:
            return canonical
    return raw_vendor.strip()


def shorten_vendor_display(raw_vendor: str) -> str:
    """Format verbose OUI vendor names concisely for clean table rendering."""
    canonical = normalize_vendor_key(raw_vendor)
    if canonical != raw_vendor.strip():
        return canonical
    cleaned = raw_vendor.strip()
    for suffix in (
        " Co., Ltd.",
        " Co.,Ltd.",
        " Co.,Ltd",
        " Co., Ltd",
        " Corporation",
        " Corp.",
        " Inc.",
        " Ltd.",
        " Limited",
        " Technology",
        " Technologies",
    ):
        if cleaned.lower().endswith(suffix.lower()):
            cleaned = cleaned[: -len(suffix)].strip(" ,.")
    return cleaned or raw_vendor.strip()
