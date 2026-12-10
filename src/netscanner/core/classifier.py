"""Intelligente Heuristik zur Gerätetyp-Erkennung anhand von OUI, Ports, Hostname und OS."""

from __future__ import annotations

import re
from collections import defaultdict

from ..models.device import DeviceType, HostInfo


# Gewichtete Port-Regeln: Portnummer -> (DeviceType, Punkte, Beschreibung)
_PORT_RULES: dict[int, tuple[DeviceType, int, str]] = {
    # Smart-TV / Streaming / Media
    8008: (DeviceType.SMART_TV_MEDIA, 65, "Port 8008 (Chromecast/Cast)"),
    8009: (DeviceType.SMART_TV_MEDIA, 65, "Port 8009 (Chromecast/Cast)"),
    8060: (DeviceType.SMART_TV_MEDIA, 65, "Port 8060 (Roku ECP)"),
    7000: (DeviceType.SMART_TV_MEDIA, 50, "Port 7000 (AirPlay)"),
    7100: (DeviceType.SMART_TV_MEDIA, 45, "Port 7100 (AirPlay)"),
    1400: (DeviceType.SMART_TV_MEDIA, 65, "Port 1400 (Sonos)"),
    32400: (DeviceType.SMART_TV_MEDIA, 45, "Port 32400 (Plex Media)"),
    55000: (DeviceType.SMART_TV_MEDIA, 55, "Port 55000 (Samsung Smart-TV)"),
    3000: (DeviceType.SMART_TV_MEDIA, 25, "Port 3000 (LG webOS / Web-App)"),
    1900: (DeviceType.SMART_TV_MEDIA, 20, "Port 1900 (UPnP/DLNA)"),
    # Smartphone / Tablet
    62078: (DeviceType.SMARTPHONE, 85, "Port 62078 (Apple iOS Lockdown)"),
    5555: (DeviceType.SMARTPHONE, 60, "Port 5555 (Android ADB)"),
    # IoT / Smart-Home / Kameras / Drucker
    554: (DeviceType.IOT_SMART_HOME, 70, "Port 554 (RTSP Kamera/Stream)"),
    8554: (DeviceType.IOT_SMART_HOME, 65, "Port 8554 (RTSP Alt)"),
    1883: (DeviceType.IOT_SMART_HOME, 55, "Port 1883 (MQTT Smart-Home)"),
    8883: (DeviceType.IOT_SMART_HOME, 55, "Port 8883 (MQTT TLS)"),
    8123: (DeviceType.IOT_SMART_HOME, 60, "Port 8123 (Home Assistant)"),
    5683: (DeviceType.IOT_SMART_HOME, 55, "Port 5683 (CoAP IoT)"),
    6668: (DeviceType.IOT_SMART_HOME, 55, "Port 6668 (Tuya Smart-Home)"),
    9100: (DeviceType.IOT_SMART_HOME, 55, "Port 9100 (Netzwerkdrucker JetDirect)"),
    515: (DeviceType.IOT_SMART_HOME, 45, "Port 515 (LPD Drucker)"),
    631: (DeviceType.IOT_SMART_HOME, 35, "Port 631 (IPP Drucker/CUPS)"),
    502: (DeviceType.IOT_SMART_HOME, 50, "Port 502 (Modbus IoT)"),
    # PC / Laptop / Server
    3389: (DeviceType.PC_LAPTOP, 60, "Port 3389 (Windows RDP)"),
    445: (DeviceType.PC_LAPTOP, 45, "Port 445 (SMB / Windows)"),
    135: (DeviceType.PC_LAPTOP, 45, "Port 135 (Windows RPC)"),
    139: (DeviceType.PC_LAPTOP, 35, "Port 139 (NetBIOS)"),
    5985: (DeviceType.PC_LAPTOP, 50, "Port 5985 (Windows WinRM)"),
    548: (DeviceType.PC_LAPTOP, 50, "Port 548 (Apple AFP / macOS)"),
    22: (DeviceType.PC_LAPTOP, 30, "Port 22 (SSH / Linux/Server)"),
    5900: (DeviceType.PC_LAPTOP, 35, "Port 5900 (VNC Desktop)"),
    2049: (DeviceType.PC_LAPTOP, 35, "Port 2049 (NFS Server)"),
    3306: (DeviceType.PC_LAPTOP, 30, "Port 3306 (MySQL Server)"),
    5432: (DeviceType.PC_LAPTOP, 30, "Port 5432 (PostgreSQL Server)"),
    # Router / Switch / Netzwerkinfrastruktur
    8291: (DeviceType.ROUTER_SWITCH, 75, "Port 8291 (MikroTik Winbox)"),
    179: (DeviceType.ROUTER_SWITCH, 65, "Port 179 (BGP Routing)"),
    67: (DeviceType.ROUTER_SWITCH, 55, "Port 67 (DHCP Server)"),
    53: (DeviceType.ROUTER_SWITCH, 35, "Port 53 (DNS Server)"),
    161: (DeviceType.ROUTER_SWITCH, 35, "Port 161 (SNMP Netzwerkgerät)"),
}

# Hostname-Muster (Regex -> DeviceType, Punkte, Label)
_HOSTNAME_RULES: list[tuple[re.Pattern[str], DeviceType, int, str]] = [
    (
        re.compile(
            r"(fritz|router|gateway|unifi|ubnt|mikrotik|openwrt|pfsense|opnsense|"
            r"speedport|easybox|vodafone-station|netgear|tplink|tp-link|switch|repeater|"
            r"accesspoint|\bap[-_]|\bmesh\b|orbi|deco|eero)",
            re.IGNORECASE,
        ),
        DeviceType.ROUTER_SWITCH,
        65,
        "Hostname weist auf Router/Netzwerkgerät hin",
    ),
    (
        re.compile(
            r"(iphone|ipad|android|galaxy|pixel|oneplus|xiaomi|redmi|poco|"
            r"oppo|vivo|motorola|\bmoto[-_]|fairphone|smartphone|handy|\bphone\b)",
            re.IGNORECASE,
        ),
        DeviceType.SMARTPHONE,
        65,
        "Hostname weist auf Smartphone/Tablet hin",
    ),
    (
        re.compile(
            r"(chromecast|apple[-_]?tv|fire[-_]?tv|smart[-_]?tv|bravia|webos|tizen|"
            r"roku|sonos|homepod|shield[-_]?tv|playstation|\bps[45]\b|xbox|nintendo|"
            r"kodi|plex|receiver|denon|yamaha|spotify|soundbar|tv[-_]|[-_]tv\b)",
            re.IGNORECASE,
        ),
        DeviceType.SMART_TV_MEDIA,
        65,
        "Hostname weist auf Smart-TV/Media-Gerät hin",
    ),
    (
        re.compile(
            r"(esp[-_0-9a-f]|espressif|tasmota|shelly|hue[-_]?bridge|philips[-_]?hue|"
            r"zigbee|homeassistant|hassio|wled|roborock|roomba|vacuum|thermostat|"
            r"reolink|hikvision|dahua|ipcam|\bcam[-_0-9]|camera|ring[-_]|nest[-_]|"
            r"smartplug|plug[-_]|sensor[-_]|printer|drucker|epson|canon|brother|"
            r"laserjet|deskjet|officejet|echo[-_]|alexa)",
            re.IGNORECASE,
        ),
        DeviceType.IOT_SMART_HOME,
        65,
        "Hostname weist auf IoT/Smart-Home hin",
    ),
    (
        re.compile(
            r"(desktop|laptop|notebook|macbook|imac|mac[-_]?mini|mac[-_]?studio|"
            r"workstation|thinkpad|surface|elitebook|probook|latitude|xps|\bpc[-_0-9]|"
            r"[-_]pc\b|ubuntu|debian|fedora|linux|server|proxmox|esxi|synology|qnap|"
            r"truenas|\bnas\b|raspberrypi|raspi|docker|homelab)",
            re.IGNORECASE,
        ),
        DeviceType.PC_LAPTOP,
        55,
        "Hostname weist auf PC/Laptop/Server hin",
    ),
]

# MAC-Hersteller-Schlüsselwörter (Substring lowercase -> DeviceType, Punkte)
_VENDOR_RULES: list[tuple[tuple[str, ...], DeviceType, int]] = [
    (
        (
            "avm ",
            "fritz",
            "ubiquiti",
            "cisco",
            "mikrotik",
            "routerboard",
            "netgear",
            "tp-link",
            "d-link",
            "zyxel",
            "aruba",
            "juniper",
            "fortinet",
            "linksys",
            "draytek",
            "lancom",
            "sagemcom",
            "technicolor",
            "arris",
            "arcadyan",
            "ruckus",
        ),
        DeviceType.ROUTER_SWITCH,
        50,
    ),
    (
        (
            "sonos",
            "roku",
            "lg electronics",
            "lg innotek",
            "sony",
            "hisense",
            "tcl",
            "bose",
            "bang & olufsen",
            "harman",
            "nintendo",
            "valve",
            "panasonic",
            "vizio",
            "denon",
            "marantz",
            "yamaha",
            "nvidia",
        ),
        DeviceType.SMART_TV_MEDIA,
        45,
    ),
    (
        (
            "espressif",
            "philips lighting",
            "signify",
            "shelly",
            "allterco",
            "tuya",
            "reolink",
            "hikvision",
            "dahua",
            "axis communications",
            "ring ",
            "wyze",
            "eufy",
            "roborock",
            "irobot",
            "ecobee",
            "honeywell",
            "resideo",
            "bosch",
            "aqara",
            "lumi united",
            "netatmo",
            "sonoff",
            "itead",
            "brother",
            "epson",
            "seiko epson",
            "canon",
            "lexmark",
            "kyocera",
            "amazon technologies",
            "homematic",
            "eq-3",
        ),
        DeviceType.IOT_SMART_HOME,
        50,
    ),
    (
        (
            "intel",
            "dell",
            "hewlett packard",
            "hp inc",
            "lenovo",
            "microsoft",
            "vmware",
            "oracle",
            "virtualbox",
            "qemu",
            "realtek",
            "gigabyte",
            "micro-star",
            "msi ",
            "asrock",
            "supermicro",
            "synology",
            "qnap",
            "raspberry pi",
            "acer",
            "asustek",
            "framework",
            "razer",
            "fujitsu",
            "medion",
            "parallels",
        ),
        DeviceType.PC_LAPTOP,
        40,
    ),
    (
        (
            "xiaomi",
            "oneplus",
            "oppo",
            "vivo",
            "motorola",
            "fairphone",
            "nothing technology",
            "realme",
            "honor",
            "private / zufällige mac",
        ),
        DeviceType.SMARTPHONE,
        35,
    ),
]


def classify_device(host: HostInfo) -> tuple[DeviceType, str]:
    """Weist einem Host per gewichteter Heuristik einen Gerätetyp samt Begründung zu.

    Berücksichtigt MAC-Hersteller (OUI), offene Ports & Services, Hostnamen,
    OS-Fingerprinting sowie Gateway-/Lokalhost-Informationen.
    """
    scores: dict[DeviceType, int] = defaultdict(int)
    reasons: dict[DeviceType, list[str]] = defaultdict(list)

    def add_score(dtype: DeviceType, pts: int, reason: str) -> None:
        scores[dtype] += pts
        if reason not in reasons[dtype]:
            reasons[dtype].append(reason)

    # 1. Gateway- und Lokal-Host-Signale
    if host.is_gateway:
        add_score(DeviceType.ROUTER_SWITCH, 75, "Standard-Gateway im Subnetz")
    if host.is_local_host:
        add_score(DeviceType.PC_LAPTOP, 55, "Lokaler Host (dieser Rechner)")

    # 2. Offene Ports & Service-Signaturen auswerten
    open_ports = host.open_ports
    port_numbers = {p.port for p in open_ports}

    for port_info in open_ports:
        rule = _PORT_RULES.get(port_info.port)
        if rule:
            dtype, pts, label = rule
            add_score(dtype, pts, label)

        svc_blob = f"{port_info.service} {port_info.product} {port_info.extra_info}".lower()
        if any(k in svc_blob for k in ("chromecast", "airplay", "plex", "sonos", "roku", "dlna")):
            add_score(DeviceType.SMART_TV_MEDIA, 55, f"Media-Dienst ({port_info.service})")
        if any(
            k in svc_blob
            for k in (
                "rtsp",
                "hikvision",
                "reolink",
                "mqtt",
                "home assistant",
                "ipp",
                "printer",
                "cups",
                "tasmota",
                "shelly",
            )
        ):
            add_score(DeviceType.IOT_SMART_HOME, 55, f"IoT/Kamera-Dienst ({port_info.service})")
        if any(
            k in svc_blob
            for k in ("fritz", "routeros", "mikrotik", "openwrt", "unifi", "ubnt", "dropbear", "cisco")
        ):
            add_score(
                DeviceType.ROUTER_SWITCH,
                55,
                f"Router-Dienst ({port_info.product or port_info.service})",
            )
        if any(
            k in svc_blob
            for k in (
                "microsoft-ds",
                "ms-wbt-server",
                "windows",
                "openssh",
                "samba",
                "synology",
                "afp",
            )
        ):
            add_score(
                DeviceType.PC_LAPTOP,
                35,
                f"PC/Server-Dienst ({port_info.product or port_info.service})",
            )

    if host.ip.endswith((".1", ".254")) and ({80, 443, 53} & port_numbers):
        add_score(DeviceType.ROUTER_SWITCH, 30, "Gateway-typische IP mit Web/DNS-Ports")

    # 3. Hostname-Muster
    if host.hostname:
        for pattern, dtype, pts, label in _HOSTNAME_RULES:
            if pattern.search(host.hostname):
                add_score(dtype, pts, label)

    # 4. MAC-Hersteller (OUI)
    vendor_low = (host.vendor or "").lower()
    if vendor_low:
        for keywords, dtype, pts in _VENDOR_RULES:
            if any(kw in vendor_low for kw in keywords):
                add_score(dtype, pts, f"Hersteller ({host.vendor})")
                break

        if "apple" in vendor_low:
            if 62078 in port_numbers:
                add_score(DeviceType.SMARTPHONE, 35, "Apple + iOS-Dienst")
            elif {548, 22, 5900, 445} & port_numbers:
                add_score(DeviceType.PC_LAPTOP, 40, "Apple + macOS-Dienste")
            elif {7000, 7100, 3689} & port_numbers:
                add_score(DeviceType.SMART_TV_MEDIA, 40, "Apple + AirPlay")
            else:
                add_score(DeviceType.SMARTPHONE, 25, "Hersteller (Apple)")
                add_score(DeviceType.PC_LAPTOP, 20, "Hersteller (Apple)")
        elif "samsung" in vendor_low:
            if {8001, 8002, 55000, 1900, 7676} & port_numbers:
                add_score(DeviceType.SMART_TV_MEDIA, 50, "Samsung + Smart-TV-Ports")
            else:
                add_score(DeviceType.SMARTPHONE, 30, "Hersteller (Samsung)")
        elif "google" in vendor_low:
            if {8008, 8009, 8443} & port_numbers:
                add_score(DeviceType.SMART_TV_MEDIA, 45, "Google + Cast-Ports")
            else:
                add_score(DeviceType.SMARTPHONE, 25, "Hersteller (Google)")
                add_score(DeviceType.IOT_SMART_HOME, 25, "Hersteller (Google Nest/Home)")

    # 5. Betriebssystem-Erkennung (OS-Fingerprinting von Nmap)
    best_os = host.best_os
    if best_os and best_os.accuracy >= 70:
        os_text = f"{best_os.name} {best_os.os_family}".lower()
        if any(k in os_text for k in ("ios", "iphone", "ipad", "android")):
            add_score(DeviceType.SMARTPHONE, 60, f"OS ({best_os.name})")
        elif any(
            k in os_text
            for k in ("routeros", "openwrt", "dd-wrt", "cisco", "fritz", "junos", "switch", "wap", "router")
        ):
            add_score(DeviceType.ROUTER_SWITCH, 65, f"OS ({best_os.name})")
        elif any(k in os_text for k in ("tizen", "webos", "tvos", "playstation", "xbox", "nintendo")):
            add_score(DeviceType.SMART_TV_MEDIA, 60, f"OS ({best_os.name})")
        elif any(k in os_text for k in ("printer", "lwip", "freertos", "embedded", "camera", "hikvision")):
            add_score(DeviceType.IOT_SMART_HOME, 45, f"OS ({best_os.name})")
        elif any(
            k in os_text for k in ("windows", "mac os", "macos", "linux", "ubuntu", "debian", "freebsd")
        ):
            add_score(DeviceType.PC_LAPTOP, 50, f"OS ({best_os.name})")

    if not scores:
        return DeviceType.UNKNOWN, "Keine eindeutigen Merkmale erkannt"

    best_type = max(scores.items(), key=lambda item: item[1])[0]
    if scores[best_type] < 20:
        return DeviceType.UNKNOWN, "Merkmale nicht ausreichend eindeutig"

    top_reasons = ", ".join(reasons[best_type][:3])
    return best_type, top_reasons
