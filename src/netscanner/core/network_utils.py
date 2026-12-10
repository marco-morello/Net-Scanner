"""Netzwerk-Hilfsfunktionen: Subnetz-Erkennung, Rechteprüfung, ARP-Cache & MAC-Vendor-Lookup."""

from __future__ import annotations

import ctypes
import ipaddress
import os
import platform
import re
import shutil
import socket
import subprocess
import threading
from pathlib import Path
from typing import Optional

from .win_subprocess import NO_WINDOW_CREATIONFLAGS, build_hidden_startupinfo

try:
    import psutil
except ImportError:  # pragma: no cover - optional fallback
    psutil = None  # type: ignore[assignment]

try:
    from mac_vendor_lookup import BaseMacLookup
except ImportError:  # pragma: no cover - optional fallback
    BaseMacLookup = None  # type: ignore[assignment]


# Subprozess-Flags unter Windows, damit keine Konsolenfenster aufblitzen
_SUBPROCESS_FLAGS = NO_WINDOW_CREATIONFLAGS

# Fallback-OUI-Tabelle (Prefix -> Hersteller) für Offline-Betrieb oder fehlende MAC-DB
_BUILTIN_OUI_DB: dict[str, str] = {
    "00:0C:29": "VMware, Inc.",
    "00:50:56": "VMware, Inc.",
    "08:00:27": "Oracle VirtualBox",
    "52:54:00": "QEMU / KVM Virtual NIC",
    "B8:27:EB": "Raspberry Pi Foundation",
    "DC:A6:32": "Raspberry Pi Trading Ltd",
    "E4:5F:01": "Raspberry Pi Trading Ltd",
    "2C:CF:67": "Raspberry Pi Ltd",
    "D8:3A:DD": "Raspberry Pi Trading Ltd",
    "00:1A:2B": "Ayecom Technology",
    "00:11:32": "Synology Incorporated",
    "90:09:D0": "Synology Incorporated",
    "24:5E:BE": "QNAP Systems, Inc.",
    "00:08:9B": "ICP Electronics (QNAP)",
    "C8:0E:14": "AVM Audiovisuelles Marketing (FRITZ!Box)",
    "E0:28:6D": "AVM Audiovisuelles Marketing (FRITZ!Box)",
    "34:31:C4": "AVM Audiovisuelles Marketing (FRITZ!Box)",
    "9C:C7:A6": "AVM Audiovisuelles Marketing (FRITZ!Box)",
    "DC:39:6F": "AVM Audiovisuelles Marketing (FRITZ!Box)",
    "B0:F2:08": "AVM Audiovisuelles Marketing (FRITZ!Box)",
    "78:8A:20": "Ubiquiti Inc.",
    "F0:9F:C2": "Ubiquiti Inc.",
    "24:5A:4C": "Ubiquiti Inc.",
    "68:D7:9A": "Ubiquiti Inc.",
    "74:AC:B9": "Ubiquiti Inc.",
    "00:17:88": "Philips Lighting BV (Hue)",
    "EC:B5:FA": "Signify B.V. (Philips Hue)",
    "24:6F:28": "Espressif Inc.",
    "30:AE:A4": "Espressif Inc.",
    "A4:CF:12": "Espressif Inc.",
    "C4:4F:33": "Espressif Inc.",
    "CC:50:E3": "Espressif Inc.",
    "84:CC:A8": "Espressif Inc.",
    "40:F5:20": "Espressif Inc.",
    "E8:DB:84": "Espressif Inc.",
    "94:E6:86": "Espressif Inc.",
    "3C:61:05": "Espressif Inc.",
    "00:0E:58": "Sonos, Inc.",
    "5C:AA:FD": "Sonos, Inc.",
    "B8:E9:37": "Sonos, Inc.",
    "78:28:CA": "Sonos, Inc.",
    "F4:F5:D8": "Google, Inc.",
    "54:60:09": "Google, Inc.",
    "D8:6C:63": "Google, Inc.",
    "A4:77:33": "Google, Inc.",
    "30:FD:38": "Google, Inc.",
    "3C:5A:B4": "Google, Inc.",
    "00:1D:BA": "Sony Corporation",
    "AC:9B:0A": "Sony Corporation",
    "FC:F1:52": "Sony Corporation",
    "78:5D:C8": "LG Electronics",
    "A8:23:FE": "LG Electronics",
    "00:1E:75": "LG Electronics",
    "C4:36:6C": "LG Innotek",
    "00:1B:63": "Apple, Inc.",
    "3C:07:54": "Apple, Inc.",
    "A4:83:E7": "Apple, Inc.",
    "F0:18:98": "Apple, Inc.",
    "DC:A9:04": "Apple, Inc.",
    "28:CF:E9": "Apple, Inc.",
    "00:1E:C2": "Apple, Inc.",
    "00:26:B0": "Apple, Inc.",
    "98:01:A7": "Apple, Inc.",
    "50:C7:BF": "TP-Link Technologies Co., Ltd.",
    "B0:BE:76": "TP-Link Technologies Co., Ltd.",
    "EC:08:6B": "TP-Link Technologies Co., Ltd.",
    "C0:06:C3": "TP-Link Technologies Co., Ltd.",
    "00:14:6C": "Netgear",
    "A0:04:60": "Netgear",
    "00:1B:2F": "Netgear",
    "00:22:B0": "D-Link Corporation",
    "04:D4:C4": "ASUSTek COMPUTER INC.",
    "1C:87:2C": "ASUSTek COMPUTER INC.",
    "2C:FD:A1": "ASUSTek COMPUTER INC.",
    "00:1D:0F": "TP-Link Corporation Limited",
    "00:0C:42": "Routerboard.com (MikroTik)",
    "4C:5E:0C": "Routerboard.com (MikroTik)",
    "D4:CA:6D": "Routerboard.com (MikroTik)",
    "00:1A:11": "Google, Inc.",
    "38:F7:3D": "Amazon Technologies Inc.",
    "FC:65:DE": "Amazon Technologies Inc.",
    "44:65:0D": "Amazon Technologies Inc.",
    "74:C2:46": "Amazon Technologies Inc.",
    "EC:71:DB": "Reolink Innovation Limited",
    "C0:56:E3": "Hangzhou Hikvision Digital Technology",
    "44:19:B6": "Hangzhou Hikvision Digital Technology",
    "3C:EF:8C": "Zhejiang Dahua Technology Co., Ltd.",
    "00:18:DD": "Silicondust Engineering Ltd",
    "B8:2C:A0": "Resideo / Honeywell",
    "A8:48:FA": "Shelly / Allterco Robotics",
    "E8:68:E7": "Shelly / Allterco Robotics",
    "00:15:5D": "Microsoft Corporation (Hyper-V)",
    "28:18:78": "Microsoft Corporation",
    "00:03:FF": "Microsoft Corporation",
    "3C:15:C2": "Apple, Inc.",
    "00:13:77": "Samsung Electronics Co., Ltd.",
    "8C:77:12": "Samsung Electronics Co., Ltd.",
    "CC:07:AB": "Samsung Electronics Co., Ltd.",
    "D0:22:BE": "Samsung Electronics Co., Ltd.",
    "00:1B:21": "Intel Corporate",
    "A4:C3:F0": "Intel Corporate",
    "D8:F2:CA": "Intel Corporate",
    "F8:B1:56": "Dell Inc.",
    "00:14:22": "Dell Inc.",
    "3C:52:82": "Hewlett Packard",
    "00:1E:0B": "Hewlett Packard",
    "54:EE:75": "Lenovo",
    "98:FA:9B": "Lenovo",
}


def is_admin() -> bool:
    """Prüft, ob die Anwendung mit Administrator- bzw. Root-Rechten läuft."""
    try:
        if platform.system() == "Windows":
            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        return os.geteuid() == 0  # type: ignore[attr-defined]
    except Exception:
        return False


def find_nmap_executable() -> Optional[str]:
    """Sucht die ausführbare Nmap-Datei im PATH und in Standard-Installationspfaden."""
    found = shutil.which("nmap")
    if found:
        return found

    if platform.system() == "Windows":
        candidates = [
            Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
            / "Nmap"
            / "nmap.exe",
            Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
            / "Nmap"
            / "nmap.exe",
        ]
        for path in candidates:
            if path.is_file():
                return str(path)
    else:
        for candidate in ("/usr/bin/nmap", "/usr/local/bin/nmap", "/opt/homebrew/bin/nmap"):
            if Path(candidate).is_file():
                return candidate

    return None


def check_nmap_status() -> tuple[bool, str, Optional[str]]:
    """Prüft Nmap-Verfügbarkeit und liest die installierte Version aus.

    Returns:
        Tuple aus (verfügbar, Versionsstring oder Fehlermeldung, Pfad zur Binary).
    """
    exe = find_nmap_executable()
    if not exe:
        return (
            False,
            "Nmap wurde im System-PATH nicht gefunden.",
            None,
        )

    try:
        proc = subprocess.run(
            [exe, "--version"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            creationflags=_SUBPROCESS_FLAGS,
            startupinfo=build_hidden_startupinfo(),
        )
        if proc.returncode == 0:
            first_line = (proc.stdout or "").strip().splitlines()[0]
            match = re.search(r"Nmap version\s+([\d.]+)", first_line, re.IGNORECASE)
            version = f"Nmap {match.group(1)}" if match else first_line
            return True, version, exe
        return False, f"Nmap antwortete mit Fehlercode {proc.returncode}.", exe
    except Exception as exc:
        return False, f"Fehler beim Ausführen von Nmap: {exc}", exe


def normalize_mac(mac: str) -> str:
    """Normalisiert eine MAC-Adresse in das Format AA:BB:CC:DD:EE:FF."""
    if not mac:
        return ""
    cleaned = re.sub(r"[^0-9A-Fa-f]", "", mac).upper()
    if len(cleaned) != 12:
        return mac.strip().upper().replace("-", ":")
    return ":".join(cleaned[i : i + 2] for i in range(0, 12, 2))


def is_valid_unicast_mac(mac: str) -> bool:
    """Filtert Broadcast-, Null- und Multicast-MAC-Adressen heraus."""
    norm = normalize_mac(mac)
    if len(norm) != 17:
        return False
    if norm in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
        return False
    try:
        first_octet = int(norm.split(":")[0], 16)
        # Bit 0 im ersten Oktett zeigt Multicast an
        if first_octet & 1:
            return False
    except ValueError:
        return False
    return True


def _detect_primary_local_ip() -> str:
    """Ermittelt die primäre ausgehende IPv4-Adresse dieses Rechners."""
    for target in ("8.8.8.8", "1.1.1.1", "192.168.1.1", "10.0.0.1"):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(0.5)
            sock.connect((target, 80))
            ip = sock.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
        except OSError:
            continue
        finally:
            sock.close()

    if psutil is not None:
        try:
            for addrs in psutil.net_if_addrs().values():
                for addr in addrs:
                    if (
                        addr.family == socket.AF_INET
                        and addr.address
                        and not addr.address.startswith("127.")
                        and not addr.address.startswith("169.254.")
                    ):
                        return addr.address
        except Exception:
            pass

    return "192.168.1.100"


def get_local_ip_and_subnet() -> tuple[str, str]:
    """Erkennt die lokale IPv4-Adresse und das zugehörige Subnetz im CIDR-Format.

    Returns:
        Tuple (lokale_ip, cidr_subnetz), z. B. ("192.168.1.42", "192.168.1.0/24").
    """
    local_ip = _detect_primary_local_ip()
    netmask: Optional[str] = None

    if psutil is not None:
        try:
            for addrs in psutil.net_if_addrs().values():
                for addr in addrs:
                    if addr.family == socket.AF_INET and addr.address == local_ip:
                        netmask = addr.netmask
                        break
                if netmask:
                    break
        except Exception:
            netmask = None

    try:
        if netmask:
            interface = ipaddress.IPv4Interface(f"{local_ip}/{netmask}")
            network = interface.network
        else:
            network = ipaddress.IPv4Network(f"{local_ip}/24", strict=False)
        return local_ip, str(network)
    except ValueError:
        return local_ip, "192.168.1.0/24"


def get_local_mac_for_ip(target_ip: str) -> str:
    """Liefert die MAC-Adresse des lokalen Netzwerkinterfaces für `target_ip`."""
    if psutil is None or not target_ip:
        return ""
    af_link = getattr(psutil, "AF_LINK", None)
    try:
        for addrs in psutil.net_if_addrs().values():
            has_ip = any(
                a.family == socket.AF_INET and a.address == target_ip for a in addrs
            )
            if not has_ip:
                continue
            for a in addrs:
                if af_link is not None and a.family == af_link and a.address:
                    mac = normalize_mac(a.address)
                    if is_valid_unicast_mac(mac):
                        return mac
    except Exception:
        pass
    return ""


def get_default_gateway_ip(subnet_cidr: str) -> Optional[str]:
    """Ermittelt best-effort die Standard-Gateway-IP (Router) für Heuristik-Zwecke."""
    system = platform.system()
    try:
        if system == "Windows":
            proc = subprocess.run(
                ["route", "print", "0.0.0.0"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=3,
                creationflags=_SUBPROCESS_FLAGS,
                startupinfo=build_hidden_startupinfo(),
            )
            if proc.returncode == 0:
                for line in proc.stdout.splitlines():
                    match = re.search(
                        r"0\.0\.0\.0\s+0\.0\.0\.0\s+(\d{1,3}(?:\.\d{1,3}){3})", line
                    )
                    if match:
                        return match.group(1)
        elif system == "Linux":
            route_path = Path("/proc/net/route")
            if route_path.is_file():
                for line in route_path.read_text(encoding="utf-8", errors="ignore").splitlines()[1:]:
                    parts = line.split()
                    if len(parts) >= 3 and parts[1] == "00000000":
                        gw_hex = parts[2]
                        octets = [
                            str(int(gw_hex[i : i + 2], 16)) for i in (6, 4, 2, 0)
                        ]
                        return ".".join(octets)
        elif system == "Darwin":
            proc = subprocess.run(
                ["route", "-n", "get", "default"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=3,
            )
            if proc.returncode == 0:
                match = re.search(r"gateway:\s+(\d{1,3}(?:\.\d{1,3}){3})", proc.stdout)
                if match:
                    return match.group(1)
    except Exception:
        pass

    try:
        net = ipaddress.IPv4Network(subnet_cidr, strict=False)
        if net.num_addresses >= 4:
            return str(net.network_address + 1)
    except ValueError:
        pass
    return None


def validate_cidr(cidr_input: str) -> tuple[bool, str, Optional[ipaddress.IPv4Network]]:
    """Validiert eine manuelle Subnetz-Eingabe (CIDR oder einzelne IPv4-Adresse)."""
    raw = cidr_input.strip()
    if not raw:
        return False, "Bitte geben Sie ein Subnetz im CIDR-Format ein (z. B. 192.168.1.0/24).", None

    try:
        network = ipaddress.IPv4Network(raw, strict=False)
    except ValueError:
        return (
            False,
            f"Ungültiges CIDR-Format: '{raw}'. Beispiel: 192.168.1.0/24 oder 10.0.0.0/24.",
            None,
        )

    if network.prefixlen < 16:
        return (
            False,
            f"Das Subnetz {network} ist zu groß (/{network.prefixlen}). "
            "Für LAN-Scans sind Präfixe ab /16 (max. 65.534 Hosts) zulässig.",
            None,
        )

    return True, str(network), network


def read_system_arp_table() -> dict[str, str]:
    """Liest den lokalen ARP-Cache des Betriebssystems ohne Sonderrechte aus."""
    arp_map: dict[str, str] = {}
    try:
        proc = subprocess.run(
            ["arp", "-a"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=4,
            creationflags=_SUBPROCESS_FLAGS,
            startupinfo=build_hidden_startupinfo(),
        )
        if proc.returncode != 0:
            return arp_map

        pattern = re.compile(
            r"(\d{1,3}(?:\.\d{1,3}){3})\D+([0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5})"
        )
        for line in proc.stdout.splitlines():
            match = pattern.search(line)
            if not match:
                continue
            ip_str, raw_mac = match.group(1), match.group(2)
            parts = re.split(r"[:-]", raw_mac)
            if len(parts) != 6:
                continue
            padded = ":".join(p.zfill(2).upper() for p in parts)
            if is_valid_unicast_mac(padded):
                arp_map[ip_str] = padded
    except Exception:
        pass
    return arp_map


def resolve_hostname(ip: str, timeout: float = 1.0) -> str:
    """Führt ein sicheres Reverse-DNS-Lookup für eine IP-Adresse aus."""
    old_timeout = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout)
        host, _, _ = socket.gethostbyaddr(ip)
        return host.rstrip(".")
    except (socket.herror, socket.gaierror, TimeoutError, OSError):
        return ""
    finally:
        socket.setdefaulttimeout(old_timeout)


class MacVendorResolver:
    """Thread-sicherer MAC-Hersteller-Resolver über `mac-vendor-lookup`-OUI-Datenbank + Fallback."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cache: dict[str, str] = {}
        self._oui_table: dict[str, str] = {}
        self._initialized = False

    def _ensure_initialized(self) -> None:
        if self._initialized:
            return
        self._initialized = True
        if BaseMacLookup is None:
            return
        try:
            vendors_file = BaseMacLookup().find_vendors_list()
            if not vendors_file:
                return
            # Direktes, synchrones Einlesen der `mac-vendors.txt` (Format: AABBCC:Hersteller)
            # vermeidet asyncio-Event-Loop-Konflikte in QThreads & Unit-Tests vollständig.
            raw = Path(vendors_file).read_text(encoding="utf-8", errors="ignore")
            table: dict[str, str] = {}
            for line in raw.splitlines():
                if ":" not in line:
                    continue
                prefix_hex, vendor_name = line.split(":", 1)
                prefix_clean = prefix_hex.strip().upper()
                if len(prefix_clean) == 6:
                    table[prefix_clean] = vendor_name.strip()
            self._oui_table = table
        except Exception:
            self._oui_table = {}

    def lookup(self, mac: str) -> str:
        """Ermittelt den Hersteller (OUI) für eine MAC-Adresse."""
        if not mac:
            return ""
        norm = normalize_mac(mac)
        if not is_valid_unicast_mac(norm):
            return ""

        prefix_colon = norm[:8]
        prefix_hex = prefix_colon.replace(":", "")
        with self._lock:
            if prefix_colon in self._cache:
                return self._cache[prefix_colon]
            self._ensure_initialized()

            vendor = self._oui_table.get(prefix_hex, "")
            if not vendor:
                vendor = _BUILTIN_OUI_DB.get(prefix_colon, "")

            if not vendor:
                try:
                    first_octet = int(norm.split(":")[0], 16)
                    if first_octet & 2:
                        vendor = "Private / Zufällige MAC (LAA)"
                except ValueError:
                    pass

            self._cache[prefix_colon] = vendor
            return vendor
