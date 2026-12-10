"""Schnelle Host-Discovery im LAN: Scapy-ARP, Nmap-Ping-Sweep (-sn) & Python-TCP-Fallback."""

from __future__ import annotations

import ipaddress
import logging
import socket
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Optional

from ..models.device import HostInfo
from .network_utils import (
    get_local_mac_for_ip,
    is_valid_unicast_mac,
    normalize_mac,
    read_system_arp_table,
)
from .nmap_runner import NmapExecutionError, NmapProcessRunner, ScanCancelledError
from .parser import parse_nmap_discovery_xml

try:
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
    from scapy.all import ARP, Ether, conf as scapy_conf, srp  # type: ignore[import-untyped]

    SCAPY_AVAILABLE = True
except Exception:
    ARP = Ether = srp = scapy_conf = None  # type: ignore[assignment]
    SCAPY_AVAILABLE = False

_DISCOVERY_PROBE_PORTS = (80, 443, 445, 22, 135, 53, 8008, 62078, 8080)
_MAX_SCAPY_HOSTS = 4096
_MAX_FALLBACK_HOSTS = 512


def discover_via_scapy_arp(cidr: str) -> dict[str, str]:
    """Führt einen Layer-2-ARP-Broadcast via Scapy aus und liefert `{ip: mac}`."""
    discovered: dict[str, str] = {}
    if not SCAPY_AVAILABLE or srp is None or Ether is None or ARP is None:
        return discovered
    try:
        if scapy_conf is not None:
            scapy_conf.verb = 0
        packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=cidr)
        answered, _ = srp(packet, timeout=2.0, retry=1, verbose=False)
        for _, recv in answered:
            ip_str = str(recv.psrc).strip()
            mac_str = normalize_mac(str(recv.hwsrc))
            if ip_str and is_valid_unicast_mac(mac_str):
                discovered[ip_str] = mac_str
    except Exception:
        # Fehlendes Npcap oder fehlende Rechte -> stiller Fallback auf Nmap / TCP
        pass
    return discovered


def discover_via_nmap(
    cidr: str,
    nmap_exe: str,
    runner: NmapProcessRunner,
) -> dict[str, dict[str, str]]:
    """Führt einen einzelnen Nmap-Ping-/ARP-Sweep (`-sn`) für das gesamte Subnetz aus."""
    try:
        root = runner.run_xml(
            nmap_exe=nmap_exe,
            extra_args=["-sn", "-T4"],
            targets=[cidr],
            timeout=90.0,
        )
        return parse_nmap_discovery_xml(root)
    except (ScanCancelledError, NmapExecutionError, OSError):
        return {}


def discover_via_python_fallback(
    network: ipaddress.IPv4Network,
    cancel_event: threading.Event,
) -> list[str]:
    """Pure-Python-Host-Discovery per paralleler TCP-Probe ohne externe Tools."""
    hosts_to_check = [str(ip) for ip in network.hosts()][:_MAX_FALLBACK_HOSTS]
    alive: list[str] = []

    def probe_ip(ip_str: str) -> Optional[str]:
        for port in _DISCOVERY_PROBE_PORTS:
            if cancel_event.is_set():
                return None
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.25)
            try:
                err = sock.connect_ex((ip_str, port))
                # 0 = offen; ECONNREFUSED (111/10061/61) beweist ebenfalls Erreichbarkeit
                if err in (0, 111, 10061, 61):
                    return ip_str
            except OSError:
                pass
            finally:
                sock.close()
        return None

    with ThreadPoolExecutor(max_workers=48) as pool:
        futures = [pool.submit(probe_ip, ip) for ip in hosts_to_check]
        for fut in as_completed(futures):
            res = fut.result()
            if res:
                alive.append(res)
    return alive


def discover_subnet_hosts(
    network: ipaddress.IPv4Network,
    local_ip: str,
    nmap_ok: bool,
    nmap_exe: Optional[str],
    runner: NmapProcessRunner,
    cancel_event: threading.Event,
    on_progress: Optional[Callable[[int, int], None]] = None,
    on_status: Optional[Callable[[str], None]] = None,
) -> list[HostInfo]:
    """Kombiniert Scapy-ARP, Nmap `-sn` (oder Python-Fallback) und ARP-Cache zu einer Host-Liste."""
    cidr = str(network)
    hosts_by_ip: dict[str, HostInfo] = {}

    if on_progress:
        on_progress(0, 100)
    if on_status:
        on_status(f"Phase 1/2: Suche aktive Hosts in {cidr}…")

    if not cancel_event.is_set() and network.num_addresses <= _MAX_SCAPY_HOSTS:
        for ip_str, mac_str in discover_via_scapy_arp(cidr).items():
            hosts_by_ip[ip_str] = HostInfo(
                ip=ip_str,
                mac=mac_str,
                discovery_method="ARP (Scapy)",
            )

    if cancel_event.is_set():
        return []

    if on_progress:
        on_progress(10, 100)

    if nmap_ok and nmap_exe:
        if on_status:
            on_status(f"Phase 1/2: Nmap Host-Discovery in {cidr}…")
        for ip_str, data in discover_via_nmap(cidr, nmap_exe, runner).items():
            if ip_str in hosts_by_ip:
                existing = hosts_by_ip[ip_str]
                if not existing.mac and data.get("mac"):
                    existing.mac = data["mac"]
                if not existing.vendor and data.get("vendor"):
                    existing.vendor = data["vendor"]
                if not existing.hostname and data.get("hostname"):
                    existing.hostname = data["hostname"]
                if "Nmap" not in existing.discovery_method:
                    existing.discovery_method += " + Nmap"
            else:
                hosts_by_ip[ip_str] = HostInfo(
                    ip=ip_str,
                    mac=data.get("mac", ""),
                    vendor=data.get("vendor", ""),
                    hostname=data.get("hostname", ""),
                    discovery_method="Nmap Ping-Sweep",
                )
    elif not hosts_by_ip:
        if on_status:
            on_status(f"Phase 1/2: Python Basis-Host-Discovery in {cidr}…")
        for ip_str in discover_via_python_fallback(network, cancel_event):
            hosts_by_ip[ip_str] = HostInfo(ip=ip_str, discovery_method="TCP/ARP Fallback")

    if cancel_event.is_set():
        return []

    # Lokalen Host sicherstellen, sofern er im Ziel-Subnetz liegt
    try:
        if ipaddress.IPv4Address(local_ip) in network and local_ip not in hosts_by_ip:
            hosts_by_ip[local_ip] = HostInfo(
                ip=local_ip,
                mac=get_local_mac_for_ip(local_ip),
                hostname=socket.gethostname(),
                discovery_method="Lokaler Host",
                is_local_host=True,
            )
    except ValueError:
        pass

    # System-ARP-Cache für fehlende MACs (und im Fallback-Modus für Nachbar-Hosts) anreichern
    for ip_str, mac_str in read_system_arp_table().items():
        try:
            if ipaddress.IPv4Address(ip_str) not in network:
                continue
        except ValueError:
            continue
        if ip_str in hosts_by_ip:
            if not hosts_by_ip[ip_str].mac:
                hosts_by_ip[ip_str].mac = mac_str
        elif not nmap_ok:
            hosts_by_ip[ip_str] = HostInfo(
                ip=ip_str,
                mac=mac_str,
                discovery_method="ARP-Cache",
            )

    return sorted(hosts_by_ip.values(), key=lambda h: ipaddress.IPv4Address(h.ip))
