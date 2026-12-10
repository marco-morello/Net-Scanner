"""Tiefer Port-, Service-Versions- & OS-Scan via gebündeltem Nmap oder Python-TCP-Fallback."""

from __future__ import annotations

import re
import shlex
import socket
import threading
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Optional

from ..models.device import HostInfo, PortInfo
from .enrichment import HostEnricher
from .nmap_runner import NmapExecutionError, NmapProcessRunner, ScanCancelledError
from .parser import apply_nmap_host_xml, extract_ipv4_from_host_elem


SCAN_PROFILES: dict[str, dict[str, str]] = {
    "fast": {
        "label": "Schnell (Top 100 Ports)",
        "tcp_args": "--top-ports 100 -T4",
        "udp_args": "",
    },
    "standard": {
        "label": "Standard (Top 1000 Ports)",
        "tcp_args": "--top-ports 1000 -T4",
        "udp_args": "",
    },
    "thorough": {
        "label": "Gründlich (TCP + Basis-UDP)",
        "tcp_args": "--top-ports 1000 -T4",
        "udp_args": "-sU -p U:53,67,123,161,500,1900,5353",
    },
}

DEFAULT_NMAP_MAX_WORKERS = 2
DEFAULT_NMAP_BATCH_SIZE = 4

_FALLBACK_COMMON_PORTS: tuple[tuple[int, str], ...] = (
    (21, "ftp"), (22, "ssh"), (23, "telnet"), (53, "domain"), (80, "http"),
    (135, "msrpc"), (139, "netbios-ssn"), (443, "https"), (445, "microsoft-ds"),
    (515, "printer"), (548, "afp"), (554, "rtsp"), (631, "ipp"), (1400, "sonos"),
    (1883, "mqtt"), (3000, "http-alt"), (3306, "mysql"), (3389, "ms-wbt-server"),
    (5000, "upnp/http"), (5432, "postgresql"), (5900, "vnc"), (7000, "airplay"),
    (8008, "chromecast"), (8009, "chromecast-tls"), (8060, "roku"),
    (8080, "http-proxy"), (8123, "home-assistant"), (8291, "mikrotik-winbox"),
    (8443, "https-alt"), (9100, "jetdirect"), (32400, "plex"), (62078, "iphone-sync"),
)


def chunk_hosts(hosts: list[HostInfo], batch_size: int) -> list[list[HostInfo]]:
    """Teilt eine Host-Liste in handliche Batches für gebündelte Nmap-Aufrufe."""
    size = max(1, batch_size)
    return [hosts[i : i + size] for i in range(0, len(hosts), size)]


def _build_nmap_args(
    privileged: bool,
    host_count: int,
    tcp_args: list[str],
    udp_args: list[str],
) -> list[str]:
    """Erstellt die Nmap-CLI-Argumentliste für privilegierten oder Fallback-Modus."""
    common = ["-Pn", f"--min-hostgroup={host_count}", *tcp_args]
    if privileged:
        return ["-sS", "-sV", "--version-intensity", "5", "-O", "--osscan-guess", *common, *udp_args]
    return ["-sT", "-sV", "--version-intensity", "4", *common]


def scan_batch_with_nmap(
    hosts: list[HostInfo],
    nmap_exe: str,
    profile_key: str,
    privileged: bool,
    runner: NmapProcessRunner,
    raw_socket_warned: threading.Event,
    emit_warning: Callable[[str, str], None],
) -> None:
    """Scannt einen Batch von Hosts in einem einzigen Nmap-Subprozess inkl. Rechte-Fallback."""
    if not hosts or runner.is_cancelled:
        return

    profile = SCAN_PROFILES[profile_key]
    tcp_args = shlex.split(profile["tcp_args"])
    udp_args = shlex.split(profile["udp_args"]) if profile["udp_args"] else []
    targets = [h.ip for h in hosts]
    hosts_map = {h.ip: h for h in hosts}
    batch_timeout = max(90.0, 45.0 * len(hosts))

    used_privileged = privileged and not raw_socket_warned.is_set()
    args = _build_nmap_args(used_privileged, len(hosts), tcp_args, udp_args)
    if not used_privileged:
        for h in hosts:
            h.os_note = "Nicht verfügbar (Admin-/Root-Rechte für OS-Detection erforderlich)"

    t0 = time.monotonic()
    root: Optional[ET.Element] = None
    try:
        root = runner.run_xml(nmap_exe, args, targets, timeout=batch_timeout)
    except ScanCancelledError:
        return
    except (NmapExecutionError, OSError) as exc:
        if not used_privileged:
            for h in hosts:
                h.os_note = f"Nmap-Fehler: {exc}"
            return

        # Raw-Socket-Scan fehlgeschlagen (z. B. fehlendes Npcap) -> einmaliger Fallback auf -sT -sV
        used_privileged = False
        if not raw_socket_warned.is_set():
            raw_socket_warned.set()
            emit_warning(
                "warning",
                "Privilegierter Nmap-Scan (SYN/OS) fehlgeschlagen – "
                f"wechsle automatisch auf TCP-Connect-Fallback (-sT -sV). Grund: {exc}",
            )
        for h in hosts:
            h.os_note = "OS-Detection fehlgeschlagen (Fallback -sT -sV aktiv)"

        try:
            fallback_args = _build_nmap_args(False, len(hosts), tcp_args, [])
            root = runner.run_xml(nmap_exe, fallback_args, targets, timeout=batch_timeout)
        except ScanCancelledError:
            return
        except (NmapExecutionError, OSError) as exc2:
            for h in hosts:
                h.os_note = f"Nmap-Fehler: {exc2}"
            return

    if root is None:
        return

    elapsed_ms = (time.monotonic() - t0) * 1000.0
    for host_elem in root.findall("host"):
        host_obj = hosts_map.get(extract_ipv4_from_host_elem(host_elem))
        if host_obj is None:
            continue
        apply_nmap_host_xml(host_obj, host_elem, used_privileged=used_privileged)
        if host_obj.latency_ms is None:
            host_obj.latency_ms = elapsed_ms


def _grab_simple_banner(sock: socket.socket, ip: str, port: int) -> tuple[str, str]:
    """Liest bei gängigen Protokollen einen kurzen Software-Banner im Python-Fallback aus."""
    try:
        sock.settimeout(0.45)
        if port in (80, 8008, 8060, 8080, 8123, 3000, 5000, 32400):
            sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode("ascii"))
            banner = sock.recv(512).decode("utf-8", errors="ignore")
            match = re.search(r"^Server:\s*(.+)$", banner, re.IGNORECASE | re.MULTILINE)
            if match:
                return match.group(1).strip(), ""
        elif port in (21, 22, 23, 554):
            if port == 554:
                sock.sendall(
                    f"OPTIONS rtsp://{ip}:554/ RTSP/1.0\r\nCSeq: 1\r\n\r\n".encode("ascii")
                )
            banner = sock.recv(256).decode("utf-8", errors="ignore").strip()
            first_line = banner.splitlines()[0] if banner else ""
            if first_line:
                return first_line[:64], ""
    except OSError:
        pass
    return "", ""


def scan_host_python_fallback(host: HostInfo, cancel_event: threading.Event) -> None:
    """Leichtgewichtiger TCP-Basis-Portscan inkl. Banner-Grabbing, falls Nmap fehlt."""
    host.os_note = "Nicht verfügbar (Nmap nicht installiert – Python-Basis-Scan aktiv)"
    found_ports: list[PortInfo] = []

    def check_port(port: int, default_service: str) -> Optional[PortInfo]:
        if cancel_event.is_set():
            return None
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.55)
        try:
            if sock.connect_ex((host.ip, port)) != 0:
                return None
            product, version = _grab_simple_banner(sock, host.ip, port)
            return PortInfo(
                protocol="TCP",
                port=port,
                state="open",
                service=default_service,
                product=product,
                version=version,
            )
        except OSError:
            return None
        finally:
            sock.close()

    with ThreadPoolExecutor(max_workers=12) as pool:
        futures = [pool.submit(check_port, p, svc) for p, svc in _FALLBACK_COMMON_PORTS]
        for fut in as_completed(futures):
            info = fut.result()
            if info:
                found_ports.append(info)

    host.ports = sorted(found_ports, key=lambda p: p.port)


def scan_hosts_deep(
    hosts: list[HostInfo],
    nmap_ok: bool,
    nmap_exe: Optional[str],
    profile_key: str,
    privileged: bool,
    max_workers: int,
    batch_size: int,
    runner: NmapProcessRunner,
    enricher: HostEnricher,
    cancel_event: threading.Event,
    emit_warning: Callable[[str, str], None],
    on_progress: Optional[Callable[[int, int], None]] = None,
    on_status: Optional[Callable[[str], None]] = None,
    on_host_updated: Optional[Callable[[HostInfo], None]] = None,
) -> bool:
    """Führt Phase 2 (Port-/Service-/OS-Scan) für alle Hosts über einen Worker-Pool aus.

    Returns:
        `True`, falls während eines privilegierten Nmap-Scans auf `-sT -sV` zurückgefallen wurde.
    """
    total_hosts = len(hosts)
    completed = 0
    raw_socket_warned = threading.Event()
    use_nmap = bool(nmap_ok and nmap_exe)

    batches = chunk_hosts(hosts, batch_size if use_nmap else 1)
    pool_workers = min(max_workers if use_nmap else 4, len(batches))

    if on_status:
        if use_nmap:
            on_status(
                f"Phase 2/2: Scanne Ports & Dienste für {total_hosts} Host(s) "
                f"in {len(batches)} Gruppe(n)…"
            )
        else:
            on_status(f"Phase 2/2: Basis-Portscan für {total_hosts} Host(s)…")

    def process_batch(batch: list[HostInfo]) -> list[HostInfo]:
        if cancel_event.is_set():
            return batch
        if use_nmap and nmap_exe:
            scan_batch_with_nmap(
                hosts=batch,
                nmap_exe=nmap_exe,
                profile_key=profile_key,
                privileged=privileged,
                runner=runner,
                raw_socket_warned=raw_socket_warned,
                emit_warning=emit_warning,
            )
        else:
            for host in batch:
                scan_host_python_fallback(host, cancel_event)

        for host in batch:
            enricher.finalize_host(host)
        return batch

    with ThreadPoolExecutor(max_workers=pool_workers) as executor:
        future_map = {executor.submit(process_batch, b): b for b in batches}
        for future in as_completed(future_map):
            batch = future_map[future]
            try:
                updated_batch = future.result()
            except Exception as exc:
                for host in batch:
                    host.os_note = f"Scan-Hinweis: {exc}"
                    host.scan_complete = True
                updated_batch = batch

            for updated_host in updated_batch:
                completed += 1
                if on_host_updated:
                    on_host_updated(updated_host)

            if on_progress:
                on_progress(min(25 + int((completed / total_hosts) * 75), 100), 100)
            if on_status and updated_batch:
                on_status(
                    f"Phase 2/2: {completed}/{total_hosts} Hosts analysiert "
                    f"(zuletzt {updated_batch[-1].ip})…"
                )

            if cancel_event.is_set():
                for pending in future_map:
                    pending.cancel()
                break

    return raw_socket_warned.is_set()
