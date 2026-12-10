"""Schlanker Scan-Orchestrator (`NetworkScanner`) für Discovery -> Enrichment -> Deep Scan."""

from __future__ import annotations

import ipaddress
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Optional

from ..models.device import HostInfo, ScanResult
from .discovery import discover_subnet_hosts
from .enrichment import HostEnricher
from .network_utils import (
    MacVendorResolver,
    check_nmap_status,
    get_default_gateway_ip,
    get_local_ip_and_subnet,
    is_admin,
)
from .nmap_runner import NmapExecutionError, NmapProcessRunner
from .parser import apply_nmap_host_xml, parse_nmap_discovery_xml
from .port_scanner import (
    DEFAULT_NMAP_BATCH_SIZE,
    DEFAULT_NMAP_MAX_WORKERS,
    SCAN_PROFILES,
    chunk_hosts,
    scan_hosts_deep,
)

__all__ = [
    "SCAN_PROFILES",
    "DEFAULT_NMAP_MAX_WORKERS",
    "DEFAULT_NMAP_BATCH_SIZE",
    "NmapExecutionError",
    "ScanCallbacks",
    "NetworkScanner",
    "apply_nmap_host_xml",
    "parse_nmap_discovery_xml",
    "chunk_hosts",
]


@dataclass
class ScanCallbacks:
    """GUI-unabhängige Callback-Schnittstelle für Fortschritt, Status & Live-Host-Events."""

    on_progress: Optional[Callable[[int, int], None]] = None
    on_status: Optional[Callable[[str], None]] = None
    on_warning: Optional[Callable[[str, str], None]] = None
    on_host_discovered: Optional[Callable[[HostInfo], None]] = None
    on_host_updated: Optional[Callable[[HostInfo], None]] = None


class NetworkScanner:
    """Öffentliche Fassade & Orchestrator für den zweiphasigen LAN-Scan (ohne PySide6)."""

    def __init__(
        self,
        cidr: str,
        profile_key: str = "fast",
        max_workers: int = DEFAULT_NMAP_MAX_WORKERS,
        batch_size: int = DEFAULT_NMAP_BATCH_SIZE,
        callbacks: Optional[ScanCallbacks] = None,
    ) -> None:
        self.cidr = cidr.strip()
        self.profile_key = profile_key if profile_key in SCAN_PROFILES else "fast"
        self.max_workers = max(1, min(max_workers, 4))
        self.batch_size = max(1, min(batch_size, 8))
        self._callbacks = callbacks or ScanCallbacks()
        self._cancel_event = threading.Event()
        self._runner = NmapProcessRunner(self._cancel_event)
        self._enricher = HostEnricher(MacVendorResolver())

    def cancel(self) -> None:
        """Signalisiert Abbruch und beendet laufende Nmap-Subprozesse sauber."""
        self._cancel_event.set()
        self._emit_status("Scan wird abgebrochen…")
        self._runner.terminate_active()

    @property
    def is_cancelled(self) -> bool:
        return self._cancel_event.is_set()

    def _emit_progress(self, current: int, maximum: int) -> None:
        if self._callbacks.on_progress:
            self._callbacks.on_progress(current, maximum)

    def _emit_status(self, message: str) -> None:
        if self._callbacks.on_status:
            self._callbacks.on_status(message)

    def scan(self) -> ScanResult:
        """Führt Discovery -> Enrichment -> Deep Port-/OS-Scan aus und liefert `ScanResult`."""
        started_wall = time.monotonic()
        started_iso = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        warnings_list: list[str] = []

        def emit_warning(severity: str, msg: str) -> None:
            warnings_list.append(msg)
            if self._callbacks.on_warning:
                self._callbacks.on_warning(severity, msg)

        try:
            network = ipaddress.IPv4Network(self.cidr, strict=False)
        except ValueError as exc:
            raise ValueError(f"Ungültiges Subnetz '{self.cidr}': {exc}") from exc

        normalized_cidr = str(network)
        local_ip, _ = get_local_ip_and_subnet()
        gateway_ip = get_default_gateway_ip(normalized_cidr)
        privileged = is_admin()
        nmap_ok, nmap_info, nmap_exe = check_nmap_status()
        fallback_mode = self._check_environment_warnings(
            nmap_ok, nmap_info, privileged, emit_warning
        )

        def finish(hosts: list[HostInfo], extra_fallback: bool = False) -> ScanResult:
            return self._build_result(
                subnet=normalized_cidr,
                started_iso=started_iso,
                started_wall=started_wall,
                nmap_ok=nmap_ok,
                nmap_info=nmap_info,
                privileged=privileged,
                fallback_mode=fallback_mode or extra_fallback,
                warnings_list=warnings_list,
                hosts=hosts,
                cancelled=self.is_cancelled,
            )

        # Phase 1: Host-Discovery (0 % – 20 %)
        hosts = discover_subnet_hosts(
            network=network,
            local_ip=local_ip,
            nmap_ok=nmap_ok,
            nmap_exe=nmap_exe,
            runner=self._runner,
            cancel_event=self._cancel_event,
            on_progress=self._emit_progress,
            on_status=self._emit_status,
        )
        if self.is_cancelled:
            return finish([])

        # Anreicherung: Reverse-DNS, MAC-Vendor (OUI) & initiale Heuristik (20 % – 25 %)
        self._emit_progress(20, 100)
        self._emit_status(
            f"{len(hosts)} Host(s) gefunden – löse Hostnamen & MAC-Hersteller auf…"
        )
        self._enricher.enrich_initial(hosts, local_ip, gateway_ip, self._cancel_event)
        if self.is_cancelled:
            return finish(hosts)

        if self._callbacks.on_host_discovered:
            for host in hosts:
                self._callbacks.on_host_discovered(host)
        self._emit_progress(25, 100)

        if not hosts:
            self._emit_status(f"Keine aktiven Hosts in {normalized_cidr} gefunden.")
            return finish(hosts)

        # Phase 2: Tiefer Port-, Service- & OS-Scan (25 % – 100 %)
        raw_socket_fallback = scan_hosts_deep(
            hosts=hosts,
            nmap_ok=nmap_ok,
            nmap_exe=nmap_exe,
            profile_key=self.profile_key,
            privileged=privileged,
            max_workers=self.max_workers,
            batch_size=self.batch_size,
            runner=self._runner,
            enricher=self._enricher,
            cancel_event=self._cancel_event,
            emit_warning=emit_warning,
            on_progress=self._emit_progress,
            on_status=self._emit_status,
            on_host_updated=self._callbacks.on_host_updated,
        )
        return finish(hosts, extra_fallback=raw_socket_fallback)

    @staticmethod
    def _check_environment_warnings(
        nmap_ok: bool,
        nmap_info: str,
        privileged: bool,
        emit_warning: Callable[[str, str], None],
    ) -> bool:
        if not nmap_ok:
            emit_warning(
                "warning",
                f"Nmap nicht verfügbar ({nmap_info}). Automatischer Fallback auf "
                "Python-Basis-Scan (gängige TCP-Ports, ohne OS-Erkennung und ohne "
                "exakte Service-Versionen). Bitte installieren Sie Nmap für volle Funktionalität.",
            )
            return True
        if not privileged:
            emit_warning(
                "info",
                "Keine Administrator-/Root-Rechte erkannt: Automatischer Fallback auf "
                "Basis-Scan (-sT -sV) ohne OS-Fingerprinting und ohne SYN-Scan. "
                "Starten Sie die Anwendung als Administrator bzw. mit sudo für OS-Erkennung.",
            )
            return True
        return False

    def _build_result(
        self,
        subnet: str,
        started_iso: str,
        started_wall: float,
        nmap_ok: bool,
        nmap_info: str,
        privileged: bool,
        fallback_mode: bool,
        warnings_list: list[str],
        hosts: list[HostInfo],
        cancelled: bool,
    ) -> ScanResult:
        duration = time.monotonic() - started_wall
        finished_iso = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        result = ScanResult(
            subnet=subnet,
            started_at=started_iso,
            finished_at=finished_iso,
            duration_seconds=duration,
            scan_profile=SCAN_PROFILES[self.profile_key]["label"],
            nmap_available=nmap_ok,
            nmap_version=nmap_info if nmap_ok else "",
            is_privileged=privileged,
            fallback_mode=fallback_mode,
            cancelled=cancelled,
            warnings=warnings_list,
            hosts=hosts,
        )
        if cancelled:
            self._emit_status(
                f"Scan nach {duration:.1f} s abgebrochen ({len(hosts)} Host(s) erfasst)."
            )
        else:
            self._emit_progress(100, 100)
            self._emit_status(
                f"Scan abgeschlossen in {duration:.1f} s – "
                f"{len(hosts)} Host(s), {sum(len(h.open_ports) for h in hosts)} offene Ports."
            )
        return result
