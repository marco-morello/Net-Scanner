"""Asynchrone Qt-Worker-Threads, die die reine Core-Scan-Engine für die GUI kapseln."""

from __future__ import annotations

from typing import Optional

from PySide6.QtCore import QObject, QThread, Signal

from ..core.scanner import (
    DEFAULT_NMAP_BATCH_SIZE,
    DEFAULT_NMAP_MAX_WORKERS,
    NetworkScanner,
    ScanCallbacks,
)


class NetworkScanWorker(QThread):
    """Kapselt `core.scanner.NetworkScanner` asynchron in einem `QThread` mit Qt-Signalen."""

    progress_changed = Signal(int, int)  # (aktuell, maximum)
    status_changed = Signal(str)
    warning_occurred = Signal(str, str)  # (severity: 'warning'|'info', nachricht)
    host_discovered = Signal(object)  # HostInfo
    host_updated = Signal(object)  # HostInfo
    scan_finished = Signal(object)  # ScanResult
    scan_error = Signal(str)

    def __init__(
        self,
        cidr: str,
        profile_key: str = "fast",
        max_workers: int = DEFAULT_NMAP_MAX_WORKERS,
        batch_size: int = DEFAULT_NMAP_BATCH_SIZE,
        parent: Optional[QObject] = None,
    ) -> None:
        super().__init__(parent)
        callbacks = ScanCallbacks(
            on_progress=lambda cur, total: self.progress_changed.emit(cur, total),
            on_status=lambda msg: self.status_changed.emit(msg),
            on_warning=lambda sev, msg: self.warning_occurred.emit(sev, msg),
            on_host_discovered=lambda host: self.host_discovered.emit(host),
            on_host_updated=lambda host: self.host_updated.emit(host),
        )
        self._scanner = NetworkScanner(
            cidr=cidr,
            profile_key=profile_key,
            max_workers=max_workers,
            batch_size=batch_size,
            callbacks=callbacks,
        )

    def cancel(self) -> None:
        """Leitet den Abbruch an die Core-Scan-Engine weiter (beendet laufende Nmap-Prozesse)."""
        self._scanner.cancel()

    def run(self) -> None:
        """Führt den Scan im Hintergrund-Thread aus und meldet Ergebnis oder Fehler per Signal."""
        try:
            result = self._scanner.scan()
            self.scan_finished.emit(result)
        except Exception as exc:
            self.scan_error.emit(str(exc))
