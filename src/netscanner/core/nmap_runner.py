"""Steuerung direkter Nmap-Subprozesse mit XML-Ausgabe, Abbruch-Tracking & CREATE_NO_WINDOW."""

from __future__ import annotations

import subprocess
import threading
import xml.etree.ElementTree as ET

from .win_subprocess import NO_WINDOW_CREATIONFLAGS, build_hidden_startupinfo


class NmapExecutionError(RuntimeError):
    """Wird geworfen, wenn ein Nmap-Subprozess fehlschlägt oder ungültiges XML liefert."""


class ScanCancelledError(Exception):
    """Interner Abbruch-Marker für abgebrochene Subprozesse."""


class NmapProcessRunner:
    """Führt `nmap` mit `-oX -` ohne Konsolenfenster aus und verwaltet aktive Prozesse."""

    def __init__(self, cancel_event: threading.Event) -> None:
        self._cancel_event = cancel_event
        self._lock = threading.Lock()
        self._active_procs: set[subprocess.Popen[str]] = set()

    @property
    def is_cancelled(self) -> bool:
        return self._cancel_event.is_set()

    def terminate_active(self) -> None:
        """Beendet alle aktuell laufenden Nmap-Subprozesse sauber."""
        with self._lock:
            procs = list(self._active_procs)
        for proc in procs:
            try:
                proc.terminate()
            except OSError:
                pass

    def run_xml(
        self,
        nmap_exe: str,
        extra_args: list[str],
        targets: list[str],
        timeout: float = 180.0,
    ) -> ET.Element:
        """Startet `nmap -oX -` versteckt (Windows `CREATE_NO_WINDOW`) und parst das XML."""
        if self.is_cancelled:
            raise ScanCancelledError()

        cmd = [nmap_exe, "-oX", "-", *extra_args, *targets]
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=NO_WINDOW_CREATIONFLAGS,
            startupinfo=build_hidden_startupinfo(),
        )
        with self._lock:
            self._active_procs.add(proc)

        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            raise NmapExecutionError(
                f"Zeitüberschreitung nach {int(timeout)} s beim Scannen von {', '.join(targets)}."
            )
        finally:
            with self._lock:
                self._active_procs.discard(proc)

        if self.is_cancelled:
            raise ScanCancelledError()

        stderr_clean = (stderr or "").strip()
        stdout_clean = (stdout or "").strip()

        if proc.returncode != 0:
            raise NmapExecutionError(
                stderr_clean or f"Nmap beendet mit Fehlercode {proc.returncode}."
            )

        if not stdout_clean:
            raise NmapExecutionError(
                stderr_clean or "Nmap hat keine XML-Ausgabe geliefert."
            )

        try:
            return ET.fromstring(stdout_clean)
        except ET.ParseError as exc:
            suffix = f" ({stderr_clean})" if stderr_clean else ""
            raise NmapExecutionError(f"Ungültige Nmap-XML-Ausgabe: {exc}{suffix}") from exc
