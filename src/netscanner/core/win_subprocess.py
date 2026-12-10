"""Windows-Hilfsmodul zum zuverlässigen Unterbinden von Subprozess-Konsolenfenstern.

In PyInstaller-Builds mit `--windowed` (`console=False`) oder unter `pythonw.exe`
erzeugt Windows standardmäßig für jeden Konsolen-Subprozess (z. B. `nmap.exe`,
`arp.exe`, `route.exe` oder interne Scapy-Aufrufe) ein sichtbares schwarzes
Konsolenfenster. Dieses Modul setzt global und idempotent `CREATE_NO_WINDOW`
sowie `STARTF_USESHOWWINDOW` (`SW_HIDE`) für alle `subprocess.Popen`-Aufrufe.
"""

from __future__ import annotations

import subprocess
import sys
from typing import Any, Optional

IS_WINDOWS = sys.platform == "win32"

NO_WINDOW_CREATIONFLAGS: int = (
    getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if IS_WINDOWS else 0
)
_CREATE_NEW_CONSOLE: int = getattr(subprocess, "CREATE_NEW_CONSOLE", 0x00000010)
_DETACHED_PROCESS: int = getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
_PATCH_ATTR = "_netscanner_no_window_patched"


def build_hidden_startupinfo() -> Optional[Any]:
    """Erstellt ein Windows-STARTUPINFO-Objekt mit verstecktem Fenster (SW_HIDE)."""
    if not IS_WINDOWS:
        return None
    startupinfo = subprocess.STARTUPINFO()  # type: ignore[attr-defined]
    startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW  # type: ignore[attr-defined]
    startupinfo.wShowWindow = subprocess.SW_HIDE  # type: ignore[attr-defined]
    return startupinfo


def install_no_console_patch() -> None:
    """Patcht `subprocess.Popen` unter Windows global & idempotent mit `CREATE_NO_WINDOW`.

    Muss möglichst früh (vor Drittanbieter-Imports wie `scapy` oder `nmap`)
    aufgerufen werden, damit auch Bibliotheken mit internen `subprocess.Popen`-Aufrufen
    niemals Konsolenfenster öffnen.
    """
    if not IS_WINDOWS:
        return

    current_popen = subprocess.Popen
    if getattr(current_popen, _PATCH_ATTR, False):
        return

    class _NoWindowPopen(current_popen):  # type: ignore[misc, valid-type]
        """Popen-Unterklasse, die unter Windows standardmäßig ohne Konsolenfenster startet."""

        def __init__(self, *args: Any, **kwargs: Any) -> None:
            flags = kwargs.get("creationflags", 0) or 0
            # CREATE_NO_WINDOW darf nicht mit CREATE_NEW_CONSOLE oder DETACHED_PROCESS
            # kombiniert werden; nur ergänzen, wenn keines dieser Flags explizit gesetzt ist.
            if not (flags & (_CREATE_NEW_CONSOLE | _DETACHED_PROCESS)):
                flags |= NO_WINDOW_CREATIONFLAGS
            kwargs["creationflags"] = flags

            if kwargs.get("startupinfo") is None:
                kwargs["startupinfo"] = build_hidden_startupinfo()

            super().__init__(*args, **kwargs)

    setattr(_NoWindowPopen, _PATCH_ATTR, True)
    subprocess.Popen = _NoWindowPopen  # type: ignore[misc]
