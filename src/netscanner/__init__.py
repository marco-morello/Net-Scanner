"""NetScope LAN Scanner – Moderne Desktop-Anwendung zum Scannen lokaler Netzwerke."""

from __future__ import annotations

# Windows-Subprozess-Patch sofort bei Paket-Import aktivieren (Schutz vor Konsolenfenstern)
from .core.win_subprocess import install_no_console_patch

install_no_console_patch()

__app_name__ = "NetScope LAN Scanner"
__version__ = "1.0.0"

__all__ = [
    "__app_name__",
    "__version__",
    "install_no_console_patch",
]
