"""Einstiegspunkt für den NetScope LAN Scanner (Windows-Patch & QApplication-Start)."""

from __future__ import annotations

import sys
from pathlib import Path

# Unterstützung für direkten Skriptstart (`python src/netscanner/main.py`)
# ebenso wie Modulstart (`python -m netscanner.main`) und PyInstaller-Bundles
if not getattr(sys, "frozen", False):
    _src_dir = str(Path(__file__).resolve().parents[1])
    if _src_dir not in sys.path:
        sys.path.insert(0, _src_dir)

# WICHTIG: Unter Windows vor allen Drittanbieter-Imports (PySide6, Scapy, Nmap)
# den globalen Subprozess-Patch aktivieren, damit in `--windowed`-Builds
# (`console=False`) niemals schwarze Konsolenfenster aufpoppen.
if sys.platform == "win32":
    from netscanner.core.win_subprocess import install_no_console_patch

    install_no_console_patch()

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication

from netscanner import __app_name__
from netscanner.gui.main_window import MainWindow
from netscanner.gui.styles import DARK_STYLESHEET


def main() -> int:
    """Initialisiert die PySide6-Anwendung im Dark Mode und startet die Event-Loop."""
    QApplication.setHighDpiScaleFactorRoundingPolicy(
        Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
    )
    app = QApplication(sys.argv)
    app.setApplicationName(__app_name__)
    app.setStyle("Fusion")
    app.setStyleSheet(DARK_STYLESHEET)

    window = MainWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
