"""Datenmodelle für Geräte, Ports, OS-Erkennung und Scan-Ergebnisse."""

from .device import DeviceType, HostInfo, OSMatch, PortInfo, ScanResult

__all__ = [
    "DeviceType",
    "PortInfo",
    "OSMatch",
    "HostInfo",
    "ScanResult",
]
