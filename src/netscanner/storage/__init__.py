"""Persistenz-Schicht für den Export und Import von Scan-Ergebnissen."""

from .json_exporter import (
    build_default_export_filename,
    deserialize_scan_result,
    export_scan_result,
    load_scan_result,
    serialize_scan_result,
)

__all__ = [
    "build_default_export_filename",
    "serialize_scan_result",
    "deserialize_scan_result",
    "export_scan_result",
    "load_scan_result",
]
