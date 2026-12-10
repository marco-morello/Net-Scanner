"""Serialisierung und Deserialisierung von Scan-Ergebnissen in/aus JSON."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Union

from ..models.device import ScanResult

PathLike = Union[str, Path]


def build_default_export_filename(timestamp: datetime | None = None) -> str:
    """Erzeugt einen sprechenden Standard-Dateinamen mit Zeitstempel."""
    dt = timestamp or datetime.now()
    return f"lan_scan_{dt.strftime('%Y-%m-%d_%H-%M-%S')}.json"


def serialize_scan_result(result: ScanResult, indent: int = 2) -> str:
    """Serialisiert ein `ScanResult` in sauber formatiertes UTF-8-JSON."""
    return json.dumps(result.to_dict(), indent=indent, ensure_ascii=False)


def deserialize_scan_result(json_text: str) -> ScanResult:
    """Deserialisiert einen JSON-String zurück in ein vollständiges `ScanResult`."""
    try:
        raw = json.loads(json_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Ungültige JSON-Syntax: {exc}") from exc
    return ScanResult.from_dict(raw)


def export_scan_result(result: ScanResult, target_path: PathLike) -> Path:
    """Schreibt ein `ScanResult` formatiert als `.json`-Datei auf die Festplatte.

    Ergänzt automatisch die Endung `.json`, falls nicht vorhanden, und legt
    fehlende Elternverzeichnisse bei Bedarf an.
    """
    path = Path(target_path)
    if path.suffix.lower() != ".json":
        path = path.with_suffix(f"{path.suffix}.json" if path.suffix else ".json")

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(serialize_scan_result(result), encoding="utf-8")
    return path


def load_scan_result(source_path: PathLike) -> ScanResult:
    """Liest eine zuvor exportierte `.json`-Scan-Datei und rekonstruiert `ScanResult`."""
    path = Path(source_path)
    content = path.read_text(encoding="utf-8")
    return deserialize_scan_result(content)
