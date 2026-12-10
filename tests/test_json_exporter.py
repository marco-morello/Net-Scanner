"""Unit-Tests für JSON-Serialisierung & -Deserialisierung in `netscanner.storage.json_exporter`."""

from __future__ import annotations

import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

_SRC = str(Path(__file__).resolve().parents[1] / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from netscanner.models.device import DeviceType, HostInfo, OSMatch, PortInfo, ScanResult
from netscanner.storage.json_exporter import (
    build_default_export_filename,
    deserialize_scan_result,
    export_scan_result,
    load_scan_result,
    serialize_scan_result,
)


def _sample_scan_result() -> ScanResult:
    host1 = HostInfo(
        ip="192.0.2.1",
        mac="00:11:22:33:44:55",
        vendor="Example Router Corp.",
        hostname="router.example",
        discovery_method="ARP (Scapy) + Nmap",
        latency_ms=1.25,
        device_type=DeviceType.ROUTER_SWITCH,
        classification_reason="Standard-Gateway im Subnetz",
        os_matches=[OSMatch("Linux 4.19", 95, "Linux", "4.X", ["cpe:/o:linux:linux_kernel:4"])],
        ports=[
            PortInfo("TCP", 53, "open", "domain", "dnsmasq", "2.89"),
            PortInfo("TCP", 80, "open", "http", "Router WebUI", "", "TLS redirect"),
        ],
        is_gateway=True,
        scan_complete=True,
    )
    host2 = HostInfo(
        ip="192.0.2.42",
        mac="AA:BB:CC:DD:EE:FF",
        vendor="Example NIC Vendor",
        hostname="workstation.example",
        device_type=DeviceType.PC_LAPTOP,
        os_note="Nicht verfügbar (Admin-/Root-Rechte erforderlich)",
        ports=[PortInfo("TCP", 445, "open", "microsoft-ds")],
        is_local_host=True,
        scan_complete=True,
    )
    return ScanResult(
        subnet="192.0.2.0/24",
        started_at="2026-01-15T12:00:00+00:00",
        finished_at="2026-01-15T12:00:15+00:00",
        duration_seconds=15.42,
        scan_profile="Schnell (Top 100 Ports)",
        nmap_available=True,
        nmap_version="Nmap 7.95",
        is_privileged=True,
        fallback_mode=False,
        warnings=["Test-Hinweis"],
        hosts=[host1, host2],
    )


class TestJsonExporter(unittest.TestCase):
    """Prüft Export, Import, Dateinamen-Erzeugung und Fehlerbehandlung."""

    def test_default_export_filename(self) -> None:
        dt = datetime(2026, 12, 10, 8, 5, 9)
        self.assertEqual(build_default_export_filename(dt), "lan_scan_2026-12-10_08-05-09.json")

    def test_serialize_and_deserialize_roundtrip(self) -> None:
        original = _sample_scan_result()
        json_text = serialize_scan_result(original)
        restored = deserialize_scan_result(json_text)

        self.assertEqual(restored.subnet, original.subnet)
        self.assertEqual(restored.nmap_version, original.nmap_version)
        self.assertEqual(restored.warnings, original.warnings)
        self.assertEqual(len(restored.hosts), 2)

        h1 = restored.hosts[0]
        self.assertEqual(h1.ip, "192.0.2.1")
        self.assertEqual(h1.device_type, DeviceType.ROUTER_SWITCH)
        self.assertEqual(h1.latency_ms, 1.25)
        self.assertTrue(h1.is_gateway)
        self.assertIsNotNone(h1.best_os)
        assert h1.best_os is not None
        self.assertEqual(h1.best_os.name, "Linux 4.19")
        self.assertEqual(h1.best_os.accuracy, 95)
        self.assertEqual(len(h1.open_ports), 2)
        self.assertEqual(h1.open_ports[0].software_version, "dnsmasq 2.89")

    def test_export_and_load_file_adds_json_extension(self) -> None:
        original = _sample_scan_result()
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir) / "exports" / "my_scan"
            saved_path = export_scan_result(original, target)

            self.assertTrue(saved_path.is_file())
            self.assertEqual(saved_path.suffix, ".json")

            loaded = load_scan_result(saved_path)
            self.assertEqual(loaded.subnet, original.subnet)
            self.assertEqual(len(loaded.hosts), len(original.hosts))

    def test_deserialize_invalid_json_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            deserialize_scan_result("{ungültiges json")

    def test_deserialize_missing_metadata_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            deserialize_scan_result('{"hosts": []}')


if __name__ == "__main__":
    unittest.main()
