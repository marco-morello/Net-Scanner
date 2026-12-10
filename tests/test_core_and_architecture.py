"""Unit-Tests für Core-Scanner (XML/Batching), Network-Utils, Windows-Patch & Architektur-Trennung."""

from __future__ import annotations

import ast
import subprocess
import sys
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

_SRC = str(Path(__file__).resolve().parents[1] / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from netscanner.core.network_utils import (
    MacVendorResolver,
    is_valid_unicast_mac,
    normalize_mac,
    validate_cidr,
)
from netscanner.core.enrichment import HostEnricher
from netscanner.core.nmap_runner import NmapProcessRunner
from netscanner.core.scanner import (
    apply_nmap_host_xml,
    chunk_hosts,
    parse_nmap_discovery_xml,
)
from netscanner.core.win_subprocess import install_no_console_patch
from netscanner.models.device import HostInfo


class TestCoreAndArchitecture(unittest.TestCase):
    """Prüft strikte Schichttrennung, Nmap-XML-Parsing, Batching und Windows-Subprocess-Fix."""

    def test_no_pyside6_imports_in_models_core_or_storage(self) -> None:
        src_root = Path(__file__).resolve().parents[1] / "src" / "netscanner"
        for layer in ("models", "core", "storage"):
            for py_file in (src_root / layer).rglob("*.py"):
                tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            self.assertFalse(
                                alias.name.startswith("PySide6"),
                                f"Unerlaubter PySide6-Import in {py_file}",
                            )
                    elif isinstance(node, ast.ImportFrom):
                        module = node.module or ""
                        self.assertFalse(
                            module.startswith("PySide6"),
                            f"Unerlaubter PySide6-Import in {py_file}",
                        )

    def test_windows_create_no_window_patch(self) -> None:
        if sys.platform != "win32":
            self.skipTest("Nur unter Windows relevant")
        install_no_console_patch()
        self.assertTrue(getattr(subprocess.Popen, "_netscanner_no_window_patched", False))
        first_cls = subprocess.Popen
        install_no_console_patch()
        self.assertIs(subprocess.Popen, first_cls)

    def test_nmap_xml_discovery_and_detail_parsing(self) -> None:
        discovery_xml = ET.fromstring(
            """
            <nmaprun>
              <host>
                <status state="up" />
                <address addr="192.0.2.1" addrtype="ipv4" />
                <address addr="00-11-22-33-44-55" addrtype="mac" vendor="Example Vendor" />
                <hostnames><hostname name="router.example" type="PTR" /></hostnames>
              </host>
              <host>
                <status state="down" />
                <address addr="192.0.2.2" addrtype="ipv4" />
              </host>
            </nmaprun>
            """
        )
        found = parse_nmap_discovery_xml(discovery_xml)
        self.assertEqual(list(found.keys()), ["192.0.2.1"])
        self.assertEqual(found["192.0.2.1"]["mac"], "00:11:22:33:44:55")

        detail_xml = ET.fromstring(
            """
            <nmaprun>
              <host>
                <status state="up" />
                <address addr="192.0.2.42" addrtype="ipv4" />
                <ports>
                  <port protocol="tcp" portid="22">
                    <state state="open" />
                    <service name="ssh" product="OpenSSH" version="9.6p1" extrainfo="Ubuntu" />
                  </port>
                  <port protocol="udp" portid="53">
                    <state state="open|filtered" />
                    <service name="domain" />
                  </port>
                  <port protocol="tcp" portid="80">
                    <state state="closed" />
                  </port>
                </ports>
                <os>
                  <osmatch name="Ubuntu Linux 24.04" accuracy="98">
                    <osclass osfamily="Linux" osgen="6.X">
                      <cpe>cpe:/o:linux:linux_kernel:6</cpe>
                    </osclass>
                  </osmatch>
                </os>
                <times srtt="2500" />
              </host>
            </nmaprun>
            """
        )
        host = HostInfo(ip="192.0.2.42")
        host_elem = detail_xml.find("host")
        assert host_elem is not None
        apply_nmap_host_xml(host, host_elem, used_privileged=True)

        self.assertEqual(host.latency_ms, 2.5)
        self.assertEqual(len(host.open_ports), 2)
        self.assertEqual(host.open_ports[0].software_version, "OpenSSH 9.6p1 (Ubuntu)")
        self.assertEqual(host.open_ports[1].protocol, "UDP")
        self.assertIsNotNone(host.best_os)
        assert host.best_os is not None
        self.assertEqual(host.best_os.accuracy, 98)

    def test_host_batching(self) -> None:
        hosts = [HostInfo(ip=f"10.0.0.{i}") for i in range(1, 10)]
        batches = chunk_hosts(hosts, batch_size=4)
        self.assertEqual([len(b) for b in batches], [4, 4, 1])

    def test_host_enricher_finalize_sets_vendor_type_and_complete(self) -> None:
        enricher = HostEnricher()
        host = HostInfo(ip="192.0.2.1", mac="C8:0E:14:00:00:01", is_gateway=True)
        enricher.finalize_host(host)
        self.assertTrue(host.scan_complete)
        self.assertIn("AVM", host.vendor)
        self.assertEqual(host.device_type.key, "router_switch")

    def test_nmap_runner_cancel_before_exec(self) -> None:
        import threading
        from netscanner.core.nmap_runner import ScanCancelledError

        cancel_ev = threading.Event()
        cancel_ev.set()
        runner = NmapProcessRunner(cancel_ev)
        with self.assertRaises(ScanCancelledError):
            runner.run_xml("nmap", ["-sn"], ["127.0.0.1"])

    def test_network_utils_cidr_and_mac(self) -> None:
        ok, norm, net = validate_cidr("192.168.1.55/24")
        self.assertTrue(ok)
        self.assertEqual(norm, "192.168.1.0/24")
        self.assertIsNotNone(net)

        self.assertFalse(validate_cidr("not-a-cidr")[0])
        self.assertFalse(validate_cidr("10.0.0.0/8")[0])

        self.assertEqual(normalize_mac("00-11-22-33-44-55"), "00:11:22:33:44:55")
        self.assertTrue(is_valid_unicast_mac("00:11:22:33:44:55"))
        self.assertFalse(is_valid_unicast_mac("FF:FF:FF:FF:FF:FF"))
        self.assertFalse(is_valid_unicast_mac("01:00:5E:00:00:01"))

        resolver = MacVendorResolver()
        # Synthetische Test-MACs für bekannten OUI-Präfix & LAA-Erkennung
        self.assertIn("AVM", resolver.lookup("C8:0E:14:00:00:01"))
        self.assertIn("Private", resolver.lookup("02:00:00:00:00:01"))


if __name__ == "__main__":
    unittest.main()
