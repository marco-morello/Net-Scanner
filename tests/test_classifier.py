"""Unit-Tests für die Gerätetyp-Heuristik in `netscanner.core.classifier`."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

_SRC = str(Path(__file__).resolve().parents[1] / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from netscanner.core.classifier import classify_device
from netscanner.models.device import DeviceType, HostInfo, OSMatch, PortInfo


class TestDeviceClassifier(unittest.TestCase):
    """Prüft die Klassifizierung aller unterstützten Gerätetypen und Sonderfälle."""

    def test_router_gateway_classification(self) -> None:
        host = HostInfo(
            ip="192.0.2.1",
            mac="00:11:22:33:44:55",
            vendor="AVM Audiovisuelles Marketing (FRITZ!Box)",
            hostname="router.local",
            is_gateway=True,
            ports=[
                PortInfo("TCP", 53, "open", "domain"),
                PortInfo("TCP", 80, "open", "http"),
            ],
        )
        dtype, reason = classify_device(host)
        self.assertEqual(dtype, DeviceType.ROUTER_SWITCH)
        self.assertTrue(reason)

    def test_chromecast_smart_tv_media(self) -> None:
        host = HostInfo(
            ip="192.0.2.20",
            vendor="Google, Inc.",
            ports=[
                PortInfo("TCP", 8008, "open", "http"),
                PortInfo("TCP", 8009, "open", "ajp13"),
            ],
        )
        dtype, reason = classify_device(host)
        self.assertEqual(dtype, DeviceType.SMART_TV_MEDIA)
        self.assertIn("8008", reason)

    def test_rtsp_camera_iot_smart_home(self) -> None:
        host = HostInfo(
            ip="192.0.2.30",
            vendor="Reolink Innovation Limited",
            ports=[PortInfo("TCP", 554, "open", "rtsp")],
        )
        dtype, _ = classify_device(host)
        self.assertEqual(dtype, DeviceType.IOT_SMART_HOME)

    def test_windows_pc_ports_and_os(self) -> None:
        host = HostInfo(
            ip="192.0.2.40",
            hostname="DESKTOP-EXAMPLE",
            ports=[
                PortInfo("TCP", 445, "open", "microsoft-ds"),
                PortInfo("TCP", 3389, "open", "ms-wbt-server"),
            ],
            os_matches=[OSMatch("Microsoft Windows 11", 96, "Windows", "11")],
        )
        dtype, _ = classify_device(host)
        self.assertEqual(dtype, DeviceType.PC_LAPTOP)

    def test_linux_server_ssh(self) -> None:
        host = HostInfo(
            ip="192.0.2.50",
            hostname="ubuntu-server",
            ports=[PortInfo("TCP", 22, "open", "ssh", "OpenSSH", "9.6p1")],
        )
        dtype, _ = classify_device(host)
        self.assertEqual(dtype, DeviceType.PC_LAPTOP)

    def test_apple_iphone_vs_macbook_disambiguation(self) -> None:
        iphone = HostInfo(
            ip="192.0.2.60",
            vendor="Apple, Inc.",
            ports=[PortInfo("TCP", 62078, "open", "iphone-sync")],
        )
        macbook = HostInfo(
            ip="192.0.2.61",
            vendor="Apple, Inc.",
            hostname="MacBook-Pro.local",
            ports=[PortInfo("TCP", 548, "open", "afp"), PortInfo("TCP", 22, "open", "ssh")],
        )
        self.assertEqual(classify_device(iphone)[0], DeviceType.SMARTPHONE)
        self.assertEqual(classify_device(macbook)[0], DeviceType.PC_LAPTOP)

    def test_unknown_device_without_signals(self) -> None:
        host = HostInfo(ip="192.0.2.99")
        dtype, _ = classify_device(host)
        self.assertEqual(dtype, DeviceType.UNKNOWN)


if __name__ == "__main__":
    unittest.main()
