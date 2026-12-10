"""Parsing und Normalisierung von Nmap-XML-Rohdaten in `models.device`-Datenklassen."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from ..models.device import HostInfo, OSMatch, PortInfo
from .network_utils import is_valid_unicast_mac, normalize_mac


def extract_ipv4_from_host_elem(host_elem: ET.Element) -> str:
    """Liest die IPv4-Adresse aus einem Nmap-XML `<host>`-Element."""
    for addr in host_elem.findall("address"):
        if addr.get("addrtype") == "ipv4":
            return (addr.get("addr") or "").strip()
    return ""


def _extract_mac_and_vendor(host_elem: ET.Element) -> tuple[str, str]:
    """Extrahiert normalisierte Unicast-MAC und Nmap-Herstellernamen aus `<address>`."""
    for addr in host_elem.findall("address"):
        if addr.get("addrtype") == "mac":
            raw_mac = normalize_mac(addr.get("addr") or "")
            mac = raw_mac if is_valid_unicast_mac(raw_mac) else ""
            vendor = (addr.get("vendor") or "").strip()
            return mac, vendor
    return "", ""


def _extract_primary_hostname(host_elem: ET.Element) -> str:
    """Liest den ersten gefundenen Hostnamen ohne nachgestellten Punkt."""
    hostnames_elem = host_elem.find("hostnames")
    if hostnames_elem is None:
        return ""
    first_hn = hostnames_elem.find("hostname")
    if first_hn is None:
        return ""
    return (first_hn.get("name") or "").strip().rstrip(".")


def _parse_open_ports(host_elem: ET.Element) -> list[PortInfo]:
    """Parst alle offenen TCP-/UDP-Ports inkl. Service- und Versionsdaten."""
    ports: list[PortInfo] = []
    ports_elem = host_elem.find("ports")
    if ports_elem is None:
        return ports

    for port_elem in ports_elem.findall("port"):
        state_elem = port_elem.find("state")
        if state_elem is None:
            continue
        state = (state_elem.get("state") or "").lower()
        if "open" not in state:
            continue

        proto = (port_elem.get("protocol") or "tcp").upper()
        try:
            port_num = int(port_elem.get("portid") or "0")
        except ValueError:
            continue
        if port_num <= 0:
            continue

        svc_elem = port_elem.find("service")
        service_name = "unknown"
        product = ""
        version = ""
        extra_info = ""
        if svc_elem is not None:
            service_name = (svc_elem.get("name") or "unknown").strip() or "unknown"
            product = (svc_elem.get("product") or "").strip()
            version = (svc_elem.get("version") or "").strip()
            extra_info = (svc_elem.get("extrainfo") or "").strip()

        ports.append(
            PortInfo(
                protocol=proto,
                port=port_num,
                state=state,
                service=service_name,
                product=product,
                version=version,
                extra_info=extra_info,
            )
        )
    return sorted(ports, key=lambda p: (p.port, p.protocol))


def _parse_os_matches(host_elem: ET.Element) -> list[OSMatch]:
    """Parst OS-Fingerprinting-Treffer sortiert nach absteigender Genauigkeit."""
    parsed_os: list[OSMatch] = []
    os_elem = host_elem.find("os")
    if os_elem is None:
        return parsed_os

    for match_elem in os_elem.findall("osmatch"):
        name = (match_elem.get("name") or "").strip()
        if not name:
            continue
        try:
            acc = int(match_elem.get("accuracy") or "0")
        except ValueError:
            acc = 0

        os_family = ""
        os_gen = ""
        cpes: list[str] = []
        first_cls = match_elem.find("osclass")
        if first_cls is not None:
            os_family = (first_cls.get("osfamily") or "").strip()
            os_gen = (first_cls.get("osgen") or "").strip()
            cpes = [
                (cpe_el.text or "").strip()
                for cpe_el in first_cls.findall("cpe")
                if cpe_el.text and cpe_el.text.strip()
            ]

        parsed_os.append(
            OSMatch(
                name=name,
                accuracy=acc,
                os_family=os_family,
                os_gen=os_gen,
                cpe=cpes,
            )
        )
    return sorted(parsed_os, key=lambda m: m.accuracy, reverse=True)


def parse_nmap_discovery_xml(root: ET.Element) -> dict[str, dict[str, str]]:
    """Parst Nmap-XML-Ausgabe eines Host-Discovery-Scans (`-sn -oX -`)."""
    found: dict[str, dict[str, str]] = {}
    for host_elem in root.findall("host"):
        status = host_elem.find("status")
        if status is not None and status.get("state") != "up":
            continue

        ip_str = extract_ipv4_from_host_elem(host_elem)
        if not ip_str:
            continue

        mac, vendor = _extract_mac_and_vendor(host_elem)
        found[ip_str] = {
            "mac": mac,
            "vendor": vendor,
            "hostname": _extract_primary_hostname(host_elem),
        }
    return found


def apply_nmap_host_xml(
    host: HostInfo,
    host_elem: ET.Element,
    used_privileged: bool,
) -> None:
    """Überträgt Ports, Service-Versionen, OS-Matches und Metadaten aus Nmap-XML auf `host`."""
    mac, vendor = _extract_mac_and_vendor(host_elem)
    if not host.mac and mac:
        host.mac = mac
    if not host.vendor and vendor:
        host.vendor = vendor

    if not host.hostname:
        hostname = _extract_primary_hostname(host_elem)
        if hostname:
            host.hostname = hostname

    times_elem = host_elem.find("times")
    if times_elem is not None and times_elem.get("srtt"):
        try:
            # Nmap liefert srtt in Mikrosekunden -> Umrechnung in Millisekunden
            host.latency_ms = int(times_elem.get("srtt", "0")) / 1000.0
        except ValueError:
            pass

    host.ports = _parse_open_ports(host_elem)
    host.os_matches = _parse_os_matches(host_elem)

    if used_privileged and not host.os_matches and not host.os_note:
        host.os_note = (
            "Kein eindeutiger OS-Fingerprint (Firewall oder zu wenige offene/geschlossene Ports)"
        )
