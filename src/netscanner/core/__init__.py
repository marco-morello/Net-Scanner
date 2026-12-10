"""Kern-Netzwerklogik: Orchestrator, Discovery, Port-Scanner, XML-Parser & Enrichment."""

from .classifier import classify_device
from .discovery import (
    discover_subnet_hosts,
    discover_via_nmap,
    discover_via_python_fallback,
    discover_via_scapy_arp,
)
from .enrichment import HostEnricher
from .network_utils import (
    MacVendorResolver,
    check_nmap_status,
    find_nmap_executable,
    get_default_gateway_ip,
    get_local_ip_and_subnet,
    get_local_mac_for_ip,
    is_admin,
    is_valid_unicast_mac,
    normalize_mac,
    read_system_arp_table,
    resolve_hostname,
    validate_cidr,
)
from .nmap_runner import NmapExecutionError, NmapProcessRunner, ScanCancelledError
from .parser import (
    apply_nmap_host_xml,
    extract_ipv4_from_host_elem,
    parse_nmap_discovery_xml,
)
from .port_scanner import (
    DEFAULT_NMAP_BATCH_SIZE,
    DEFAULT_NMAP_MAX_WORKERS,
    SCAN_PROFILES,
    chunk_hosts,
    scan_batch_with_nmap,
    scan_host_python_fallback,
    scan_hosts_deep,
)
from .scanner import NetworkScanner, ScanCallbacks
from .win_subprocess import (
    NO_WINDOW_CREATIONFLAGS,
    build_hidden_startupinfo,
    install_no_console_patch,
)

__all__ = [
    "SCAN_PROFILES",
    "DEFAULT_NMAP_MAX_WORKERS",
    "DEFAULT_NMAP_BATCH_SIZE",
    "NetworkScanner",
    "ScanCallbacks",
    "NmapProcessRunner",
    "NmapExecutionError",
    "ScanCancelledError",
    "HostEnricher",
    "discover_subnet_hosts",
    "discover_via_scapy_arp",
    "discover_via_nmap",
    "discover_via_python_fallback",
    "scan_hosts_deep",
    "scan_batch_with_nmap",
    "scan_host_python_fallback",
    "chunk_hosts",
    "extract_ipv4_from_host_elem",
    "apply_nmap_host_xml",
    "parse_nmap_discovery_xml",
    "classify_device",
    "MacVendorResolver",
    "check_nmap_status",
    "find_nmap_executable",
    "get_default_gateway_ip",
    "get_local_ip_and_subnet",
    "get_local_mac_for_ip",
    "is_admin",
    "is_valid_unicast_mac",
    "normalize_mac",
    "read_system_arp_table",
    "resolve_hostname",
    "validate_cidr",
    "NO_WINDOW_CREATIONFLAGS",
    "build_hidden_startupinfo",
    "install_no_console_patch",
]
