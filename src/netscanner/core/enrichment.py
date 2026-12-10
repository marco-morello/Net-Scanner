"""Host-Anreicherung: MAC-Vendor-Lookup (OUI), Reverse-DNS und Gerätetyp-Klassifikation."""

from __future__ import annotations

import socket
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Optional

from ..models.device import HostInfo
from .classifier import classify_device
from .network_utils import MacVendorResolver, get_local_mac_for_ip, resolve_hostname


class HostEnricher:
    """Reichert entdeckte Hosts mit OUI-Hersteller, Hostname, Rolle und Gerätetyp an."""

    def __init__(self, vendor_resolver: Optional[MacVendorResolver] = None) -> None:
        self._vendor_resolver = vendor_resolver or MacVendorResolver()

    def enrich_initial(
        self,
        hosts: list[HostInfo],
        local_ip: str,
        gateway_ip: Optional[str],
        cancel_event: threading.Event,
    ) -> None:
        """Löst Hostnamen (Reverse-DNS), MAC-Hersteller und initiale Klassifikation parallel auf."""

        def enrich_one(host: HostInfo) -> None:
            if cancel_event.is_set():
                return
            if host.ip == local_ip:
                host.is_local_host = True
                if not host.mac:
                    host.mac = get_local_mac_for_ip(local_ip)
                if not host.hostname:
                    host.hostname = socket.gethostname()
            if gateway_ip and host.ip == gateway_ip:
                host.is_gateway = True
            if host.mac and not host.vendor:
                host.vendor = self._vendor_resolver.lookup(host.mac)
            if not host.hostname:
                host.hostname = resolve_hostname(host.ip, timeout=0.9)

            dtype, reason = classify_device(host)
            host.device_type = dtype
            host.classification_reason = reason

        with ThreadPoolExecutor(max_workers=16) as pool:
            list(pool.map(enrich_one, hosts))

    def finalize_host(self, host: HostInfo) -> HostInfo:
        """Aktualisiert Hersteller & Klassifikation nach dem tiefen Port-/OS-Scan."""
        if not host.vendor and host.mac:
            host.vendor = self._vendor_resolver.lookup(host.mac)
        dtype, reason = classify_device(host)
        host.device_type = dtype
        host.classification_reason = reason
        host.scan_complete = True
        return host
