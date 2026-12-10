"""Datenklassen und Enums für Hosts, offene Ports, OS-Erkennung und Scan-Ergebnisse."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


class DeviceType(Enum):
    """Klassifizierte Gerätetypen inkl. Anzeige-Metadaten für das Dark-Mode-UI."""

    PC_LAPTOP = ("pc_laptop", "PC / Laptop", "#38bdf8", "rgba(56, 189, 248, 0.16)")
    SMART_TV_MEDIA = (
        "smart_tv_media",
        "Smart-TV / Media",
        "#c084fc",
        "rgba(192, 132, 252, 0.16)",
    )
    SMARTPHONE = (
        "smartphone",
        "Smartphone / Tablet",
        "#34d399",
        "rgba(52, 211, 153, 0.16)",
    )
    ROUTER_SWITCH = (
        "router_switch",
        "Router / Switch",
        "#fbbf24",
        "rgba(251, 191, 36, 0.16)",
    )
    IOT_SMART_HOME = (
        "iot_smart_home",
        "IoT / Smart-Home",
        "#fb923c",
        "rgba(251, 146, 60, 0.16)",
    )
    UNKNOWN = ("unknown", "Unbekannt", "#94a3b8", "rgba(148, 163, 184, 0.16)")

    def __init__(self, key: str, label: str, accent_color: str, badge_bg: str) -> None:
        self.key = key
        self.label = label
        self.accent_color = accent_color
        self.badge_bg = badge_bg

    @classmethod
    def from_key(cls, key: Optional[str]) -> DeviceType:
        """Löst einen serialisierten Schlüssel (z. B. 'pc_laptop') sicher in ein Enum auf."""
        if not key:
            return cls.UNKNOWN
        norm = str(key).strip().lower()
        for member in cls:
            if member.key == norm or member.name.lower() == norm:
                return member
        return cls.UNKNOWN


@dataclass
class PortInfo:
    """Repräsentiert einen einzelnen gefundenen Netzwerk-Port eines Hosts."""

    protocol: str  # "TCP" oder "UDP"
    port: int
    state: str = "open"
    service: str = "unknown"
    product: str = ""
    version: str = ""
    extra_info: str = ""

    @property
    def software_version(self) -> str:
        """Formatiert Produktname, Version und Zusatzinformationen lesbar."""
        parts = [p.strip() for p in (self.product, self.version) if p and p.strip()]
        base = " ".join(parts)
        if self.extra_info and self.extra_info.strip():
            extra = self.extra_info.strip()
            return f"{base} ({extra})" if base else extra
        return base if base else "–"

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocol": self.protocol.upper(),
            "port": self.port,
            "state": self.state,
            "service": self.service,
            "product": self.product,
            "version": self.version,
            "extra_info": self.extra_info,
            "software_version": self.software_version,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PortInfo:
        return cls(
            protocol=str(data.get("protocol", "TCP")).upper(),
            port=int(data["port"]),
            state=str(data.get("state", "open")),
            service=str(data.get("service", "unknown") or "unknown"),
            product=str(data.get("product", "") or ""),
            version=str(data.get("version", "") or ""),
            extra_info=str(data.get("extra_info", "") or ""),
        )


@dataclass
class OSMatch:
    """Einzelner Treffer der Betriebssystem-Erkennung (OS-Fingerprinting)."""

    name: str
    accuracy: int = 0
    os_family: str = ""
    os_gen: str = ""
    cpe: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "accuracy_percent": self.accuracy,
            "os_family": self.os_family,
            "os_gen": self.os_gen,
            "cpe": list(self.cpe),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> OSMatch:
        raw_acc = data.get("accuracy_percent", data.get("accuracy", 0))
        raw_cpe = data.get("cpe") or []
        return cls(
            name=str(data.get("name", "")),
            accuracy=int(raw_acc),
            os_family=str(data.get("os_family", "") or ""),
            os_gen=str(data.get("os_gen", "") or ""),
            cpe=[str(c) for c in raw_cpe],
        )


@dataclass
class HostInfo:
    """Vollständige Datenstruktur für einen im LAN entdeckten Host."""

    ip: str
    mac: str = ""
    vendor: str = ""
    hostname: str = ""
    status: str = "up"
    discovery_method: str = ""
    latency_ms: Optional[float] = None
    device_type: DeviceType = DeviceType.UNKNOWN
    classification_reason: str = ""
    os_matches: list[OSMatch] = field(default_factory=list)
    os_note: str = ""
    ports: list[PortInfo] = field(default_factory=list)
    is_local_host: bool = False
    is_gateway: bool = False
    scan_complete: bool = False

    @property
    def display_name(self) -> str:
        """Hostname als Primärname, ansonsten Herstellername oder IP-Fallback."""
        if self.hostname and self.hostname != self.ip:
            return self.hostname
        if self.vendor:
            return self.vendor
        return f"Unbekanntes Gerät ({self.ip})"

    @property
    def best_os(self) -> Optional[OSMatch]:
        """Liefert den OS-Treffer mit der höchsten Genauigkeit."""
        if not self.os_matches:
            return None
        return max(self.os_matches, key=lambda m: m.accuracy)

    @property
    def open_ports(self) -> list[PortInfo]:
        """Liefert alle offenen Ports sortiert nach Portnummer und Protokoll."""
        return sorted(
            [p for p in self.ports if "open" in p.state.lower()],
            key=lambda p: (p.port, p.protocol),
        )

    def to_dict(self) -> dict[str, Any]:
        best = self.best_os
        return {
            "ip": self.ip,
            "mac": self.mac or None,
            "vendor": self.vendor or None,
            "hostname": self.hostname or None,
            "display_name": self.display_name,
            "status": self.status,
            "discovery_method": self.discovery_method or None,
            "latency_ms": round(self.latency_ms, 2) if self.latency_ms is not None else None,
            "is_local_host": self.is_local_host,
            "is_gateway": self.is_gateway,
            "device_type": {
                "key": self.device_type.key,
                "label": self.device_type.label,
                "reason": self.classification_reason or None,
            },
            "os_detection": {
                "best_match": best.to_dict() if best else None,
                "all_matches": [m.to_dict() for m in self.os_matches],
                "note": self.os_note or None,
            },
            "open_ports_count": len(self.open_ports),
            "ports": [p.to_dict() for p in self.open_ports],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> HostInfo:
        dtype_raw = data.get("device_type")
        if isinstance(dtype_raw, dict):
            device_type = DeviceType.from_key(dtype_raw.get("key"))
            reason = str(dtype_raw.get("reason") or "")
        else:
            device_type = DeviceType.from_key(dtype_raw)
            reason = ""

        os_section = data.get("os_detection") or {}
        all_matches_raw = os_section.get("all_matches") or []
        os_matches = [OSMatch.from_dict(m) for m in all_matches_raw if isinstance(m, dict)]
        if not os_matches and isinstance(os_section.get("best_match"), dict):
            os_matches = [OSMatch.from_dict(os_section["best_match"])]

        ports_raw = data.get("ports") or []
        ports = [PortInfo.from_dict(p) for p in ports_raw if isinstance(p, dict)]

        latency_raw = data.get("latency_ms")
        latency = float(latency_raw) if latency_raw is not None else None

        return cls(
            ip=str(data["ip"]),
            mac=str(data.get("mac") or ""),
            vendor=str(data.get("vendor") or ""),
            hostname=str(data.get("hostname") or ""),
            status=str(data.get("status") or "up"),
            discovery_method=str(data.get("discovery_method") or ""),
            latency_ms=latency,
            device_type=device_type,
            classification_reason=reason,
            os_matches=os_matches,
            os_note=str(os_section.get("note") or ""),
            ports=ports,
            is_local_host=bool(data.get("is_local_host", False)),
            is_gateway=bool(data.get("is_gateway", False)),
            scan_complete=True,
        )


@dataclass
class ScanResult:
    """Zusammenfassung eines kompletten Netzwerk-Scans für Anzeige & JSON-Export."""

    subnet: str
    started_at: str
    finished_at: str
    duration_seconds: float
    scan_profile: str
    nmap_available: bool
    nmap_version: str
    is_privileged: bool
    fallback_mode: bool
    cancelled: bool = False
    warnings: list[str] = field(default_factory=list)
    hosts: list[HostInfo] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "scan_metadata": {
                "subnet": self.subnet,
                "started_at": self.started_at,
                "finished_at": self.finished_at,
                "duration_seconds": round(self.duration_seconds, 2),
                "scan_profile": self.scan_profile,
                "nmap_available": self.nmap_available,
                "nmap_version": self.nmap_version or None,
                "is_privileged": self.is_privileged,
                "fallback_mode": self.fallback_mode,
                "cancelled": self.cancelled,
                "warnings": list(self.warnings),
                "hosts_found": len(self.hosts),
                "total_open_ports": sum(len(h.open_ports) for h in self.hosts),
            },
            "hosts": [h.to_dict() for h in self.hosts],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ScanResult:
        if not isinstance(data, dict) or "scan_metadata" not in data:
            raise ValueError("Ungültiges Scan-JSON: Schlüssel 'scan_metadata' fehlt.")

        meta = data["scan_metadata"]
        if not isinstance(meta, dict):
            raise ValueError("Ungültiges Scan-JSON: 'scan_metadata' muss ein Objekt sein.")

        hosts_raw = data.get("hosts", [])
        if not isinstance(hosts_raw, list):
            raise ValueError("Ungültiges Scan-JSON: 'hosts' muss eine Liste sein.")

        hosts = [HostInfo.from_dict(h) for h in hosts_raw if isinstance(h, dict)]
        warnings = [str(w) for w in (meta.get("warnings") or [])]

        return cls(
            subnet=str(meta.get("subnet") or ""),
            started_at=str(meta.get("started_at") or ""),
            finished_at=str(meta.get("finished_at") or ""),
            duration_seconds=float(meta.get("duration_seconds", 0.0)),
            scan_profile=str(meta.get("scan_profile") or ""),
            nmap_available=bool(meta.get("nmap_available", False)),
            nmap_version=str(meta.get("nmap_version") or ""),
            is_privileged=bool(meta.get("is_privileged", False)),
            fallback_mode=bool(meta.get("fallback_mode", False)),
            cancelled=bool(meta.get("cancelled", False)),
            warnings=warnings,
            hosts=hosts,
        )
