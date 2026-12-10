"""Selbstenthaltene SVG-Vektor-Icons für Gerätetypen und UI-Elemente (HiDPI-fähig)."""

from __future__ import annotations

from functools import lru_cache

from PySide6.QtCore import QByteArray, Qt
from PySide6.QtGui import QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer

from ..models.device import DeviceType


_DEVICE_SVGS: dict[DeviceType, str] = {
    DeviceType.PC_LAPTOP: """
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"
         stroke="{color}" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
      <rect x="3" y="4" width="18" height="12" rx="2"/>
      <path d="M2 20h20"/>
      <path d="M8 16v4"/>
      <path d="M16 16v4"/>
    </svg>
    """,
    DeviceType.SMART_TV_MEDIA: """
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"
         stroke="{color}" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
      <rect x="2" y="5" width="20" height="13" rx="2"/>
      <path d="M8 21h8"/>
      <path d="M12 18v3"/>
      <polygon points="10,9 15,11.5 10,14" fill="{color}" stroke="none"/>
    </svg>
    """,
    DeviceType.SMARTPHONE: """
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"
         stroke="{color}" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
      <rect x="6" y="2" width="12" height="20" rx="2.5"/>
      <line x1="12" y1="18" x2="12.01" y2="18" stroke-width="2.4"/>
      <line x1="10" y1="5" x2="14" y2="5"/>
    </svg>
    """,
    DeviceType.ROUTER_SWITCH: """
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"
         stroke="{color}" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
      <rect x="2" y="14" width="20" height="7" rx="2"/>
      <path d="M6.01 17.5h.01"/>
      <path d="M10.01 17.5h.01"/>
      <path d="M15 14v-3"/>
      <path d="M12.2 8.2a4 4 0 0 1 5.6 0"/>
      <path d="M9.4 5.4a8 8 0 0 1 11.2 0"/>
    </svg>
    """,
    DeviceType.IOT_SMART_HOME: """
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"
         stroke="{color}" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
      <path d="M3 10.5 12 3l9 7.5"/>
      <path d="M5 9.5V20a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V9.5"/>
      <circle cx="12" cy="14" r="2.2"/>
      <path d="M12 11.8v-1.3"/>
      <path d="M12 17.5v-1.3"/>
      <path d="M9.8 14H8.5"/>
      <path d="M15.5 14h-1.3"/>
    </svg>
    """,
    DeviceType.UNKNOWN: """
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"
         stroke="{color}" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
      <circle cx="12" cy="12" r="9"/>
      <path d="M9.4 9.5a2.8 2.8 0 0 1 5.2 1.2c0 1.8-2.6 2.1-2.6 3.5"/>
      <line x1="12" y1="17.5" x2="12.01" y2="17.5" stroke-width="2.4"/>
    </svg>
    """,
}

_UI_SVGS: dict[str, str] = {
    "radar": """
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"
         stroke="{color}" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
      <circle cx="12" cy="12" r="9.5"/>
      <circle cx="12" cy="12" r="5.5"/>
      <circle cx="12" cy="12" r="1.5" fill="{color}"/>
      <path d="M12 12 18.5 5.5"/>
    </svg>
    """,
    "play": """
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="{color}"
         stroke="{color}" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
      <polygon points="6,4 20,12 6,20"/>
    </svg>
    """,
    "stop": """
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="{color}"
         stroke="{color}" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
      <rect x="5" y="5" width="14" height="14" rx="2"/>
    </svg>
    """,
    "download": """
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"
         stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
      <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/>
      <polyline points="7 10 12 15 17 10"/>
      <line x1="12" y1="15" x2="12" y2="3"/>
    </svg>
    """,
    "refresh": """
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"
         stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
      <path d="M21 12a9 9 0 1 1-2.64-6.36"/>
      <polyline points="21 3 21 9 15 9"/>
    </svg>
    """,
    "chevron_right": """
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"
         stroke="{color}" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
      <polyline points="9 6 15 12 9 18"/>
    </svg>
    """,
    "chevron_down": """
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"
         stroke="{color}" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
      <polyline points="6 9 12 15 18 9"/>
    </svg>
    """,
    "warning": """
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"
         stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
      <path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
      <line x1="12" y1="9" x2="12" y2="13"/>
      <line x1="12" y1="17" x2="12.01" y2="17"/>
    </svg>
    """,
    "shield": """
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"
         stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
    </svg>
    """,
}


@lru_cache(maxsize=128)
def _render_svg_pixmap(svg_markup: str, size: int, dpr: int = 2) -> QPixmap:
    """Rendert einen SVG-String gestochen scharf auf ein HiDPI-QPixmap."""
    pixel_size = size * dpr
    pixmap = QPixmap(pixel_size, pixel_size)
    pixmap.fill(Qt.GlobalColor.transparent)
    renderer = QSvgRenderer(QByteArray(svg_markup.encode("utf-8")))
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, True)
    renderer.render(painter)
    painter.end()
    pixmap.setDevicePixelRatio(float(dpr))
    return pixmap


def get_device_pixmap(device_type: DeviceType, size: int = 22) -> QPixmap:
    """Gibt das passende farbige SVG-Pixmap für einen Gerätetyp zurück."""
    template = _DEVICE_SVGS.get(device_type, _DEVICE_SVGS[DeviceType.UNKNOWN])
    svg = template.format(color=device_type.accent_color)
    return _render_svg_pixmap(svg, size=size)


def get_ui_pixmap(name: str, color: str = "#e2e8f0", size: int = 18) -> QPixmap:
    """Gibt ein UI-Icon als QPixmap zurück."""
    template = _UI_SVGS[name]
    return _render_svg_pixmap(template.format(color=color), size=size)


def get_ui_icon(name: str, color: str = "#e2e8f0", size: int = 18) -> QIcon:
    """Gibt ein UI-Icon als QIcon (z. B. für QPushButton) zurück."""
    return QIcon(get_ui_pixmap(name, color=color, size=size))
