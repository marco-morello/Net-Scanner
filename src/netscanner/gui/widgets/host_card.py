"""Einklappbare Host-Accordion-Karte inkl. Port-Detailtabelle sowie Hinweisbanner."""

from __future__ import annotations

from typing import Optional

from PySide6.QtCore import (
    QEasingCurve,
    QEvent,
    QPropertyAnimation,
    Qt,
    Signal,
)
from PySide6.QtGui import QColor, QFont, QMouseEvent
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QProgressBar,
    QPushButton,
    QSizePolicy,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ...models.device import HostInfo
from ..icons import get_device_pixmap, get_ui_pixmap


class NotificationBanner(QFrame):
    """Schließbares Warn- oder Hinweisbanner innerhalb der Hauptoberfläche."""

    def __init__(
        self,
        severity: str,
        message: str,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        object_names = {
            "warning": "BannerWarning",
            "error": "BannerError",
            "info": "BannerInfo",
        }
        icon_colors = {
            "warning": "#fbbf24",
            "error": "#fb7185",
            "info": "#38bdf8",
        }
        self.setObjectName(object_names.get(severity, "BannerInfo"))

        layout = QHBoxLayout(self)
        layout.setContentsMargins(12, 9, 10, 9)
        layout.setSpacing(10)

        icon_label = QLabel(self)
        icon_label.setPixmap(
            get_ui_pixmap("warning", color=icon_colors.get(severity, "#38bdf8"), size=18)
        )
        icon_label.setFixedSize(20, 20)
        layout.addWidget(icon_label, 0, Qt.AlignmentFlag.AlignTop)

        msg_label = QLabel(message, self)
        msg_label.setWordWrap(True)
        msg_label.setStyleSheet("color: #f1f5f9; font-size: 12.5px;")
        layout.addWidget(msg_label, 1)

        close_btn = QPushButton("×", self)
        close_btn.setFixedSize(24, 24)
        close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        close_btn.setStyleSheet(
            "QPushButton { background: transparent; border: none; color: #94a3b8; "
            "font-size: 16px; font-weight: 700; padding: 0; }"
            "QPushButton:hover { color: #f8fafc; }"
        )
        close_btn.clicked.connect(self.close_banner)
        layout.addWidget(close_btn, 0, Qt.AlignmentFlag.AlignTop)

    def close_banner(self) -> None:
        self.setVisible(False)
        self.deleteLater()


class HostAccordionCard(QFrame):
    """Klickbare Host-Karte nach dem Accordion-Prinzip mit weicher Aufklapp-Animation.

    Eingeklappte Ansicht:
      - Gerätetyp-Icon (farbige SVG-Badge)
      - Hostname (oder Hersteller als Fallback) + Gerätetyp-Badge
      - IP-Adresse & MAC-Adresse (Monospace)
      - Port-Zähler / Scan-Status + Chevron

    Ausgeklappte Detailansicht:
      - Erkanntes Betriebssystem (OS-Detection inkl. Genauigkeit in %)
      - MAC-Hersteller (Vendor) & Klassifikations-Begründung
      - Tabellarische Übersicht aller offenen Ports (Protokoll, Port, Status, Service, Software-Version)
    """

    toggled = Signal(str, bool)  # (ip, is_expanded)

    def __init__(self, host: HostInfo, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.host = host
        self._expanded = False

        self.setObjectName("HostCard")
        self.setProperty("expanded", False)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

        self._root_layout = QVBoxLayout(self)
        self._root_layout.setContentsMargins(0, 0, 0, 0)
        self._root_layout.setSpacing(0)

        self._build_header()
        self._build_detail_panel()
        self._setup_animation()
        self.update_host(host)

    def _build_header(self) -> None:
        self._header = QFrame(self)
        self._header.setObjectName("HostCardHeader")
        self._header.setCursor(Qt.CursorShape.PointingHandCursor)
        self._header.installEventFilter(self)

        h_layout = QHBoxLayout(self._header)
        h_layout.setContentsMargins(14, 11, 14, 11)
        h_layout.setSpacing(12)

        self._icon_box = QLabel(self._header)
        self._icon_box.setFixedSize(40, 40)
        self._icon_box.setAlignment(Qt.AlignmentFlag.AlignCenter)
        h_layout.addWidget(self._icon_box)

        name_col = QVBoxLayout()
        name_col.setSpacing(3)

        name_top = QHBoxLayout()
        name_top.setSpacing(8)
        self._name_label = QLabel(self._header)
        self._name_label.setObjectName("HostPrimaryName")
        name_top.addWidget(self._name_label)

        self._role_badge = QLabel(self._header)
        self._role_badge.setVisible(False)
        name_top.addWidget(self._role_badge)
        name_top.addStretch(1)

        name_bottom = QHBoxLayout()
        name_bottom.setSpacing(8)
        self._type_badge = QLabel(self._header)
        name_bottom.addWidget(self._type_badge)

        self._vendor_sub = QLabel(self._header)
        self._vendor_sub.setObjectName("MutedLabel")
        name_bottom.addWidget(self._vendor_sub)
        name_bottom.addStretch(1)

        name_col.addLayout(name_top)
        name_col.addLayout(name_bottom)
        h_layout.addLayout(name_col, 3)

        ip_col = QVBoxLayout()
        ip_col.setSpacing(2)
        ip_cap = QLabel("IP-ADRESSE", self._header)
        ip_cap.setObjectName("SectionLabel")
        self._ip_label = QLabel(self._header)
        self._ip_label.setObjectName("MonoLabel")
        self._ip_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        ip_col.addWidget(ip_cap)
        ip_col.addWidget(self._ip_label)
        h_layout.addLayout(ip_col, 1)

        mac_col = QVBoxLayout()
        mac_col.setSpacing(2)
        mac_cap = QLabel("MAC-ADRESSE", self._header)
        mac_cap.setObjectName("SectionLabel")
        self._mac_label = QLabel(self._header)
        self._mac_label.setObjectName("MonoLabel")
        self._mac_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        mac_col.addWidget(mac_cap)
        mac_col.addWidget(self._mac_label)
        h_layout.addLayout(mac_col, 2)

        self._ports_badge = QLabel(self._header)
        self._ports_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._ports_badge.setMinimumWidth(98)
        h_layout.addWidget(self._ports_badge)

        self._chevron_label = QLabel(self._header)
        self._chevron_label.setFixedSize(20, 20)
        self._chevron_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._chevron_label.setPixmap(
            get_ui_pixmap("chevron_right", color="#94a3b8", size=18)
        )
        h_layout.addWidget(self._chevron_label)

        self._root_layout.addWidget(self._header)

    def _build_detail_panel(self) -> None:
        self._detail_container = QFrame(self)
        self._detail_container.setObjectName("HostDetailContainer")
        self._detail_container.setMaximumHeight(0)
        self._detail_container.setVisible(False)

        detail_layout = QVBoxLayout(self._detail_container)
        detail_layout.setContentsMargins(16, 14, 16, 16)
        detail_layout.setSpacing(12)

        meta_row = QHBoxLayout()
        meta_row.setSpacing(12)

        os_box = QFrame(self._detail_container)
        os_box.setObjectName("DetailMetaBox")
        os_layout = QVBoxLayout(os_box)
        os_layout.setContentsMargins(12, 10, 12, 10)
        os_layout.setSpacing(6)

        os_header_row = QHBoxLayout()
        os_title = QLabel("BETRIEBSSYSTEM (OS-DETECTION)", os_box)
        os_title.setObjectName("SectionLabel")
        os_header_row.addWidget(os_title)
        os_header_row.addStretch(1)

        self._os_accuracy_badge = QLabel(os_box)
        self._os_accuracy_badge.setVisible(False)
        os_header_row.addWidget(self._os_accuracy_badge)
        os_layout.addLayout(os_header_row)

        self._os_value_label = QLabel("Wird analysiert…", os_box)
        self._os_value_label.setWordWrap(True)
        self._os_value_label.setStyleSheet("font-size: 13px; font-weight: 600; color: #f8fafc;")
        os_layout.addWidget(self._os_value_label)

        self._os_bar = QProgressBar(os_box)
        self._os_bar.setObjectName("OsAccuracyBar")
        self._os_bar.setRange(0, 100)
        self._os_bar.setValue(0)
        self._os_bar.setTextVisible(False)
        self._os_bar.setVisible(False)
        os_layout.addWidget(self._os_bar)

        self._os_sub_label = QLabel("", os_box)
        self._os_sub_label.setObjectName("MutedLabel")
        self._os_sub_label.setWordWrap(True)
        self._os_sub_label.setVisible(False)
        os_layout.addWidget(self._os_sub_label)
        os_layout.addStretch(1)

        meta_row.addWidget(os_box, 1)

        vendor_box = QFrame(self._detail_container)
        vendor_box.setObjectName("DetailMetaBox")
        vendor_layout = QVBoxLayout(vendor_box)
        vendor_layout.setContentsMargins(12, 10, 12, 10)
        vendor_layout.setSpacing(6)

        vendor_title = QLabel("MAC-HERSTELLER (VENDOR) & ERKENNUNG", vendor_box)
        vendor_title.setObjectName("SectionLabel")
        vendor_layout.addWidget(vendor_title)

        self._vendor_detail_label = QLabel("Unbekannt", vendor_box)
        self._vendor_detail_label.setWordWrap(True)
        self._vendor_detail_label.setStyleSheet(
            "font-size: 13px; font-weight: 600; color: #f8fafc;"
        )
        vendor_layout.addWidget(self._vendor_detail_label)

        self._reason_label = QLabel("", vendor_box)
        self._reason_label.setObjectName("MutedLabel")
        self._reason_label.setWordWrap(True)
        vendor_layout.addWidget(self._reason_label)

        self._discovery_label = QLabel("", vendor_box)
        self._discovery_label.setObjectName("MutedLabel")
        vendor_layout.addWidget(self._discovery_label)
        vendor_layout.addStretch(1)

        meta_row.addWidget(vendor_box, 1)
        detail_layout.addLayout(meta_row)

        ports_title = QLabel("OFFENE PORTS & DIENSTE", self._detail_container)
        ports_title.setObjectName("SectionLabel")
        detail_layout.addWidget(ports_title)

        self._ports_empty_label = QLabel(
            "Ports werden noch gescannt…", self._detail_container
        )
        self._ports_empty_label.setStyleSheet(
            "color: #94a3b8; background-color: #0b1120; border: 1px dashed #1e293b; "
            "border-radius: 8px; padding: 12px;"
        )
        detail_layout.addWidget(self._ports_empty_label)

        self._ports_table = QTableWidget(0, 5, self._detail_container)
        self._ports_table.setObjectName("PortsTable")
        self._ports_table.setHorizontalHeaderLabels(
            ["Protokoll", "Port", "Status", "Service", "Software & Version"]
        )
        self._ports_table.setAlternatingRowColors(True)
        self._ports_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._ports_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._ports_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._ports_table.verticalHeader().setVisible(False)
        self._ports_table.setShowGrid(False)
        self._ports_table.setFocusPolicy(Qt.FocusPolicy.NoFocus)

        header = self._ports_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)

        self._ports_table.setVisible(False)
        detail_layout.addWidget(self._ports_table)

        self._root_layout.addWidget(self._detail_container)

    def _setup_animation(self) -> None:
        self._anim = QPropertyAnimation(self._detail_container, b"maximumHeight", self)
        self._anim.setDuration(220)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._anim.finished.connect(self._on_animation_finished)

    def _on_animation_finished(self) -> None:
        if self._expanded:
            self._detail_container.setMaximumHeight(16777215)
        else:
            self._detail_container.setVisible(False)

    def eventFilter(self, watched, event) -> bool:
        if watched is self._header and event.type() == QEvent.Type.MouseButtonRelease:
            mouse_ev: QMouseEvent = event  # type: ignore[assignment]
            if mouse_ev.button() == Qt.MouseButton.LeftButton:
                self.set_expanded(not self._expanded)
                return True
        return super().eventFilter(watched, event)

    @property
    def is_expanded(self) -> bool:
        return self._expanded

    def set_expanded(self, expanded: bool, animate: bool = True) -> None:
        if self._expanded == expanded:
            return
        self._expanded = expanded

        self.setProperty("expanded", expanded)
        self.style().unpolish(self)
        self.style().polish(self)

        self._chevron_label.setPixmap(
            get_ui_pixmap(
                "chevron_down" if expanded else "chevron_right",
                color="#38bdf8" if expanded else "#94a3b8",
                size=18,
            )
        )

        self._anim.stop()
        if expanded:
            self._detail_container.setVisible(True)
            self._detail_container.setMaximumHeight(16777215)
            self._detail_container.adjustSize()
            target_h = self._detail_container.sizeHint().height()
            if animate:
                self._detail_container.setMaximumHeight(0)
                self._anim.setStartValue(0)
                self._anim.setEndValue(target_h)
                self._anim.start()
            else:
                self._detail_container.setMaximumHeight(16777215)
        else:
            current_h = self._detail_container.height()
            if animate and current_h > 0:
                self._anim.setStartValue(current_h)
                self._anim.setEndValue(0)
                self._anim.start()
            else:
                self._detail_container.setMaximumHeight(0)
                self._detail_container.setVisible(False)

        self.toggled.emit(self.host.ip, expanded)

    def update_host(self, host: HostInfo) -> None:
        """Aktualisiert alle Anzeigefelder (Header & Detailansicht) anhand von `HostInfo`."""
        self.host = host
        dtype = host.device_type

        self._icon_box.setPixmap(get_device_pixmap(dtype, size=22))
        self._icon_box.setStyleSheet(
            f"background-color: {dtype.badge_bg}; "
            f"border: 1px solid {dtype.accent_color}; "
            "border-radius: 10px;"
        )
        self._icon_box.setToolTip(
            f"{dtype.label}\nErkennung: {host.classification_reason or 'Heuristik'}"
        )

        self._name_label.setText(host.display_name)

        role_tags: list[str] = []
        if host.is_gateway:
            role_tags.append("Gateway")
        if host.is_local_host:
            role_tags.append("Dieser PC")
        if role_tags:
            self._role_badge.setText(" · ".join(role_tags))
            self._role_badge.setStyleSheet(
                "background-color: rgba(99, 102, 241, 0.20); color: #a5b4fc; "
                "border: 1px solid rgba(129, 140, 248, 0.40); border-radius: 6px; "
                "padding: 1px 7px; font-size: 10.5px; font-weight: 600;"
            )
            self._role_badge.setVisible(True)
        else:
            self._role_badge.setVisible(False)

        self._type_badge.setText(dtype.label)
        self._type_badge.setStyleSheet(
            f"background-color: {dtype.badge_bg}; color: {dtype.accent_color}; "
            "border-radius: 6px; padding: 1px 7px; font-size: 11px; font-weight: 600;"
        )

        if host.hostname and host.vendor and host.hostname != host.vendor:
            self._vendor_sub.setText(host.vendor)
            self._vendor_sub.setVisible(True)
        else:
            self._vendor_sub.setVisible(False)

        self._ip_label.setText(host.ip)
        self._mac_label.setText(host.mac if host.mac else "Nicht ermittelt")

        open_ports = host.open_ports
        if not host.scan_complete:
            self._ports_badge.setText("Analysiere…")
            self._ports_badge.setStyleSheet(
                "background-color: rgba(245, 158, 11, 0.14); color: #fbbf24; "
                "border: 1px solid rgba(251, 191, 36, 0.35); border-radius: 10px; "
                "padding: 4px 10px; font-size: 11.5px; font-weight: 600;"
            )
        elif open_ports:
            count = len(open_ports)
            label = "1 Port" if count == 1 else f"{count} Ports"
            self._ports_badge.setText(label)
            self._ports_badge.setStyleSheet(
                "background-color: rgba(56, 189, 248, 0.15); color: #38bdf8; "
                "border: 1px solid rgba(56, 189, 248, 0.36); border-radius: 10px; "
                "padding: 4px 10px; font-size: 11.5px; font-weight: 700;"
            )
        else:
            self._ports_badge.setText("0 Ports")
            self._ports_badge.setStyleSheet(
                "background-color: rgba(148, 163, 184, 0.10); color: #94a3b8; "
                "border: 1px solid rgba(148, 163, 184, 0.25); border-radius: 10px; "
                "padding: 4px 10px; font-size: 11.5px; font-weight: 600;"
            )

        self._update_os_section(host)
        self._update_vendor_section(host)
        self._update_ports_table(host)

    def _update_os_section(self, host: HostInfo) -> None:
        best_os = host.best_os
        if best_os is not None:
            self._os_value_label.setText(best_os.name)
            self._os_accuracy_badge.setText(f"{best_os.accuracy} % Genauigkeit")
            acc_color = "#34d399" if best_os.accuracy >= 90 else "#fbbf24"
            self._os_accuracy_badge.setStyleSheet(
                f"background-color: rgba(52, 211, 153, 0.14); color: {acc_color}; "
                "border-radius: 6px; padding: 1px 8px; font-size: 11px; font-weight: 700;"
            )
            self._os_accuracy_badge.setVisible(True)
            self._os_bar.setValue(max(0, min(100, best_os.accuracy)))
            self._os_bar.setVisible(True)

            extras: list[str] = []
            if best_os.os_family:
                fam = f"{best_os.os_family} {best_os.os_gen}".strip()
                extras.append(f"Familie: {fam}")
            if len(host.os_matches) > 1:
                alt = host.os_matches[1]
                extras.append(f"Alternative: {alt.name} ({alt.accuracy} %)")
            if extras:
                self._os_sub_label.setText(" · ".join(extras))
                self._os_sub_label.setVisible(True)
            else:
                self._os_sub_label.setVisible(False)
        else:
            self._os_accuracy_badge.setVisible(False)
            self._os_bar.setVisible(False)
            if not host.scan_complete:
                self._os_value_label.setText("Wird per OS-Fingerprinting geprüft…")
                self._os_sub_label.setVisible(False)
            else:
                self._os_value_label.setText("Nicht erkannt")
                self._os_sub_label.setText(
                    host.os_note or "Kein eindeutiger OS-Fingerprint ermittelbar."
                )
                self._os_sub_label.setVisible(True)

    def _update_vendor_section(self, host: HostInfo) -> None:
        self._vendor_detail_label.setText(
            host.vendor if host.vendor else "Unbekannter Hersteller"
        )
        reason_text = (
            f"Heuristik: {host.classification_reason}"
            if host.classification_reason
            else "Heuristik: Keine spezifischen Merkmale"
        )
        self._reason_label.setText(reason_text)

        meta_parts: list[str] = []
        if host.hostname:
            meta_parts.append(f"Hostname: {host.hostname}")
        if host.discovery_method:
            meta_parts.append(f"Erkennung: {host.discovery_method}")
        self._discovery_label.setText(" · ".join(meta_parts))
        self._discovery_label.setVisible(bool(meta_parts))

    def _update_ports_table(self, host: HostInfo) -> None:
        open_ports = host.open_ports
        if not open_ports:
            self._ports_table.setVisible(False)
            self._ports_empty_label.setVisible(True)
            self._ports_empty_label.setText(
                "Ports werden noch gescannt…"
                if not host.scan_complete
                else "Keine offenen Ports im gewählten Scan-Profil gefunden."
            )
            return

        self._ports_empty_label.setVisible(False)
        self._ports_table.setVisible(True)
        self._ports_table.setRowCount(len(open_ports))

        mono_font = QFont("Consolas", 10)
        mono_font.setStyleHint(QFont.StyleHint.Monospace)

        for row_idx, port_info in enumerate(open_ports):
            proto_item = QTableWidgetItem(port_info.protocol.upper())
            proto_item.setFont(mono_font)
            proto_item.setForeground(
                QColor("#38bdf8" if port_info.protocol.upper() == "TCP" else "#c084fc")
            )

            port_item = QTableWidgetItem(str(port_info.port))
            port_item.setFont(mono_font)
            port_item.setForeground(QColor("#f8fafc"))

            state_item = QTableWidgetItem(port_info.state)
            state_item.setForeground(QColor("#34d399"))

            service_item = QTableWidgetItem(port_info.service or "unknown")
            service_item.setForeground(QColor("#e2e8f0"))

            version_item = QTableWidgetItem(port_info.software_version)
            version_item.setForeground(
                QColor("#cbd5e1" if port_info.software_version != "–" else "#64748b")
            )

            self._ports_table.setItem(row_idx, 0, proto_item)
            self._ports_table.setItem(row_idx, 1, port_item)
            self._ports_table.setItem(row_idx, 2, state_item)
            self._ports_table.setItem(row_idx, 3, service_item)
            self._ports_table.setItem(row_idx, 4, version_item)
            self._ports_table.setRowHeight(row_idx, 30)

        header_h = self._ports_table.horizontalHeader().height() or 30
        rows_h = len(open_ports) * 30 + 6
        self._ports_table.setFixedHeight(min(header_h + rows_h, 300))

    def matches_filter(self, query: str, device_type_key: str) -> bool:
        """Prüft, ob die Karte dem Suchtext und Gerätetyp-Filter entspricht."""
        if device_type_key != "all" and self.host.device_type.key != device_type_key:
            return False
        if not query:
            return True

        q = query.lower()
        haystack_parts = [
            self.host.ip,
            self.host.mac,
            self.host.hostname,
            self.host.vendor,
            self.host.device_type.label,
            self.host.best_os.name if self.host.best_os else "",
        ]
        haystack_parts.extend(
            f"{p.port} {p.service} {p.product} {p.version}" for p in self.host.open_ports
        )
        return q in " ".join(haystack_parts).lower()
