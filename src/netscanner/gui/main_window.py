"""Hauptfenster der NetScope LAN-Scanner Desktop-Anwendung (PySide6 Dark Mode)."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from .. import __app_name__, __version__
from ..core.network_utils import (
    check_nmap_status,
    get_local_ip_and_subnet,
    is_admin,
    validate_cidr,
)
from ..core.scanner import SCAN_PROFILES
from ..models.device import DeviceType, HostInfo, ScanResult
from ..storage.json_exporter import build_default_export_filename, export_scan_result
from .icons import get_ui_icon, get_ui_pixmap
from .widgets.host_card import HostAccordionCard, NotificationBanner
from .workers import NetworkScanWorker


class MainWindow(QMainWindow):
    """Hauptfenster mit Subnetz-Steuerung, Filterleiste, Accordion-Hostliste und JSON-Export."""

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(f"{__app_name__} v{__version__}")
        self.setWindowIcon(get_ui_icon("radar", color="#38bdf8", size=24))
        self.resize(1120, 760)
        self.setMinimumSize(860, 580)

        self._worker: Optional[NetworkScanWorker] = None
        self._cards_by_ip: dict[str, HostAccordionCard] = {}
        self._last_result: Optional[ScanResult] = None
        self._scan_start_monotonic: float = 0.0

        self._elapsed_timer = QTimer(self)
        self._elapsed_timer.setInterval(500)
        self._elapsed_timer.timeout.connect(self._update_elapsed_label)

        self._build_ui()
        self._initialize_environment()

    def _build_ui(self) -> None:
        central = QWidget(self)
        central.setObjectName("CentralWidget")
        self.setCentralWidget(central)

        outer = QVBoxLayout(central)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        content_wrapper = QWidget(central)
        root = QVBoxLayout(content_wrapper)
        root.setContentsMargins(20, 18, 20, 10)
        root.setSpacing(14)
        outer.addWidget(content_wrapper, 1)

        # 1. Header-Leiste
        header_row = QHBoxLayout()
        header_row.setSpacing(12)

        logo_box = QLabel(central)
        logo_box.setFixedSize(42, 42)
        logo_box.setAlignment(Qt.AlignmentFlag.AlignCenter)
        logo_box.setPixmap(get_ui_pixmap("radar", color="#38bdf8", size=24))
        logo_box.setStyleSheet(
            "background-color: rgba(56, 189, 248, 0.14); "
            "border: 1px solid rgba(56, 189, 248, 0.35); border-radius: 11px;"
        )
        header_row.addWidget(logo_box)

        title_col = QVBoxLayout()
        title_col.setSpacing(1)
        title_lbl = QLabel(__app_name__, central)
        title_lbl.setObjectName("AppTitle")
        subtitle_lbl = QLabel(
            "Lokaler Netzwerk-Scanner mit Host-Heuristik, Service-Versionen & OS-Fingerprinting",
            central,
        )
        subtitle_lbl.setObjectName("AppSubtitle")
        title_col.addWidget(title_lbl)
        title_col.addWidget(subtitle_lbl)
        header_row.addLayout(title_col, 1)

        self._nmap_badge = QLabel("Prüfe Nmap…", central)
        self._nmap_badge.setProperty("badgeStyle", "warn")
        header_row.addWidget(self._nmap_badge)

        self._priv_badge = QLabel("Prüfe Rechte…", central)
        self._priv_badge.setProperty("badgeStyle", "warn")
        header_row.addWidget(self._priv_badge)

        root.addLayout(header_row)

        # 2. Steuerungsleiste
        control_card = QFrame(central)
        control_card.setObjectName("ControlPanel")
        ctrl_layout = QHBoxLayout(control_card)
        ctrl_layout.setContentsMargins(14, 12, 14, 12)
        ctrl_layout.setSpacing(10)

        cidr_label = QLabel("Subnetz (CIDR):", control_card)
        cidr_label.setStyleSheet("font-weight: 600; color: #cbd5e1;")
        ctrl_layout.addWidget(cidr_label)

        self._cidr_input = QLineEdit(control_card)
        self._cidr_input.setPlaceholderText("z. B. 192.168.1.0/24")
        self._cidr_input.setMinimumWidth(190)
        self._cidr_input.setMaximumWidth(260)
        self._cidr_input.returnPressed.connect(self._on_scan_button_clicked)
        ctrl_layout.addWidget(self._cidr_input)

        self._auto_subnet_btn = QPushButton("Auto", control_card)
        self._auto_subnet_btn.setIcon(get_ui_icon("refresh", color="#cbd5e1", size=15))
        self._auto_subnet_btn.setToolTip("Lokales Subnetz automatisch erkennen")
        self._auto_subnet_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._auto_subnet_btn.clicked.connect(self._detect_subnet)
        ctrl_layout.addWidget(self._auto_subnet_btn)

        profile_label = QLabel("Profil:", control_card)
        profile_label.setStyleSheet("font-weight: 600; color: #cbd5e1; margin-left: 6px;")
        ctrl_layout.addWidget(profile_label)

        self._profile_combo = QComboBox(control_card)
        for key, cfg in SCAN_PROFILES.items():
            self._profile_combo.addItem(cfg["label"], key)
        ctrl_layout.addWidget(self._profile_combo)

        ctrl_layout.addStretch(1)

        self._scan_btn = QPushButton("Scan starten", control_card)
        self._scan_btn.setObjectName("PrimaryButton")
        self._scan_btn.setIcon(get_ui_icon("play", color="#ffffff", size=14))
        self._scan_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._scan_btn.clicked.connect(self._on_scan_button_clicked)
        ctrl_layout.addWidget(self._scan_btn)

        self._export_btn = QPushButton("Als JSON exportieren", control_card)
        self._export_btn.setIcon(get_ui_icon("download", color="#e2e8f0", size=15))
        self._export_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._export_btn.setEnabled(False)
        self._export_btn.clicked.connect(self._export_json)
        ctrl_layout.addWidget(self._export_btn)

        root.addWidget(control_card)

        # 3. Warn-/Info-Banner-Stack
        self._banner_container = QWidget(central)
        self._banner_layout = QVBoxLayout(self._banner_container)
        self._banner_layout.setContentsMargins(0, 0, 0, 0)
        self._banner_layout.setSpacing(8)
        self._banner_container.setVisible(False)
        root.addWidget(self._banner_container)

        # 4. Filter- & Statistik-Leiste
        filter_bar = QFrame(central)
        filter_bar.setObjectName("FilterBar")
        f_layout = QHBoxLayout(filter_bar)
        f_layout.setContentsMargins(14, 9, 14, 9)
        f_layout.setSpacing(10)

        self._search_input = QLineEdit(filter_bar)
        self._search_input.setPlaceholderText(
            "Suchen nach IP, Hostname, MAC, Hersteller, OS oder Port…"
        )
        self._search_input.setClearButtonEnabled(True)
        self._search_input.textChanged.connect(self._apply_filters)
        f_layout.addWidget(self._search_input, 2)

        self._type_filter = QComboBox(filter_bar)
        self._type_filter.addItem("Alle Gerätetypen", "all")
        for dtype in DeviceType:
            self._type_filter.addItem(dtype.label, dtype.key)
        self._type_filter.currentIndexChanged.connect(self._apply_filters)
        f_layout.addWidget(self._type_filter)

        self._stats_label = QLabel("0 Hosts · 0 offene Ports", filter_bar)
        self._stats_label.setStyleSheet("color: #94a3b8; font-weight: 600; padding: 0 8px;")
        f_layout.addWidget(self._stats_label)

        expand_all_btn = QPushButton("Alle aufklappen", filter_bar)
        expand_all_btn.setObjectName("GhostButton")
        expand_all_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        expand_all_btn.clicked.connect(lambda: self._set_all_expanded(True))
        f_layout.addWidget(expand_all_btn)

        collapse_all_btn = QPushButton("Alle einklappen", filter_bar)
        collapse_all_btn.setObjectName("GhostButton")
        collapse_all_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        collapse_all_btn.clicked.connect(lambda: self._set_all_expanded(False))
        f_layout.addWidget(collapse_all_btn)

        root.addWidget(filter_bar)

        # 5. Scrollbare Host-Accordion-Liste
        self._scroll_area = QScrollArea(central)
        self._scroll_area.setWidgetResizable(True)
        self._scroll_area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

        self._scroll_content = QWidget()
        self._scroll_content.setObjectName("ScrollContent")
        self._cards_layout = QVBoxLayout(self._scroll_content)
        self._cards_layout.setContentsMargins(0, 2, 4, 16)
        self._cards_layout.setSpacing(10)

        self._empty_state = self._build_empty_state(self._scroll_content)
        self._cards_layout.addWidget(self._empty_state)
        self._cards_layout.addStretch(1)

        self._scroll_area.setWidget(self._scroll_content)
        root.addWidget(self._scroll_area, 1)

        # 6. Footer mit Fortschrittsbalken & Statusmeldungen (volle Breite)
        footer = QFrame(central)
        footer.setObjectName("StatusFooter")
        footer_layout = QVBoxLayout(footer)
        footer_layout.setContentsMargins(20, 10, 20, 12)
        footer_layout.setSpacing(6)

        self._progress_bar = QProgressBar(footer)
        self._progress_bar.setRange(0, 100)
        self._progress_bar.setValue(0)
        footer_layout.addWidget(self._progress_bar)

        status_row = QHBoxLayout()
        self._status_label = QLabel("Bereit für Netzwerk-Scan.", footer)
        self._status_label.setStyleSheet("color: #94a3b8; font-size: 12px;")
        status_row.addWidget(self._status_label, 1)

        self._timer_label = QLabel("", footer)
        self._timer_label.setObjectName("MonoLabel")
        self._timer_label.setStyleSheet("color: #64748b; font-size: 12px;")
        status_row.addWidget(self._timer_label)

        footer_layout.addLayout(status_row)
        outer.addWidget(footer)

    def _build_empty_state(self, parent: QWidget) -> QFrame:
        box = QFrame(parent)
        box.setStyleSheet(
            "background-color: #111827; border: 1px dashed #1e293b; border-radius: 14px;"
        )
        layout = QVBoxLayout(box)
        layout.setContentsMargins(32, 48, 32, 48)
        layout.setSpacing(10)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)

        icon = QLabel(box)
        icon.setPixmap(get_ui_pixmap("radar", color="#38bdf8", size=42))
        icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(icon)

        title = QLabel("Noch kein Netzwerk-Scan durchgeführt", box)
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title.setStyleSheet("font-size: 16px; font-weight: 700; color: #f1f5f9;")
        layout.addWidget(title)

        hint = QLabel(
            "Prüfen Sie das automatisch erkannte Subnetz oder geben Sie einen beliebigen "
            "CIDR-Bereich ein und klicken Sie auf „Scan starten“.\n"
            "Klicken Sie nach dem Scan auf ein Gerät, um Betriebssystem, Hersteller "
            "und alle offenen Ports im Detail anzuzeigen.",
            box,
        )
        hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
        hint.setWordWrap(True)
        hint.setStyleSheet("color: #94a3b8; font-size: 12.5px;")
        layout.addWidget(hint)
        return box

    # ------------------------------------------------------------------
    # Umgebungsprüfung beim Start
    # ------------------------------------------------------------------
    def _initialize_environment(self) -> None:
        self._detect_subnet()

        nmap_ok, nmap_info, _ = check_nmap_status()
        if nmap_ok:
            self._nmap_badge.setText(nmap_info)
            self._nmap_badge.setProperty("badgeStyle", "ok")
            self._nmap_badge.setToolTip("Nmap wurde erkannt und ist einsatzbereit.")
        else:
            self._nmap_badge.setText("Nmap fehlt (Fallback)")
            self._nmap_badge.setProperty("badgeStyle", "error")
            self._nmap_badge.setToolTip(nmap_info)
            self._add_banner(
                "warning",
                f"Hinweis: {nmap_info} Die App nutzt beim Scan automatisch einen "
                "Python-Basis-Scan (gängige TCP-Ports, ohne OS-Erkennung). "
                "Für vollständige Service-Versionen & OS-Fingerprinting bitte Nmap installieren.",
            )

        privileged = is_admin()
        if privileged:
            self._priv_badge.setText("Admin / Root aktiv")
            self._priv_badge.setProperty("badgeStyle", "ok")
            self._priv_badge.setToolTip(
                "Erhöhte Rechte vorhanden: SYN-Scan (-sS) und OS-Fingerprinting (-O) sind aktiv."
            )
        else:
            self._priv_badge.setText("Eingeschränkt (ohne OS-Scan)")
            self._priv_badge.setProperty("badgeStyle", "warn")
            self._priv_badge.setToolTip(
                "Ohne Admin-/Root-Rechte erfolgt ein automatischer Fallback auf TCP-Connect (-sT -sV)."
            )
            if nmap_ok:
                self._add_banner(
                    "info",
                    "Eingeschränkte Benutzerrechte erkannt: OS-Fingerprinting (-O) und "
                    "ARP/SYN-Scans erfordern Administrator- bzw. Root-Rechte. Beim Scan "
                    "wird automatisch ein Basis-Scan (-sT -sV) ohne OS-Erkennung verwendet.",
                )

        for badge in (self._nmap_badge, self._priv_badge):
            badge.style().unpolish(badge)
            badge.style().polish(badge)

    def _detect_subnet(self) -> None:
        local_ip, subnet = get_local_ip_and_subnet()
        self._cidr_input.setText(subnet)
        self._status_label.setText(
            f"Lokales Subnetz automatisch erkannt: {subnet} (Eigene IP: {local_ip})"
        )

    # ------------------------------------------------------------------
    # Banner-Verwaltung
    # ------------------------------------------------------------------
    def _clear_banners(self) -> None:
        while self._banner_layout.count():
            item = self._banner_layout.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()
        self._banner_container.setVisible(False)

    def _add_banner(self, severity: str, message: str) -> None:
        banner = NotificationBanner(severity, message, self._banner_container)
        self._banner_layout.addWidget(banner)
        self._banner_container.setVisible(True)

    # ------------------------------------------------------------------
    # Scan-Steuerung
    # ------------------------------------------------------------------
    def _on_scan_button_clicked(self) -> None:
        if self._worker is not None and self._worker.isRunning():
            self._worker.cancel()
            self._scan_btn.setEnabled(False)
            self._scan_btn.setText("Wird abgebrochen…")
            return

        cidr_raw = self._cidr_input.text().strip()
        ok, msg_or_cidr, network = validate_cidr(cidr_raw)
        if not ok or network is None:
            QMessageBox.warning(self, "Ungültiges Subnetz", msg_or_cidr)
            self._cidr_input.setFocus()
            return

        if network.num_addresses > 1024:
            answer = QMessageBox.question(
                self,
                "Großes Subnetz erkannt",
                f"Das Subnetz {msg_or_cidr} umfasst {network.num_addresses - 2:,} Hosts.\n"
                "Ein vollständiger Scan kann deutlich länger dauern.\n\n"
                "Möchten Sie den Scan trotzdem starten?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                return

        self._cidr_input.setText(msg_or_cidr)
        self._start_scan(msg_or_cidr)

    def _start_scan(self, cidr: str) -> None:
        self._clear_banners()
        self._clear_host_cards()
        self._last_result = None
        self._export_btn.setEnabled(False)
        self._empty_state.setVisible(False)

        profile_key = str(self._profile_combo.currentData() or "fast")

        self._cidr_input.setEnabled(False)
        self._auto_subnet_btn.setEnabled(False)
        self._profile_combo.setEnabled(False)
        self._scan_btn.setObjectName("DangerButton")
        self._scan_btn.setText("Abbrechen")
        self._scan_btn.setIcon(get_ui_icon("stop", color="#ffffff", size=14))
        self._scan_btn.style().unpolish(self._scan_btn)
        self._scan_btn.style().polish(self._scan_btn)

        self._progress_bar.setRange(0, 100)
        self._progress_bar.setValue(0)
        self._scan_start_monotonic = time.monotonic()
        self._timer_label.setText("00:00")
        self._elapsed_timer.start()

        self._worker = NetworkScanWorker(cidr=cidr, profile_key=profile_key, parent=self)
        self._worker.progress_changed.connect(self._on_progress_changed)
        self._worker.status_changed.connect(self._on_status_changed)
        self._worker.warning_occurred.connect(self._add_banner)
        self._worker.host_discovered.connect(self._on_host_discovered)
        self._worker.host_updated.connect(self._on_host_updated)
        self._worker.scan_finished.connect(self._on_scan_finished)
        self._worker.scan_error.connect(self._on_scan_error)
        self._worker.start()

    def _restore_idle_ui(self) -> None:
        self._elapsed_timer.stop()
        self._cidr_input.setEnabled(True)
        self._auto_subnet_btn.setEnabled(True)
        self._profile_combo.setEnabled(True)

        self._scan_btn.setEnabled(True)
        self._scan_btn.setObjectName("PrimaryButton")
        self._scan_btn.setText("Scan starten")
        self._scan_btn.setIcon(get_ui_icon("play", color="#ffffff", size=14))
        self._scan_btn.style().unpolish(self._scan_btn)
        self._scan_btn.style().polish(self._scan_btn)

    def _update_elapsed_label(self) -> None:
        elapsed = int(time.monotonic() - self._scan_start_monotonic)
        mins, secs = divmod(elapsed, 60)
        self._timer_label.setText(f"{mins:02d}:{secs:02d}")

    # ------------------------------------------------------------------
    # Worker-Signale
    # ------------------------------------------------------------------
    def _on_progress_changed(self, current: int, maximum: int) -> None:
        self._progress_bar.setRange(0, max(1, maximum))
        self._progress_bar.setValue(current)

    def _on_status_changed(self, message: str) -> None:
        self._status_label.setText(message)

    def _on_host_discovered(self, host: HostInfo) -> None:
        if host.ip in self._cards_by_ip:
            self._cards_by_ip[host.ip].update_host(host)
        else:
            card = HostAccordionCard(host, self._scroll_content)
            insert_idx = max(0, self._cards_layout.count() - 1)
            self._cards_layout.insertWidget(insert_idx, card)
            self._cards_by_ip[host.ip] = card
            self._export_btn.setEnabled(True)

        self._apply_filters()
        self._update_stats()

    def _on_host_updated(self, host: HostInfo) -> None:
        card = self._cards_by_ip.get(host.ip)
        if card is not None:
            card.update_host(host)
        else:
            self._on_host_discovered(host)
        self._apply_filters()
        self._update_stats()

    def _on_scan_finished(self, result: ScanResult) -> None:
        self._last_result = result
        self._restore_idle_ui()
        self._update_stats()
        self._export_btn.setEnabled(True)

        if not self._cards_by_ip:
            self._empty_state.setVisible(True)

        if self._worker is not None:
            self._worker.deleteLater()
            self._worker = None

    def _on_scan_error(self, error_message: str) -> None:
        self._restore_idle_ui()
        self._add_banner("error", f"Fehler beim Netzwerk-Scan: {error_message}")
        self._status_label.setText("Scan mit Fehler beendet.")
        if not self._cards_by_ip:
            self._empty_state.setVisible(True)
        if self._worker is not None:
            self._worker.deleteLater()
            self._worker = None

    # ------------------------------------------------------------------
    # Host-Karten-Verwaltung, Filter & Statistik
    # ------------------------------------------------------------------
    def _clear_host_cards(self) -> None:
        for card in self._cards_by_ip.values():
            self._cards_layout.removeWidget(card)
            card.deleteLater()
        self._cards_by_ip.clear()
        self._update_stats()

    def _apply_filters(self) -> None:
        query = self._search_input.text().strip()
        dtype_key = str(self._type_filter.currentData() or "all")
        visible_count = 0
        for card in self._cards_by_ip.values():
            matches = card.matches_filter(query, dtype_key)
            card.setVisible(matches)
            if matches:
                visible_count += 1
        self._update_stats(visible_override=visible_count if (query or dtype_key != "all") else None)

    def _update_stats(self, visible_override: Optional[int] = None) -> None:
        total_hosts = len(self._cards_by_ip)
        total_ports = sum(len(c.host.open_ports) for c in self._cards_by_ip.values())
        if visible_override is not None and visible_override != total_hosts:
            self._stats_label.setText(
                f"{visible_override}/{total_hosts} Hosts · {total_ports} offene Ports"
            )
        else:
            host_lbl = "Host" if total_hosts == 1 else "Hosts"
            port_lbl = "offener Port" if total_ports == 1 else "offene Ports"
            self._stats_label.setText(f"{total_hosts} {host_lbl} · {total_ports} {port_lbl}")

    def _set_all_expanded(self, expanded: bool) -> None:
        for card in self._cards_by_ip.values():
            if card.isVisible():
                card.set_expanded(expanded, animate=False)

    # ------------------------------------------------------------------
    # JSON-Export über storage.json_exporter
    # ------------------------------------------------------------------
    def _build_export_result(self) -> Optional[ScanResult]:
        if self._last_result is not None:
            return self._last_result
        if not self._cards_by_ip:
            return None

        now_iso = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        nmap_ok, nmap_info, _ = check_nmap_status()
        return ScanResult(
            subnet=self._cidr_input.text().strip(),
            started_at=now_iso,
            finished_at=now_iso,
            duration_seconds=max(0.0, time.monotonic() - self._scan_start_monotonic),
            scan_profile=self._profile_combo.currentText(),
            nmap_available=nmap_ok,
            nmap_version=nmap_info if nmap_ok else "",
            is_privileged=is_admin(),
            fallback_mode=not (nmap_ok and is_admin()),
            hosts=[c.host for c in self._cards_by_ip.values()],
        )

    def _export_json(self) -> None:
        result = self._build_export_result()
        if result is None:
            QMessageBox.information(
                self, "Keine Daten vorhanden", "Es liegen noch keine Scan-Ergebnisse vor."
            )
            return

        default_path = str(Path.home() / build_default_export_filename())
        file_path, _ = QFileDialog.getSaveFileName(
            self,
            "Scan-Ergebnisse als JSON exportieren",
            default_path,
            "JSON-Dateien (*.json);;Alle Dateien (*.*)",
        )
        if not file_path:
            return

        try:
            saved_path = export_scan_result(result, file_path)
            self._status_label.setText(f"Scan-Ergebnisse erfolgreich exportiert: {saved_path}")
            QMessageBox.information(
                self,
                "Export erfolgreich",
                f"Die Netzwerk-Scan-Daten wurden erfolgreich gespeichert:\n{saved_path}",
            )
        except OSError as exc:
            QMessageBox.critical(
                self,
                "Export fehlgeschlagen",
                f"Die Datei konnte nicht geschrieben werden:\n{exc}",
            )

    def closeEvent(self, event) -> None:
        if self._worker is not None and self._worker.isRunning():
            self._worker.cancel()
            self._worker.wait(3000)
        super().closeEvent(event)
