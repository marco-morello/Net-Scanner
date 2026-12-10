"""Modernes Dark-Mode-Stylesheet (QSS) für die gesamte PySide6-Anwendung."""

DARK_STYLESHEET = """
/* === Globale Basis === */
QMainWindow, QWidget#CentralWidget {
    background-color: #0b1120;
    color: #e2e8f0;
    font-family: "Segoe UI", "Inter", "Ubuntu", "Helvetica Neue", sans-serif;
    font-size: 13px;
}

QLabel {
    color: #e2e8f0;
    background: transparent;
}

QLabel#AppTitle {
    font-size: 20px;
    font-weight: 700;
    color: #f8fafc;
    letter-spacing: -0.3px;
}

QLabel#AppSubtitle {
    font-size: 12px;
    color: #94a3b8;
}

QLabel#SectionLabel {
    font-size: 11px;
    font-weight: 700;
    color: #94a3b8;
    text-transform: uppercase;
    letter-spacing: 0.7px;
}

/* === Karten & Container === */
QFrame#ControlPanel, QFrame#FilterBar {
    background-color: #111827;
    border: 1px solid #1e293b;
    border-radius: 12px;
}

QFrame#StatusFooter {
    background-color: #111827;
    border-top: 1px solid #1e293b;
}

/* === Status-Badges im Header === */
QLabel[badgeStyle="ok"] {
    background-color: rgba(16, 185, 129, 0.14);
    color: #34d399;
    border: 1px solid rgba(52, 211, 153, 0.32);
    border-radius: 11px;
    padding: 3px 10px;
    font-size: 11px;
    font-weight: 600;
}

QLabel[badgeStyle="warn"] {
    background-color: rgba(245, 158, 11, 0.14);
    color: #fbbf24;
    border: 1px solid rgba(251, 191, 36, 0.34);
    border-radius: 11px;
    padding: 3px 10px;
    font-size: 11px;
    font-weight: 600;
}

QLabel[badgeStyle="error"] {
    background-color: rgba(244, 63, 94, 0.14);
    color: #fb7185;
    border: 1px solid rgba(251, 113, 133, 0.34);
    border-radius: 11px;
    padding: 3px 10px;
    font-size: 11px;
    font-weight: 600;
}

/* === Eingabefelder & Dropdowns === */
QLineEdit {
    background-color: #0f172a;
    color: #f8fafc;
    border: 1px solid #334155;
    border-radius: 8px;
    padding: 7px 12px;
    selection-background-color: #0284c7;
}

QLineEdit:focus {
    border: 1px solid #38bdf8;
    background-color: #0f172a;
}

QLineEdit:disabled {
    color: #64748b;
    background-color: #0d1424;
}

QComboBox {
    background-color: #0f172a;
    color: #f8fafc;
    border: 1px solid #334155;
    border-radius: 8px;
    padding: 7px 12px;
    min-width: 170px;
}

QComboBox:hover {
    border-color: #475569;
}

QComboBox:focus {
    border-color: #38bdf8;
}

QComboBox::drop-down {
    border: none;
    width: 24px;
}

QComboBox QAbstractItemView {
    background-color: #1e293b;
    color: #f1f5f9;
    border: 1px solid #334155;
    selection-background-color: #0284c7;
    selection-color: #ffffff;
    outline: none;
}

/* === Buttons === */
QPushButton {
    background-color: #1e293b;
    color: #e2e8f0;
    border: 1px solid #334155;
    border-radius: 8px;
    padding: 8px 14px;
    font-weight: 600;
}

QPushButton:hover {
    background-color: #273549;
    border-color: #475569;
}

QPushButton:pressed {
    background-color: #172133;
}

QPushButton:disabled {
    background-color: #131c2e;
    color: #475569;
    border-color: #1e293b;
}

QPushButton#PrimaryButton {
    background-color: #0284c7;
    color: #ffffff;
    border: 1px solid #0ea5e9;
    padding: 8px 18px;
}

QPushButton#PrimaryButton:hover {
    background-color: #0ea5e9;
}

QPushButton#PrimaryButton:pressed {
    background-color: #0369a1;
}

QPushButton#DangerButton {
    background-color: #be123c;
    color: #ffffff;
    border: 1px solid #f43f5e;
    padding: 8px 18px;
}

QPushButton#DangerButton:hover {
    background-color: #e11d48;
}

QPushButton#GhostButton {
    background-color: transparent;
    border: 1px solid #263244;
    color: #94a3b8;
    padding: 5px 10px;
    font-size: 12px;
}

QPushButton#GhostButton:hover {
    background-color: #1e293b;
    color: #f1f5f9;
}

/* === Warn- / Info-Banner === */
QFrame#BannerWarning {
    background-color: rgba(245, 158, 11, 0.12);
    border: 1px solid rgba(245, 158, 11, 0.42);
    border-radius: 10px;
}

QFrame#BannerInfo {
    background-color: rgba(56, 189, 248, 0.10);
    border: 1px solid rgba(56, 189, 248, 0.35);
    border-radius: 10px;
}

QFrame#BannerError {
    background-color: rgba(244, 63, 94, 0.13);
    border: 1px solid rgba(244, 63, 94, 0.45);
    border-radius: 10px;
}

/* === Host Accordion Card === */
QFrame#HostCard {
    background-color: #111827;
    border: 1px solid #1e293b;
    border-radius: 12px;
}

QFrame#HostCard:hover {
    border-color: #334155;
}

QFrame#HostCard[expanded="true"] {
    border-color: #38bdf8;
    background-color: #111b2e;
}

QFrame#HostCardHeader {
    background-color: transparent;
    border-radius: 11px;
}

QFrame#HostCardHeader:hover {
    background-color: rgba(148, 163, 184, 0.06);
}

QFrame#HostDetailContainer {
    background-color: #0d1424;
    border-top: 1px solid #1e293b;
    border-bottom-left-radius: 11px;
    border-bottom-right-radius: 11px;
}

QFrame#DetailMetaBox {
    background-color: #131d31;
    border: 1px solid #1e293b;
    border-radius: 9px;
}

QLabel#HostPrimaryName {
    font-size: 14px;
    font-weight: 700;
    color: #f8fafc;
}

QLabel#MonoLabel {
    font-family: "Cascadia Code", "JetBrains Mono", "Consolas", "Fira Code", monospace;
    font-size: 12.5px;
    color: #cbd5e1;
}

QLabel#MutedLabel {
    font-size: 12px;
    color: #94a3b8;
}

/* === Port-Tabelle in der Detailansicht === */
QTableWidget#PortsTable {
    background-color: #0b1120;
    alternate-background-color: #10192b;
    color: #e2e8f0;
    border: 1px solid #1e293b;
    border-radius: 8px;
    gridline-color: #1e293b;
    selection-background-color: rgba(56, 189, 248, 0.18);
    selection-color: #f8fafc;
    outline: none;
}

QTableWidget#PortsTable::item {
    padding: 5px 10px;
    border: none;
}

QHeaderView::section {
    background-color: #131d31;
    color: #94a3b8;
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
    padding: 7px 10px;
    border: none;
    border-bottom: 1px solid #1e293b;
}

/* === Fortschrittsbalken === */
QProgressBar {
    background-color: #1e293b;
    border: none;
    border-radius: 5px;
    height: 10px;
    text-align: center;
    color: transparent;
}

QProgressBar::chunk {
    background-color: qlineargradient(
        x1: 0, y1: 0, x2: 1, y2: 0,
        stop: 0 #0284c7,
        stop: 1 #38bdf8
    );
    border-radius: 5px;
}

QProgressBar#OsAccuracyBar {
    background-color: #1e293b;
    border-radius: 4px;
    height: 7px;
}

QProgressBar#OsAccuracyBar::chunk {
    background-color: #34d399;
    border-radius: 4px;
}

/* === ScrollArea & Scrollbars === */
QScrollArea {
    background-color: transparent;
    border: none;
}

QWidget#ScrollContent {
    background-color: transparent;
}

QScrollBar:vertical {
    background-color: #0b1120;
    width: 10px;
    margin: 2px;
    border-radius: 5px;
}

QScrollBar::handle:vertical {
    background-color: #334155;
    min-height: 28px;
    border-radius: 5px;
}

QScrollBar::handle:vertical:hover {
    background-color: #475569;
}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical,
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {
    background: none;
    height: 0px;
}
"""
