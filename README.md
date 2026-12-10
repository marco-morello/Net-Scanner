# NetScope LAN Scanner

Moderne Desktop-Anwendung (Python 3.10+ & PySide6 im Dark Mode) zum asynchronen Scannen lokaler Netzwerke (LAN) mit automatischer Subnetz-Erkennung, intelligenter Gerätetyp-Heuristik, aufklappbaren Host-Details (Accordion), OS-Fingerprinting und JSON-Export/Import.

## System-Voraussetzungen

### 1. Nmap (System-Tool)
Für detaillierte Port-, Service-Versions- und OS-Erkennung muss **Nmap** im System installiert sein:
- **Windows:** Offizieller Installer von <https://nmap.org/download.html> (inkl. **Npcap** im Installer aktivieren – erforderlich für ARP-, SYN- und OS-Scans). Alternativ per `winget install Insecure.Nmap`.
- **Linux (Debian/Ubuntu):** `sudo apt update && sudo apt install nmap`
- **macOS (Homebrew):** `brew install nmap`

> **Automatischer Fallback:** Ist Nmap nicht installiert, zeigt die GUI eine verständliche Warnung und fällt automatisch auf einen Pure-Python-Basis-Scan (gängige LAN-TCP-Ports + ARP-Cache) zurück.

### 2. Administrator- / Root-Rechte
Für **OS-Fingerprinting (`-O`)**, **SYN-Scans (`-sS`)** und **Layer-2-ARP-Broadcasts (Scapy)** sind erhöhte Rechte erforderlich:
- **Windows:** Terminal / PowerShell als **Administrator** ausführen.
- **Linux / macOS:** Anwendung mit `sudo -E PYTHONPATH=src python3 -m netscanner.main` starten.

> **Automatischer Fallback:** Ohne erhöhte Rechte schaltet die Anwendung automatisch auf unprivilegiertes TCP-Connect-Scanning (`-sT -sV`) ohne OS-Erkennung um und blendet einen Hinweis in der GUI ein.

## Installation & Start

```powershell
python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux / macOS:
# source .venv/bin/activate

pip install -r requirements.txt

# Start (direkt oder als Modul):
python src/netscanner/main.py
# Alternativ:
# $env:PYTHONPATH = "src"; python -m netscanner.main
```

## PyInstaller-Build (Windows `.exe` ohne Konsolenfenster)

```powershell
pyinstaller --clean --noconfirm NetScanner.spec
```

Der Windows-`CREATE_NO_WINDOW`-Patch in `src/netscanner/core/win_subprocess.py` wird in `src/netscanner/main.py` vor allen Drittanbieter-Imports aktiviert, sodass beim Scannen keine Konsolenfenster aufpoppen.

## Unit-Tests ausführen

```powershell
python -m unittest discover -s tests -v
```

## Projektstruktur (`src`-Layout & Separation of Concerns)

```text
Net-Scanner/
├── src/
│   └── netscanner/
│       ├── __init__.py
│       ├── main.py                 # Einstiegspunkt: Windows-Subprocess-Patch & QApplication-Start
│       ├── models/
│       │   ├── __init__.py
│       │   └── device.py           # Dataclasses (HostInfo, PortInfo, OSMatch, ScanResult, DeviceType)
│       ├── core/
│       │   ├── __init__.py
│       │   ├── win_subprocess.py   # Globaler Windows-CREATE_NO_WINDOW-Patch
│       │   ├── scanner.py          # Schlanker Orchestrator & Fassade (`NetworkScanner`)
│       │   ├── discovery.py        # Host-Discovery (Scapy-ARP, Nmap `-sn`, TCP-Fallback)
│       │   ├── port_scanner.py     # Tiefer Port-/Service-/OS-Scan inkl. Batching & Fallback
│       │   ├── nmap_runner.py      # Nmap-Subprozess-Runner (`-oX -`, Abbruch, CREATE_NO_WINDOW)
│       │   ├── parser.py           # Nmap-XML-Parser -> `models.device`-Datenklassen
│       │   ├── enrichment.py       # MAC-Vendor-Lookup, Reverse-DNS & Heuristik-Integration
│       │   ├── classifier.py       # Gerätetyp-Heuristik (OUI, Ports, Hostname, OS)
│       │   └── network_utils.py    # Subnetz-Erkennung, Admin-Check, Nmap-Pfad, ARP & MAC-Vendor
│       ├── storage/
│       │   ├── __init__.py
│       │   └── json_exporter.py    # JSON-Serialisierung & -Deserialisierung
│       └── gui/
│           ├── __init__.py
│           ├── icons.py            # Selbstenthaltene HiDPI-SVG-Icons
│           ├── styles.py           # Modernes Dark-Mode-Stylesheet (QSS)
│           ├── main_window.py      # Hauptfenster, Toolbar, Fortschritt, Export-Trigger
│           ├── workers.py          # QThread-Worker als asynchroner Wrapper für core/scanner.py
│           └── widgets/
│               ├── __init__.py
│               └── host_card.py    # Einklappbare Accordion-Karte, Port-Tabelle & Banner
├── tests/                          # Unit-Tests für Classifier, JSON-Exporter & Core-Scanner
├── NetScanner.spec                 # PyInstaller-Konfiguration (`console=False`, `uac_admin=True`)
├── requirements.txt
└── README.md
```
