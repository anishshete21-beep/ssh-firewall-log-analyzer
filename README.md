# SSH & Firewall Log Analyzer

A Python-based SIEM-style security log monitoring and rule-based anomaly detection tool built for Linux (Kali / Ubuntu). It parses SSH authentication logs and UFW/iptables-style firewall logs, detects suspicious patterns using configurable thresholds, stores results in SQLite, and presents them in an interactive dark-mode Streamlit dashboard.

## Features
- **Log Parsing (`src/parser.py`):** Extracts timestamps, source IPs, usernames, event types, and actions from SSH (`auth.log`) and UFW firewall logs while safely skipping malformed lines.
- **Rule-Based Detection (`src/detector.py`):**
  - Repeated SSH failures (`>= 5` failures from one IP within `5` minutes)
  - Failure followed by a successful SSH login (`>= 3` failures before success)
  - Repeated firewall denies (`>= 5` `UFW_BLOCK` events from one IP within `5` minutes)
- **Local Storage (`src/database.py`):** Stores normalized events and generated alerts in SQLite (`data/logs.db`).
- **SIEM Dashboard (`app.py`):** Built with Streamlit and Matplotlib, featuring 5 tabs (**Dashboard**, **Logs & Events**, **Threats**, **Reports**, **Settings**), severity KPI cards, charts, filtering, and CSV report export.

## Setup & Usage
1. Activate virtual environment: `source venv/bin/activate`
2. Install dependencies: `pip install -r requirements.txt`
3. Run the dashboard: `streamlit run app.py`

## Disclaimer
Intended for educational monitoring and analysis on authorized or synthetic sample logs only. Alerts indicate activity worth reviewing and do not prove malicious intent.

git add README.md
git commit -m "Update README"
git push