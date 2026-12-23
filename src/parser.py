import re
from datetime import datetime

# --- Linux SSH Regexes (auth.log & journalctl short-iso, incl. sshd-session) ---
RE_LINUX_SSH_FAIL = re.compile(
    r"^(?P<ts>(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})).*?"
    r"(?:sshd|sshd-session)\[\d+\]:\s+(?:Failed password|Invalid user).*?(?:for (?:invalid user )?(?P<user>\S+))\s+from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)"
)
RE_LINUX_SSH_OK = re.compile(
    r"^(?P<ts>(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})).*?"
    r"(?:sshd|sshd-session)\[\d+\]:\s+Accepted\s+\S+\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)"
)

# --- Windows OpenSSH Regexes (Event Viewer / PowerShell export) ---
RE_WIN_TS = re.compile(r"(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}|\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}:\d{2}(?:\s+[AP]M)?)")
RE_WIN_SSH_FAIL = re.compile(r"(?:Failed password|Invalid user).*?for\s+(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)", re.IGNORECASE)
RE_WIN_SSH_OK = re.compile(r"Accepted\s+\S+\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)", re.IGNORECASE)

# --- Linux UFW Regex ---
RE_LINUX_UFW = re.compile(
    r"^(?P<ts>(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})).*?"
    r"\[UFW\s+(?P<action>BLOCK|ALLOW|AUDIT)\].*?SRC=(?P<ip>\d+\.\d+\.\d+\.\d+)"
)

# --- Windows Firewall (pfirewall.log) Regex ---
# Format: date time action protocol src-ip dst-ip src-port dst-port size ...
RE_WIN_FW = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<action>DROP|ALLOW)\s+\S+\s+(?P<ip>\d+\.\d+\.\d+\.\d+)"
)


def _normalize_ts(raw_ts: str) -> str:
    raw_ts = raw_ts.strip().replace("T", " ")
    # Remove timezone suffix if present (e.g., +0530)
    raw_ts = re.sub(r"[+-]\d{2}:?\d{2}$", "", raw_ts).strip()
    year = datetime.now().year
    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%b %d %H:%M:%S",
        "%m/%d/%Y %I:%M:%S %p",
        "%d/%m/%Y %H:%M:%S",
        "%m/%d/%Y %H:%M:%S",
    ):
        try:
            dt = datetime.strptime(raw_ts, fmt)
            if dt.year == 1900:
                dt = dt.replace(year=year)
            return dt.strftime("%Y-%m-%d %H:%M:%S")
        except ValueError:
            continue
    return raw_ts


def parse_ssh_log(file_path: str):
    """Auto-detects and parses Linux (auth.log / journalctl) and Windows (OpenSSH) SSH logs."""
    events = []
    skipped = 0
    last_win_ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue

            # Track Windows Event Viewer TimeCreated lines
            if line.lower().startswith("timecreated"):
                m_ts = RE_WIN_TS.search(line)
                if m_ts:
                    last_win_ts = _normalize_ts(m_ts.group(1))
                continue

            # 1) Linux SSH Failed
            m = RE_LINUX_SSH_FAIL.search(line)
            if m:
                events.append({
                    "timestamp": _normalize_ts(m.group("ts")),
                    "source": "Linux SSH",
                    "event_type": "SSH_FAILED",
                    "username": m.group("user"),
                    "src_ip": m.group("ip"),
                    "action": "FAIL",
                    "details": line,
                })
                continue

            # 2) Linux SSH Accepted
            m = RE_LINUX_SSH_OK.search(line)
            if m:
                events.append({
                    "timestamp": _normalize_ts(m.group("ts")),
                    "source": "Linux SSH",
                    "event_type": "SSH_ACCEPTED",
                    "username": m.group("user"),
                    "src_ip": m.group("ip"),
                    "action": "ALLOW",
                    "details": line,
                })
                continue

            # 3) Windows OpenSSH Failed
            m = RE_WIN_SSH_FAIL.search(line)
            if m:
                events.append({
                    "timestamp": last_win_ts,
                    "source": "Windows SSH",
                    "event_type": "SSH_FAILED",
                    "username": m.group("user"),
                    "src_ip": m.group("ip"),
                    "action": "FAIL",
                    "details": line,
                })
                continue

            # 4) Windows OpenSSH Accepted
            m = RE_WIN_SSH_OK.search(line)
            if m:
                events.append({
                    "timestamp": last_win_ts,
                    "source": "Windows SSH",
                    "event_type": "SSH_ACCEPTED",
                    "username": m.group("user"),
                    "src_ip": m.group("ip"),
                    "action": "ALLOW",
                    "details": line,
                })
                continue

            skipped += 1

    return events, skipped


def parse_firewall_log(file_path: str):
    """Auto-detects and parses Linux (ufw.log) and Windows (pfirewall.log) firewall logs."""
    events = []
    skipped = 0

    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue

            # 1) Linux UFW
            m = RE_LINUX_UFW.search(line)
            if m:
                act = m.group("action").upper()
                events.append({
                    "timestamp": _normalize_ts(m.group("ts")),
                    "source": "Linux UFW",
                    "event_type": f"UFW_{act}",
                    "username": "-",
                    "src_ip": m.group("ip"),
                    "action": "BLOCK" if act == "BLOCK" else "ALLOW",
                    "details": line,
                })
                continue

            # 2) Windows Firewall (pfirewall.log)
            m = RE_WIN_FW.search(line)
            if m:
                act = m.group("action").upper()
                is_block = act == "DROP"
                events.append({
                    "timestamp": _normalize_ts(f"{m.group('date')} {m.group('time')}"),
                    "source": "Windows Firewall",
                    "event_type": "UFW_BLOCK" if is_block else "UFW_ALLOW",
                    "username": "-",
                    "src_ip": m.group("ip"),
                    "action": "BLOCK" if is_block else "ALLOW",
                    "details": line,
                })
                continue

            skipped += 1

    return events, skipped