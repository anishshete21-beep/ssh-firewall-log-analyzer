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

# --- Linux UFW Regex ---
RE_LINUX_UFW = re.compile(
    r"^(?P<ts>(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})).*?"
    r"\[UFW\s+(?P<action>BLOCK|ALLOW|AUDIT)\].*?SRC=(?P<ip>\d+\.\d+\.\d+\.\d+)"
)


def _normalize_ts(raw_ts: str) -> str:
    raw_ts = raw_ts.strip().replace("T", " ")
    # Remove timezone suffix if present (e.g., +0530 or -05:00)
    raw_ts = re.sub(r"[+-]\d{2}:?\d{2}$", "", raw_ts).strip()
    year = datetime.now().year
    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%b %d %H:%M:%S",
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
    """Parses Linux SSH logs (auth.log / journalctl short-iso)."""
    events = []
    skipped = 0

    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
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

            skipped += 1

    return events, skipped


def parse_firewall_log(file_path: str):
    """Parses Linux UFW firewall logs (ufw.log / journalctl short-iso)."""
    events = []
    skipped = 0

    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue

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

            skipped += 1

    return events, skipped