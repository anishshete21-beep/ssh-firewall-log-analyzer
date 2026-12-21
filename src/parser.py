import re
from datetime import datetime

# Regex patterns for standard syslog SSH and UFW log formats
SSH_PATTERN = re.compile(
    r'^(?P<timestamp>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+'
    r'\S+\s+sshd\[\d+\]:\s+'
    r'(?P<status>Accepted|Failed)\s+password\s+for\s+'
    r'(?:invalid\s+user\s+)?(?P<user>\S+)\s+'
    r'from\s+(?P<src_ip>\d{1,3}(?:\.\d{1,3}){3})'
)

UFW_PATTERN = re.compile(
    r'^(?P<timestamp>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+'
    r'\S+\s+kernel:\s+\[[^\]]+\]\s+'
    r'\[UFW\s+(?P<action>BLOCK|ALLOW)\].*?'
    r'SRC=(?P<src_ip>\d{1,3}(?:\.\d{1,3}){3})'
    r'(?:.*?DPT=(?P<dpt>\d+))?'
)

def parse_timestamp(ts_str, year=None):
    """Converts syslog timestamp (e.g. 'Dec 21 10:01:05') to ISO format string."""
    if year is None:
        year = datetime.now().year
    dt = datetime.strptime(f"{year} {ts_str}", "%Y %b %d %H:%M:%S")
    return dt.strftime("%Y-%m-%d %H:%M:%S")

def parse_ssh_log(filepath):
    """Parses SSH authentication logs into normalized event dicts."""
    events = []
    skipped = 0

    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue

            match = SSH_PATTERN.search(line)
            if match:
                status = match.group("status")
                events.append({
                    "timestamp": parse_timestamp(match.group("timestamp")),
                    "source": "SSH",
                    "src_ip": match.group("src_ip"),
                    "username": match.group("user"),
                    "event_type": f"SSH_{status.upper()}",
                    "action": "ALLOW" if status == "Accepted" else "FAIL",
                    "details": line
                })
            else:
                skipped += 1

    return events, skipped

def parse_firewall_log(filepath):
    """Parses UFW/iptables-style firewall logs into normalized event dicts."""
    events = []
    skipped = 0

    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue

            match = UFW_PATTERN.search(line)
            if match:
                action = match.group("action")
                dpt = match.group("dpt") or "unknown"
                events.append({
                    "timestamp": parse_timestamp(match.group("timestamp")),
                    "source": "FIREWALL",
                    "src_ip": match.group("src_ip"),
                    "username": "-",
                    "event_type": f"UFW_{action}",
                    "action": action,
                    "details": f"Target Port: {dpt}"
                })
            else:
                skipped += 1

    return events, skipped

if __name__ == "__main__":
    ssh_events, ssh_skipped = parse_ssh_log("sample_logs/auth.log")
    fw_events, fw_skipped = parse_firewall_log("sample_logs/ufw.log")

    print(f"SSH parsed: {len(ssh_events)}, skipped: {ssh_skipped}")
    for e in ssh_events:
        print(f"  {e['timestamp']} | {e['event_type']:12} | {e['src_ip']:15} | user={e['username']}")

    print(f"\nFirewall parsed: {len(fw_events)}, skipped: {fw_skipped}")
    for e in fw_events:
        print(f"  {e['timestamp']} | {e['event_type']:12} | {e['src_ip']:15} | {e['details']}")
