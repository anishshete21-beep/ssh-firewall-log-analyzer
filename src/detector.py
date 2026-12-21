from datetime import datetime, timedelta
from collections import defaultdict

def _parse_dt(ts_str):
    return datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S")

def detect_anomalies(
    events,
    ssh_fail_threshold=5,
    ssh_success_after_fail_threshold=3,
    fw_block_threshold=5,
    window_minutes=5
):
    """Applies configurable rule-based detection to normalized events."""
    alerts = []
    window = timedelta(minutes=window_minutes)

    # Group events by source IP and sort chronologically
    by_ip = defaultdict(list)
    for event in events:
        by_ip[event["src_ip"]].append(event)

    for ip, ip_events in by_ip.items():
        ip_events.sort(key=lambda e: e["timestamp"])

        ssh_fails = []
        fw_blocks = []
        ssh_fail_alerted = False
        fw_block_alerted = False

        for event in ip_events:
            dt = _parse_dt(event["timestamp"])
            etype = event["event_type"]

            # Keep only events inside the rolling time window
            ssh_fails = [t for t in ssh_fails if dt - t <= window]
            fw_blocks = [t for t in fw_blocks if dt - t <= window]

            # Rule 1: Repeated SSH failures
            if etype == "SSH_FAILED":
                ssh_fails.append(dt)
                if len(ssh_fails) >= ssh_fail_threshold and not ssh_fail_alerted:
                    alerts.append({
                        "timestamp": event["timestamp"],
                        "src_ip": ip,
                        "rule": "Repeated SSH Failures",
                        "severity": "HIGH",
                        "reason": f"{len(ssh_fails)} failed SSH logins within {window_minutes} minutes"
                    })
                    ssh_fail_alerted = True

            # Rule 2: Failure followed by successful SSH login
            elif etype == "SSH_ACCEPTED":
                if len(ssh_fails) >= ssh_success_after_fail_threshold:
                    alerts.append({
                        "timestamp": event["timestamp"],
                        "src_ip": ip,
                        "rule": "Failure Followed by Success",
                        "severity": "CRITICAL",
                        "reason": f"Successful login for user '{event['username']}' after {len(ssh_fails)} failed attempts"
                    })
                ssh_fails = []
                ssh_fail_alerted = False

            # Rule 3: Repeated firewall denies
            elif etype == "UFW_BLOCK":
                fw_blocks.append(dt)
                if len(fw_blocks) >= fw_block_threshold and not fw_block_alerted:
                    alerts.append({
                        "timestamp": event["timestamp"],
                        "src_ip": ip,
                        "rule": "Repeated Firewall Denies",
                        "severity": "MEDIUM",
                        "reason": f"{len(fw_blocks)} blocked connections within {window_minutes} minutes"
                    })
                    fw_block_alerted = True

    alerts.sort(key=lambda a: a["timestamp"])
    return alerts

if __name__ == "__main__":
    from parser import parse_ssh_log, parse_firewall_log

    ssh_events, _ = parse_ssh_log("sample_logs/auth.log")
    fw_events, _ = parse_firewall_log("sample_logs/ufw.log")
    all_events = ssh_events + fw_events

    alerts = detect_anomalies(all_events)
    print(f"Total alerts generated: {len(alerts)}\n")
    for a in alerts:
        print(f"[{a['severity']:8}] {a['timestamp']} | {a['src_ip']:15} | {a['rule']} -> {a['reason']}")
