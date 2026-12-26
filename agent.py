import json
import os
import socket
import subprocess
import threading
import time
import urllib.request

SERVER_URL = os.environ.get("SIEM_SERVER", "https://ssh-firewall-log-analyzer.onrender.com").rstrip("/")
API_KEY = os.environ.get("SIEM_API_KEY", "change-me-siem-key")
HOST = socket.gethostname()


def send_log(source: str, line: str):
    line = line.strip()
    if not line:
        return
    payload = json.dumps({
        "host": HOST,
        "source": source,
        "raw_line": line,
    }).encode("utf-8")
    req = urllib.request.Request(
        f"{SERVER_URL}/api/ingest",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "X-API-Key": API_KEY,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            resp.read()
    except Exception as e:
        print(f"[agent] failed to send {source} log: {e}", flush=True)


def tail_journal(cmd, source: str, filter_substr: str = ""):
    while True:
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                bufsize=1,
            )
            for line in proc.stdout:
                if filter_substr and filter_substr not in line:
                    continue
                send_log(source, line)
        except Exception as e:
            print(f"[agent] tail error ({source}): {e}", flush=True)
        time.sleep(3)


if __name__ == "__main__":
    print(f"[agent] Streaming live SSH & UFW logs from '{HOST}' -> {SERVER_URL}", flush=True)
    t_ssh = threading.Thread(
        target=tail_journal,
        args=(["journalctl", "-u", "ssh", "-u", "sshd", "-f", "-n", "10", "-o", "short-iso"], "ssh"),
        daemon=True,
    )
    t_ufw = threading.Thread(
        target=tail_journal,
        args=(["journalctl", "-k", "-f", "-n", "10", "-o", "short-iso"], "ufw", "[UFW "),
        daemon=True,
    )
    t_ssh.start()
    t_ufw.start()
    while True:
        time.sleep(60)