import os
import sqlite3
import pandas as pd

DB_PATH = os.path.join("data", "logs.db")

def init_db(db_path=DB_PATH):
    """Creates the database folder and tables if they don't exist."""
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                source TEXT,
                src_ip TEXT,
                username TEXT,
                event_type TEXT,
                action TEXT,
                details TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                src_ip TEXT,
                rule TEXT,
                severity TEXT,
                reason TEXT
            )
        """)
        conn.commit()

def save_results(events, alerts, db_path=DB_PATH, clear_existing=True):
    """Stores parsed events and generated alerts in SQLite."""
    init_db(db_path)
    with sqlite3.connect(db_path) as conn:
        if clear_existing:
            conn.execute("DELETE FROM events")
            conn.execute("DELETE FROM alerts")

        conn.executemany(
            """
            INSERT INTO events (timestamp, source, src_ip, username, event_type, action, details)
            VALUES (:timestamp, :source, :src_ip, :username, :event_type, :action, :details)
            """,
            events
        )
        conn.executemany(
            """
            INSERT INTO alerts (timestamp, src_ip, rule, severity, reason)
            VALUES (:timestamp, :src_ip, :rule, :severity, :reason)
            """,
            alerts
        )
        conn.commit()

def load_events(db_path=DB_PATH):
    """Loads all stored events into a Pandas DataFrame."""
    init_db(db_path)
    with sqlite3.connect(db_path) as conn:
        return pd.read_sql_query("SELECT * FROM events ORDER BY timestamp DESC", conn)

def load_alerts(db_path=DB_PATH):
    """Loads all stored alerts into a Pandas DataFrame."""
    init_db(db_path)
    with sqlite3.connect(db_path) as conn:
        return pd.read_sql_query("SELECT * FROM alerts ORDER BY timestamp DESC", conn)

if __name__ == "__main__":
    from parser import parse_ssh_log, parse_firewall_log
    from detector import detect_anomalies

    ssh_events, _ = parse_ssh_log("sample_logs/auth.log")
    fw_events, _ = parse_firewall_log("sample_logs/ufw.log")
    all_events = ssh_events + fw_events
    alerts = detect_anomalies(all_events)

    save_results(all_events, alerts)

    events_df = load_events()
    alerts_df = load_alerts()
    print(f"Database saved to: {DB_PATH}")
    print(f"Events stored: {len(events_df)}")
    print(f"Alerts stored: {len(alerts_df)}")
