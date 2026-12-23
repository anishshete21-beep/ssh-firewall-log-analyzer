import os
import tempfile
import streamlit as st
import pandas as pd
import matplotlib.pyplot as plt
import matplotlib.dates as mdates

from src.parser import parse_ssh_log, parse_firewall_log
from src.detector import detect_anomalies
from src.database import save_results, load_events, load_alerts

st.set_page_config(
    page_title="SIEM | Cross-Platform Log Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed"
)

# --- Professional SOC Dark Theme CSS ---
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;600&display=swap');

.stApp {
    background-color: #0b0f19;
    color: #e2e8f0;
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
}
.block-container {
    padding-top: 1.25rem;
    padding-bottom: 2.5rem;
    max-width: 1400px;
}
header[data-testid="stHeader"] { background-color: transparent; }
footer { visibility: hidden; }

/* Brand Header */
.siem-brand-bar {
    background: linear-gradient(90deg, #111827 0%, #1e293b 100%);
    border: 1px solid #1f2937;
    border-radius: 10px 10px 0 0;
    padding: 0.9rem 1.4rem;
    display: flex;
    align-items: center;
    justify-content: space-between;
}
.siem-brand-title {
    font-size: 1.25rem;
    font-weight: 700;
    color: #f8fafc;
    letter-spacing: 0.3px;
}
.siem-brand-sub {
    font-size: 0.78rem;
    color: #94a3b8;
    font-weight: 500;
    background: #0f172a;
    border: 1px solid #334155;
    padding: 0.22rem 0.65rem;
    border-radius: 999px;
}

/* Navigation Tabs */
div[data-baseweb="tab-list"] {
    background-color: #111827;
    border: 1px solid #1f2937;
    border-top: none;
    border-radius: 0 0 10px 10px;
    padding: 0 1.2rem;
    gap: 1.8rem;
    margin-bottom: 1.4rem;
}
button[data-baseweb="tab"] {
    color: #94a3b8 !important;
    font-weight: 500 !important;
    font-size: 0.92rem !important;
    padding: 0.75rem 0.3rem !important;
    background-color: transparent !important;
    border: none !important;
    transition: color 0.15s ease;
}
button[data-baseweb="tab"]:hover { color: #e2e8f0 !important; }
button[data-baseweb="tab"][aria-selected="true"] {
    color: #38bdf8 !important;
    font-weight: 600 !important;
    border-bottom: 2px solid #38bdf8 !important;
}

/* KPI Severity Cards */
.kpi-card {
    background: #111827;
    border: 1px solid #1f2937;
    border-radius: 10px;
    padding: 1.1rem 1.3rem;
    color: #f8fafc;
    box-shadow: 0 4px 12px rgba(0, 0, 0, 0.25);
    margin-bottom: 1rem;
}
.kpi-critical { border-top: 3px solid #ef4444; }
.kpi-high     { border-top: 3px solid #f97316; }
.kpi-medium   { border-top: 3px solid #eab308; }
.kpi-low      { border-top: 3px solid #22c55e; }
.kpi-label {
    font-size: 0.8rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.6px;
    color: #94a3b8;
    margin-bottom: 0.35rem;
}
.kpi-value {
    font-size: 2.1rem;
    font-weight: 700;
    line-height: 1.1;
    font-family: 'JetBrains Mono', monospace;
}

/* Dashboard Panel Cards */
.panel-card {
    background-color: #111827;
    border: 1px solid #1f2937;
    border-radius: 10px;
    padding: 1.1rem 1.3rem;
    margin-bottom: 1rem;
    box-shadow: 0 4px 12px rgba(0, 0, 0, 0.2);
}
.panel-title {
    font-size: 0.92rem;
    font-weight: 600;
    color: #f1f5f9;
    margin-bottom: 0.85rem;
    border-bottom: 1px solid #1f2937;
    padding-bottom: 0.5rem;
    letter-spacing: 0.2px;
}

/* Tables */
.siem-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.86rem;
}
.siem-table th {
    text-align: left;
    color: #64748b;
    font-weight: 600;
    font-size: 0.76rem;
    text-transform: uppercase;
    letter-spacing: 0.5px;
    padding: 0.6rem 0.7rem;
    border-bottom: 1px solid #1f2937;
}
.siem-table td {
    padding: 0.6rem 0.7rem;
    border-bottom: 1px solid #1e293b;
    color: #cbd5e1;
}
.siem-table tr:hover td {
    background-color: #1e293b55;
}
.siem-table code {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.82rem;
    color: #38bdf8;
    background: #0f172a;
    padding: 0.15rem 0.4rem;
    border-radius: 4px;
}

/* Badges */
.badge {
    display: inline-block;
    padding: 0.18rem 0.55rem;
    border-radius: 999px;
    font-size: 0.72rem;
    font-weight: 600;
    letter-spacing: 0.3px;
    text-align: center;
    min-width: 72px;
}
.badge-CRITICAL { background: rgba(239, 68, 68, 0.18); color: #f87171; border: 1px solid rgba(239, 68, 68, 0.4); }
.badge-HIGH     { background: rgba(249, 115, 22, 0.18); color: #fb923c; border: 1px solid rgba(249, 115, 22, 0.4); }
.badge-MEDIUM   { background: rgba(234, 179, 8, 0.18);  color: #facc15; border: 1px solid rgba(234, 179, 8, 0.4); }
.badge-LOW      { background: rgba(34, 197, 94, 0.18);  color: #4ade80; border: 1px solid rgba(34, 197, 94, 0.4); }

.src-badge {
    display: inline-block;
    padding: 0.12rem 0.45rem;
    border-radius: 4px;
    font-size: 0.72rem;
    font-weight: 600;
    background: #1e293b;
    color: #94a3b8;
    border: 1px solid #334155;
}

.outcome-fail  { color: #f87171; font-weight: 600; }
.outcome-allow { color: #4ade80; font-weight: 600; }

.list-item {
    padding: 0.45rem 0;
    border-bottom: 1px solid #1e293b;
    font-size: 0.86rem;
    color: #cbd5e1;
}
.list-item:last-child { border-bottom: none; }
</style>
""", unsafe_allow_html=True)

# --- Header Brand Bar ---
st.markdown(
    '<div class="siem-brand-bar">'
    '<div class="siem-brand-title">🛡️ SIEM &nbsp;|&nbsp; SSH &amp; Firewall Log Analyzer</div>'
    '<div class="siem-brand-sub">Linux &bull; Windows Supported</div>'
    '</div>',
    unsafe_allow_html=True
)

# --- Navigation Tabs ---
tab_dash, tab_logs, tab_threats, tab_reports, tab_settings = st.tabs([
    "Dashboard",
    "Logs & Events",
    "Threats",
    "Reports",
    "Settings"
])

# --- Load Data ---
events_df = load_events()
alerts_df = load_alerts()


def build_alerts_table_html(df):
    if df.empty:
        return '<p style="color:#4ade80;font-size:0.88rem;margin:0;">No active alerts under current detection thresholds.</p>'
    rows = []
    for _, row in df.iterrows():
        sev = row["severity"]
        status = "Open" if sev in ("CRITICAL", "HIGH") else "Under Review"
        time_short = str(row["timestamp"]).split(" ")[-1]
        rows.append(
            f'<tr><td>{time_short}</td><td>{row["rule"]}</td>'
            f'<td><span class="badge badge-{sev}">{sev}</span></td>'
            f'<td><code>{row["src_ip"]}</code></td><td>{status}</td></tr>'
        )
    return (
        '<table class="siem-table"><thead><tr>'
        '<th>Time</th><th>Alert Rule</th><th>Severity</th><th>Source IP</th><th>Status</th>'
        '</tr></thead><tbody>' + "".join(rows) + '</tbody></table>'
    )


def build_timeline_table_html(df):
    rows = []
    for _, row in df.iterrows():
        time_short = str(row["timestamp"]).split(" ")[-1]
        src = row["source"] if "source" in row and pd.notna(row["source"]) else "Unknown"
        outcome_cls = "outcome-fail" if row["action"] in ("FAIL", "BLOCK") else "outcome-allow"
        outcome_txt = "Login Failure" if row["event_type"] == "SSH_FAILED" else (
            "Blocked" if row["event_type"] == "UFW_BLOCK" else "Allowed"
        )
        rows.append(
            f'<tr><td>{time_short}</td><td><span class="src-badge">{src}</span></td>'
            f'<td>{row["event_type"].replace("_", " ").title()}</td>'
            f'<td>{row["username"]}</td><td><code>{row["src_ip"]}</code></td>'
            f'<td class="{outcome_cls}">{outcome_txt}</td></tr>'
        )
    return (
        '<table class="siem-table"><thead><tr>'
        '<th>Time</th><th>Source</th><th>Event Type</th><th>User</th><th>Source IP</th><th>Outcome</th>'
        '</tr></thead><tbody>' + "".join(rows) + '</tbody></table>'
    )


# ==========================================================
# TAB 1: DASHBOARD
# ==========================================================
with tab_dash:
    if events_df.empty:
        st.info("No data in database yet. Go to the **Settings** tab to load sample logs or upload your own **Linux / Windows** SSH & Firewall logs.")
    else:
        crit_count = int((alerts_df["severity"] == "CRITICAL").sum()) if not alerts_df.empty else 0
        high_count = int((alerts_df["severity"] == "HIGH").sum()) if not alerts_df.empty else 0
        med_count  = int((alerts_df["severity"] == "MEDIUM").sum()) if not alerts_df.empty else 0
        low_count  = int((alerts_df["severity"] == "LOW").sum()) if not alerts_df.empty else 0

        k1, k2, k3, k4 = st.columns(4)
        k1.markdown(f'<div class="kpi-card kpi-critical"><div class="kpi-label">Critical Alerts</div><div class="kpi-value">{crit_count}</div></div>', unsafe_allow_html=True)
        k2.markdown(f'<div class="kpi-card kpi-high"><div class="kpi-label">High Alerts</div><div class="kpi-value">{high_count}</div></div>', unsafe_allow_html=True)
        k3.markdown(f'<div class="kpi-card kpi-medium"><div class="kpi-label">Medium Alerts</div><div class="kpi-value">{med_count}</div></div>', unsafe_allow_html=True)
        k4.markdown(f'<div class="kpi-card kpi-low"><div class="kpi-label">Low Alerts</div><div class="kpi-value">{low_count}</div></div>', unsafe_allow_html=True)

        left_col, right_col = st.columns([1.85, 1])

        with left_col:
            st.markdown(
                f'<div class="panel-card"><div class="panel-title">Active Alerts</div>'
                f'{build_alerts_table_html(alerts_df)}</div>',
                unsafe_allow_html=True
            )

            sub1, sub2 = st.columns(2)
            with sub1:
                offenses_html = "".join([
                    f'<div class="list-item">{etype.replace("_", " ").title()} <strong style="float:right;color:#38bdf8;">{cnt}</strong></div>'
                    for etype, cnt in events_df["event_type"].value_counts().head(5).items()
                ])
                st.markdown(f'<div class="panel-card"><div class="panel-title">Top Event Types</div>{offenses_html}</div>', unsafe_allow_html=True)

            with sub2:
                if not alerts_df.empty:
                    inc_html = "".join([
                        f'<div class="list-item">{row["rule"]} <code style="float:right;">{row["src_ip"]}</code></div>'
                        for _, row in alerts_df.head(5).iterrows()
                    ])
                else:
                    inc_html = '<div class="list-item">No recent incidents</div>'
                st.markdown(f'<div class="panel-card"><div class="panel-title">Recent Incidents</div>{inc_html}</div>', unsafe_allow_html=True)

        with right_col:
            st.markdown('<div class="panel-card"><div class="panel-title">Events Over Time</div>', unsafe_allow_html=True)
            ts_df = events_df.copy()
            ts_df["dt"] = pd.to_datetime(ts_df["timestamp"], errors="coerce")
            ts_df = ts_df.dropna(subset=["dt"])
            if not ts_df.empty:
                ts_grouped = ts_df.set_index("dt").resample("1min")["id"].count()
                fig1, ax1 = plt.subplots(figsize=(4.5, 2.0))
                fig1.patch.set_facecolor("#111827")
                ax1.set_facecolor("#111827")
                ax1.plot(ts_grouped.index, ts_grouped.values, color="#38bdf8", marker="o", linewidth=2, markersize=4)
                ax1.fill_between(ts_grouped.index, ts_grouped.values, color="#38bdf8", alpha=0.14)
                ax1.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M"))
                ax1.tick_params(colors="#94a3b8", labelsize=7)
                ax1.grid(True, color="#1f2937", linestyle="--", linewidth=0.6)
                for spine in ax1.spines.values():
                    spine.set_visible(False)
                plt.tight_layout()
                st.pyplot(fig1)
            st.markdown('</div>', unsafe_allow_html=True)

            st.markdown('<div class="panel-card"><div class="panel-title">Severity Distribution</div>', unsafe_allow_html=True)
            labels = ["Critical", "High", "Medium", "Low"]
            sizes = [crit_count, high_count, med_count, low_count]
            colors = ["#ef4444", "#f97316", "#eab308", "#22c55e"]

            f_labels = [l for l, s in zip(labels, sizes) if s > 0]
            f_sizes = [s for s in sizes if s > 0]
            f_colors = [c for c, s in zip(colors, sizes) if s > 0]

            fig2, ax2 = plt.subplots(figsize=(4.5, 2.3))
            fig2.patch.set_facecolor("#111827")
            if f_sizes:
                ax2.pie(
                    f_sizes,
                    labels=f_labels,
                    colors=f_colors,
                    autopct="%1.0f%%",
                    startangle=140,
                    wedgeprops=dict(width=0.45, edgecolor="#111827"),
                    textprops=dict(color="#e2e8f0", fontsize=8)
                )
            else:
                ax2.text(0, 0, "No Alerts", ha="center", va="center", color="#64748b")
            plt.tight_layout()
            st.pyplot(fig2)
            st.markdown('</div>', unsafe_allow_html=True)

        st.markdown(
            f'<div class="panel-card"><div class="panel-title">Recent Log Activity</div>'
            f'{build_timeline_table_html(events_df.head(10))}</div>',
            unsafe_allow_html=True
        )

# ==========================================================
# TAB 2: LOGS & EVENTS
# ==========================================================
with tab_logs:
    st.subheader("Logs & Events Explorer")
    if events_df.empty:
        st.info("No events loaded yet. Run analysis from the **Settings** tab.")
    else:
        f1, f2 = st.columns([1.2, 2])
        with f1:
            selected_source = st.multiselect(
                "Filter by Log Source",
                options=sorted(events_df["source"].dropna().unique()),
                default=sorted(events_df["source"].dropna().unique())
            )
        with f2:
            search_q = st.text_input("Search by Source IP or Username", placeholder="e.g. 192.168.1.10 or root")

        filtered_df = events_df[events_df["source"].isin(selected_source)]
        if search_q:
            filtered_df = filtered_df[
                filtered_df["src_ip"].str.contains(search_q, case=False, na=False)
                | filtered_df["username"].str.contains(search_q, case=False, na=False)
            ]

        st.markdown(f'<div class="panel-card">{build_timeline_table_html(filtered_df)}</div>', unsafe_allow_html=True)

# ==========================================================
# TAB 3: THREATS
# ==========================================================
with tab_threats:
    st.subheader("Detected Threats & Rule Alerts")
    if alerts_df.empty:
        st.success("No threats detected under current rules.")
    else:
        st.markdown(f'<div class="panel-card">{build_alerts_table_html(alerts_df)}</div>', unsafe_allow_html=True)
        st.subheader("Top Source IPs")
        ip_counts = events_df["src_ip"].value_counts().head(10)
        fig3, ax3 = plt.subplots(figsize=(7, 3))
        fig3.patch.set_facecolor("#111827")
        ax3.set_facecolor("#111827")
        ip_counts.plot(kind="barh", ax=ax3, color="#ef4444")
        ax3.invert_yaxis()
        ax3.tick_params(colors="#cbd5e1")
        ax3.set_xlabel("Event Count", color="#94a3b8")
        for spine in ax3.spines.values():
            spine.set_visible(False)
        plt.tight_layout()
        st.pyplot(fig3)

# ==========================================================
# TAB 4: REPORTS
# ==========================================================
with tab_reports:
    st.subheader("Export Security Reports")
    if events_df.empty:
        st.info("No data available to export yet.")
    else:
        c1, c2 = st.columns(2)
        with c1:
            st.markdown('<div class="panel-card"><div class="panel-title">All Parsed Events (CSV)</div>', unsafe_allow_html=True)
            st.write(f"Total rows: **{len(events_df)}**")
            st.download_button(
                "Download Events CSV",
                data=events_df.to_csv(index=False).encode("utf-8"),
                file_name="siem_events_report.csv",
                mime="text/csv",
                use_container_width=True
            )
            st.markdown('</div>', unsafe_allow_html=True)

        with c2:
            st.markdown('<div class="panel-card"><div class="panel-title">Generated Alerts (CSV)</div>', unsafe_allow_html=True)
            st.write(f"Total alerts: **{len(alerts_df)}**")
            st.download_button(
                "Download Alerts CSV",
                data=alerts_df.to_csv(index=False).encode("utf-8"),
                file_name="siem_alerts_report.csv",
                mime="text/csv",
                use_container_width=True
            )
            st.markdown('</div>', unsafe_allow_html=True)

# ==========================================================
# TAB 5: SETTINGS
# ==========================================================
with tab_settings:
    st.subheader("Detection Rules & Cross-Platform Log Sources")

    input_mode = st.radio(
        "Log Input Mode",
        ["Upload your own log files (Linux & Windows)", "Use sample / server log paths"],
        horizontal=True
    )

    with st.form("settings_form"):
        s1, s2 = st.columns(2)
        with s1:
            ssh_fail_threshold = st.slider("SSH Fail Threshold", 2, 15, 5)
            ssh_success_after_fail = st.slider("Failures Before Success Threshold", 1, 10, 3)
        with s2:
            fw_block_threshold = st.slider("Firewall Block Threshold", 2, 20, 5)
            window_minutes = st.slider("Time Window (minutes)", 1, 30, 5)

        ssh_file = None
        fw_file = None
        ssh_log_path = "sample_logs/auth.log"
        fw_log_path = "sample_logs/ufw.log"

        if input_mode == "Upload your own log files (Linux & Windows)":
            u1, u2 = st.columns(2)
            with u1:
                ssh_file = st.file_uploader(
                    "Upload SSH Log (Linux auth.log / journalctl OR Windows OpenSSH .txt)",
                    type=["log", "txt"]
                )
            with u2:
                fw_file = st.file_uploader(
                    "Upload Firewall Log (Linux ufw.log OR Windows pfirewall.log)",
                    type=["log", "txt"]
                )
        else:
            ssh_log_path = st.text_input("SSH Log Path", "sample_logs/auth.log")
            fw_log_path = st.text_input("Firewall Log Path", "sample_logs/ufw.log")

        submitted = st.form_submit_button("Analyze Logs", use_container_width=True)

    if submitted:
        all_events = []
        total_skipped = 0
        temp_files = []

        try:
            if input_mode == "Upload your own log files (Linux & Windows)":
                if ssh_file is not None:
                    with tempfile.NamedTemporaryFile(delete=False, suffix=".log") as tmp:
                        tmp.write(ssh_file.getvalue())
                        temp_files.append(tmp.name)
                        ev, sk = parse_ssh_log(tmp.name)
                        all_events.extend(ev)
                        total_skipped += sk
                if fw_file is not None:
                    with tempfile.NamedTemporaryFile(delete=False, suffix=".log") as tmp:
                        tmp.write(fw_file.getvalue())
                        temp_files.append(tmp.name)
                        ev, sk = parse_firewall_log(tmp.name)
                        all_events.extend(ev)
                        total_skipped += sk
            else:
                if os.path.exists(ssh_log_path):
                    ev, sk = parse_ssh_log(ssh_log_path)
                    all_events.extend(ev)
                    total_skipped += sk
                if os.path.exists(fw_log_path):
                    ev, sk = parse_firewall_log(fw_log_path)
                    all_events.extend(ev)
                    total_skipped += sk

            alerts = detect_anomalies(
                all_events,
                ssh_fail_threshold=ssh_fail_threshold,
                ssh_success_after_fail=ssh_success_after_fail,
                fw_block_threshold=fw_block_threshold,
                window_minutes=window_minutes
            )
            save_results(all_events, alerts)
            st.success(
                f"Analyzed **{len(all_events)}** events ({total_skipped} lines skipped) "
                f"and generated **{len(alerts)}** alerts! Switch to the **Dashboard** tab to view results."
            )
            st.rerun()
        finally:
            for p in temp_files:
                if os.path.exists(p):
                    os.remove(p)

    with st.expander("How to export your real logs (Linux & Windows)"):
        st.markdown("""
**Linux (Kali / Ubuntu / Debian):**
```bash
sudo journalctl -u ssh -u sshd --no-pager -o short-iso > ~/my_auth.log
sudo journalctl -k --no-pager -o short-iso | grep "UFW" > ~/my_ufw.log
```

**Windows (PowerShell as Administrator):**
```powershell
Get-WinEvent -LogName "OpenSSH/Operational" | Format-List TimeCreated, Message > my_win_ssh.txt
Copy-Item "C:\\Windows\\System32\\LogFiles\\Firewall\\pfirewall.log" .\\my_pfirewall.log
```
""")