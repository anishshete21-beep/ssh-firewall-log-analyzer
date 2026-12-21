import os
import streamlit as st
import pandas as pd
import matplotlib.pyplot as plt
import matplotlib.dates as mdates

from src.parser import parse_ssh_log, parse_firewall_log
from src.detector import detect_anomalies
from src.database import save_results, load_events, load_alerts

st.set_page_config(
    page_title="SIEM | SSH & Firewall Log Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed"
)

# --- Custom SIEM Dark Theme CSS ---
st.markdown("""
<style>
.stApp {
    background-color: #11161f;
    color: #e2e8f0;
}
.block-container {
    padding-top: 1.5rem;
    padding-bottom: 2rem;
    max-width: 100%;
}
header[data-testid="stHeader"] {
    background-color: transparent;
}
footer {visibility: hidden;}

/* Brand bar */
.siem-brand-bar {
    background-color: #1a2230;
    border: 1px solid #2a3444;
    border-radius: 6px 6px 0 0;
    padding: 0.7rem 1.2rem;
    font-size: 1.25rem;
    font-weight: 700;
    color: #ffffff;
    letter-spacing: 0.4px;
    margin-bottom: 0;
}

/* Style Streamlit Tabs to look like SIEM Navigation Bar */
div[data-baseweb="tab-list"] {
    background-color: #1a2230;
    border: 1px solid #2a3444;
    border-top: none;
    border-radius: 0 0 6px 6px;
    padding: 0 1rem;
    gap: 1.5rem;
    margin-bottom: 1.2rem;
}
button[data-baseweb="tab"] {
    color: #94a3b8 !important;
    font-weight: 500 !important;
    padding: 0.65rem 0.4rem !important;
    background-color: transparent !important;
    border: none !important;
}
button[data-baseweb="tab"][aria-selected="true"] {
    color: #ffffff !important;
    font-weight: 700 !important;
    border-bottom: 3px solid #3b82f6 !important;
}

/* Colored KPI Severity Cards */
.kpi-card {
    border-radius: 6px;
    padding: 1rem 1.2rem;
    color: #ffffff;
    box-shadow: 0 4px 6px rgba(0,0,0,0.3);
    margin-bottom: 1rem;
}
.kpi-critical { background: linear-gradient(135deg, #991b1b, #7f1d1d); border-left: 5px solid #ef4444; }
.kpi-high     { background: linear-gradient(135deg, #c2410c, #9a3412); border-left: 5px solid #f97316; }
.kpi-medium   { background: linear-gradient(135deg, #b45309, #92400e); border-left: 5px solid #eab308; }
.kpi-low      { background: linear-gradient(135deg, #15803d, #166534); border-left: 5px solid #22c55e; }
.kpi-label {
    font-size: 0.9rem;
    font-weight: 500;
    opacity: 0.9;
    margin-bottom: 0.3rem;
}
.kpi-value {
    font-size: 2rem;
    font-weight: 700;
    line-height: 1.1;
}

/* Dashboard Panel Cards */
.panel-card {
    background-color: #1a2230;
    border: 1px solid #2a3444;
    border-radius: 6px;
    padding: 1rem 1.2rem;
    margin-bottom: 1rem;
}
.panel-title {
    font-size: 1rem;
    font-weight: 600;
    color: #f1f5f9;
    margin-bottom: 0.75rem;
    border-bottom: 1px solid #2a3444;
    padding-bottom: 0.4rem;
}

/* Styled HTML Tables */
.siem-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.88rem;
}
.siem-table th {
    text-align: left;
    color: #94a3b8;
    font-weight: 600;
    padding: 0.55rem 0.6rem;
    border-bottom: 1px solid #2a3444;
}
.siem-table td {
    padding: 0.55rem 0.6rem;
    border-bottom: 1px solid #232c3d;
    color: #e2e8f0;
}
.badge {
    display: inline-block;
    padding: 0.18rem 0.6rem;
    border-radius: 4px;
    font-size: 0.78rem;
    font-weight: 600;
    color: #fff;
    text-align: center;
    min-width: 68px;
}
.badge-CRITICAL { background-color: #dc2626; }
.badge-HIGH     { background-color: #ea580c; }
.badge-MEDIUM   { background-color: #ca8a04; }
.badge-LOW      { background-color: #16a34a; }
.outcome-fail   { color: #f87171; font-weight: 600; }
.outcome-allow  { color: #4ade80; font-weight: 600; }

.list-item {
    padding: 0.4rem 0;
    border-bottom: 1px solid #232c3d;
    font-size: 0.88rem;
    color: #cbd5e1;
}
.list-item:last-child { border-bottom: none; }
</style>
""", unsafe_allow_html=True)

# --- Header Brand Bar ---
st.markdown('<div class="siem-brand-bar">🛡️ SIEM &nbsp;|&nbsp; SSH &amp; Firewall Log Analyzer</div>', unsafe_allow_html=True)

# --- Real Clickable Tabs ---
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

# Helper to build clean, unindented HTML table rows
def build_alerts_table_html(df):
    if df.empty:
        return '<p style="color:#4ade80;">No active alerts under current thresholds.</p>'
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
        '<th>Time</th><th>Alert Type</th><th>Severity</th><th>Source IP</th><th>Status</th>'
        '</tr></thead><tbody>' + "".join(rows) + '</tbody></table>'
    )

def build_timeline_table_html(df):
    rows = []
    for _, row in df.iterrows():
        time_short = str(row["timestamp"]).split(" ")[-1]
        outcome_cls = "outcome-fail" if row["action"] in ("FAIL", "BLOCK") else "outcome-allow"
        outcome_txt = "Login Failure" if row["event_type"] == "SSH_FAILED" else (
            "Blocked" if row["event_type"] == "UFW_BLOCK" else "Allowed"
        )
        rows.append(
            f'<tr><td>{time_short}</td><td>{row["event_type"].replace("_", " ").title()}</td>'
            f'<td>{row["username"]}</td><td><code>{row["src_ip"]}</code></td>'
            f'<td class="{outcome_cls}">{outcome_txt}</td></tr>'
        )
    return (
        '<table class="siem-table"><thead><tr>'
        '<th>Event Time</th><th>Event Type</th><th>Username</th><th>Source IP</th><th>Event Outcome</th>'
        '</tr></thead><tbody>' + "".join(rows) + '</tbody></table>'
    )

# ==========================================================
# TAB 1: DASHBOARD
# ==========================================================
with tab_dash:
    if events_df.empty:
        st.info("No data in database yet. Go to the **Settings** tab and click **Analyze Logs** to start.")
    else:
        crit_count = int((alerts_df["severity"] == "CRITICAL").sum()) if not alerts_df.empty else 0
        high_count = int((alerts_df["severity"] == "HIGH").sum()) if not alerts_df.empty else 0
        med_count  = int((alerts_df["severity"] == "MEDIUM").sum()) if not alerts_df.empty else 0
        low_count  = int((alerts_df["severity"] == "LOW").sum()) if not alerts_df.empty else 0

        k1, k2, k3, k4 = st.columns(4)
        k1.markdown(f'<div class="kpi-card kpi-critical"><div class="kpi-label">⚠️ Critical Alerts</div><div class="kpi-value">{crit_count}</div></div>', unsafe_allow_html=True)
        k2.markdown(f'<div class="kpi-card kpi-high"><div class="kpi-label">▲ High Alerts</div><div class="kpi-value">{high_count}</div></div>', unsafe_allow_html=True)
        k3.markdown(f'<div class="kpi-card kpi-medium"><div class="kpi-label">⚑ Medium Alerts</div><div class="kpi-value">{med_count}</div></div>', unsafe_allow_html=True)
        k4.markdown(f'<div class="kpi-card kpi-low"><div class="kpi-label">✔ Low Alerts</div><div class="kpi-value">{low_count}</div></div>', unsafe_allow_html=True)

        left_col, right_col = st.columns([1.8, 1])

        with left_col:
            st.markdown(
                f'<div class="panel-card"><div class="panel-title">Active Alerts</div>'
                f'{build_alerts_table_html(alerts_df)}</div>',
                unsafe_allow_html=True
            )

            sub1, sub2 = st.columns(2)
            with sub1:
                offenses_html = "".join([
                    f'<div class="list-item">• {etype.replace("_", " ").title()} <strong style="float:right;color:#38bdf8;">{cnt}</strong></div>'
                    for etype, cnt in events_df["event_type"].value_counts().head(4).items()
                ])
                st.markdown(f'<div class="panel-card"><div class="panel-title">Top Offenses</div>{offenses_html}</div>', unsafe_allow_html=True)

            with sub2:
                if not alerts_df.empty:
                    inc_html = "".join([
                        f'<div class="list-item">📂 {row["rule"]} ({row["src_ip"]})</div>'
                        for _, row in alerts_df.head(3).iterrows()
                    ])
                else:
                    inc_html = '<div class="list-item">No recent incidents</div>'
                st.markdown(f'<div class="panel-card"><div class="panel-title">Recent Incidents</div>{inc_html}</div>', unsafe_allow_html=True)

        with right_col:
            st.markdown('<div class="panel-card"><div class="panel-title">Events Over Time</div>', unsafe_allow_html=True)
            ts_df = events_df.copy()
            ts_df["dt"] = pd.to_datetime(ts_df["timestamp"])
            ts_grouped = ts_df.set_index("dt").resample("1min")["id"].count()

            fig1, ax1 = plt.subplots(figsize=(4.5, 2.0))
            fig1.patch.set_facecolor("#1a2230")
            ax1.set_facecolor("#1a2230")
            ax1.plot(ts_grouped.index, ts_grouped.values, color="#f97316", marker="o", linewidth=2, markersize=4)
            ax1.fill_between(ts_grouped.index, ts_grouped.values, color="#f97316", alpha=0.15)
            ax1.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M"))
            ax1.tick_params(colors="#94a3b8", labelsize=7)
            ax1.grid(True, color="#2a3444", linestyle="--", linewidth=0.5)
            for spine in ax1.spines.values():
                spine.set_visible(False)
            plt.tight_layout()
            st.pyplot(fig1)
            st.markdown('</div>', unsafe_allow_html=True)

            st.markdown('<div class="panel-card"><div class="panel-title">Alert Severity Distribution</div>', unsafe_allow_html=True)
            labels = ["Critical", "High", "Medium", "Low"]
            sizes = [crit_count, high_count, med_count, low_count]
            colors = ["#dc2626", "#ea580c", "#ca8a04", "#16a34a"]

            f_labels = [l for l, s in zip(labels, sizes) if s > 0]
            f_sizes = [s for s in sizes if s > 0]
            f_colors = [c for c, s in zip(colors, sizes) if s > 0]

            fig2, ax2 = plt.subplots(figsize=(4.5, 2.3))
            fig2.patch.set_facecolor("#1a2230")
            if f_sizes:
                ax2.pie(
                    f_sizes,
                    labels=f_labels,
                    colors=f_colors,
                    autopct="%1.0f%%",
                    startangle=140,
                    wedgeprops=dict(width=0.45, edgecolor="#1a2230"),
                    textprops=dict(color="#e2e8f0", fontsize=8)
                )
            else:
                ax2.text(0, 0, "No Alerts", ha="center", va="center", color="#94a3b8")
            plt.tight_layout()
            st.pyplot(fig2)
            st.markdown('</div>', unsafe_allow_html=True)

        st.markdown(
            f'<div class="panel-card"><div class="panel-title">Log Timeline — Recent Activity</div>'
            f'{build_timeline_table_html(events_df.head(8))}</div>',
            unsafe_allow_html=True
        )

# ==========================================================
# TAB 2: LOGS & EVENTS
# ==========================================================
with tab_logs:
    st.subheader("📋 Logs & Events Explorer")
    if events_df.empty:
        st.info("No events loaded yet. Run analysis from the **Settings** tab.")
    else:
        f1, f2 = st.columns([1.2, 2])
        with f1:
            selected_source = st.multiselect(
                "Filter by Source",
                options=sorted(events_df["source"].unique()),
                default=sorted(events_df["source"].unique())
            )
        with f2:
            search_q = st.text_input("Search by Source IP or Username", "")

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
    st.subheader("🚨 Detected Threats & Rule Alerts")
    if alerts_df.empty:
        st.success("No threats detected under current rules.")
    else:
        st.markdown(f'<div class="panel-card">{build_alerts_table_html(alerts_df)}</div>', unsafe_allow_html=True)
        st.subheader("Top Source IPs")
        ip_counts = events_df["src_ip"].value_counts().head(10)
        fig3, ax3 = plt.subplots(figsize=(7, 3))
        fig3.patch.set_facecolor("#1a2230")
        ax3.set_facecolor("#1a2230")
        ip_counts.plot(kind="barh", ax=ax3, color="#ef4444")
        ax3.invert_yaxis()
        ax3.tick_params(colors="#e2e8f0")
        ax3.set_xlabel("Event Count", color="#94a3b8")
        for spine in ax3.spines.values():
            spine.set_visible(False)
        plt.tight_layout()
        st.pyplot(fig3)

# ==========================================================
# TAB 4: REPORTS
# ==========================================================
with tab_reports:
    st.subheader("📄 Export Security Reports")
    if events_df.empty:
        st.info("No data available to export yet.")
    else:
        c1, c2 = st.columns(2)
        with c1:
            st.markdown('<div class="panel-card"><div class="panel-title">All Parsed Events (CSV)</div>', unsafe_allow_html=True)
            st.write(f"Total rows: **{len(events_df)}**")
            st.download_button(
                "⬇️ Download Events CSV",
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
                "⬇️ Download Alerts CSV",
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
    st.subheader("⚙️ Detection Rules & Log Sources")

    input_mode = st.radio(
        "Log Input Mode",
        ["Use sample / server log paths", "Upload your own log files"],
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

        if input_mode == "Upload your own log files":
            u1, u2 = st.columns(2)
            with u1:
                ssh_file = st.file_uploader("Upload SSH Log (auth.log)", type=["log", "txt"])
            with u2:
                fw_file = st.file_uploader("Upload Firewall Log (ufw.log)", type=["log", "txt"])
        else:
            ssh_log_path = st.text_input("SSH Log Path", "sample_logs/auth.log")
            fw_log_path = st.text_input("Firewall Log Path", "sample_logs/ufw.log")

        submitted = st.form_submit_button("🔄 Analyze Logs", use_container_width=True)

    if submitted:
        try:
            ssh_events, ssh_skipped = [], 0
            fw_events, fw_skipped = [], 0

            if input_mode == "Upload your own log files":
                if not ssh_file and not fw_file:
                    st.warning("Please upload at least one log file before clicking Analyze Logs.")
                    st.stop()

                os.makedirs("data", exist_ok=True)
                if ssh_file is not None:
                    tmp_ssh = os.path.join("data", "uploaded_auth.log")
                    with open(tmp_ssh, "wb") as f:
                        f.write(ssh_file.getbuffer())
                    ssh_events, ssh_skipped = parse_ssh_log(tmp_ssh)

                if fw_file is not None:
                    tmp_fw = os.path.join("data", "uploaded_ufw.log")
                    with open(tmp_fw, "wb") as f:
                        f.write(fw_file.getbuffer())
                    fw_events, fw_skipped = parse_firewall_log(tmp_fw)
            else:
                ssh_events, ssh_skipped = parse_ssh_log(ssh_log_path)
                fw_events, fw_skipped = parse_firewall_log(fw_log_path)

            all_events = ssh_events + fw_events
            alerts = detect_anomalies(
                all_events,
                ssh_fail_threshold=ssh_fail_threshold,
                ssh_success_after_fail_threshold=ssh_success_after_fail,
                fw_block_threshold=fw_block_threshold,
                window_minutes=window_minutes,
            )
            save_results(all_events, alerts)
            st.success(f"Analyzed {len(all_events)} events ({ssh_skipped + fw_skipped} skipped). Generated {len(alerts)} alerts.")
            st.rerun()
        except FileNotFoundError as e:
            st.error(f"File not found: {e.filename}")