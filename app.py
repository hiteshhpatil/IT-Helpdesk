import platform
import subprocess
import sqlite3
from datetime import datetime
from pathlib import Path

import numpy as np
import pandas as pd
import streamlit as st
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

APP_DIR = Path(__file__).parent
DB_PATH = APP_DIR / "helpdesk.db"

st.set_page_config(page_title="AI IT Helpdesk & Security Monitor", page_icon="🛡️", layout="wide")

# ------------------------- Database -------------------------
def get_conn():
    return sqlite3.connect(DB_PATH, check_same_thread=False)

def init_db():
    with get_conn() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS tickets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            description TEXT NOT NULL,
            category TEXT NOT NULL,
            priority TEXT NOT NULL,
            status TEXT NOT NULL,
            recommendation TEXT NOT NULL
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            source TEXT NOT NULL,
            incident_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            details TEXT NOT NULL
        )""")

def save_ticket(description, category, priority, recommendation):
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO tickets(created_at, description, category, priority, status, recommendation) VALUES(?,?,?,?,?,?)",
            (datetime.now().isoformat(timespec="seconds"), description, category, priority, "Open", recommendation)
        )

def save_incident(source, incident_type, severity, details):
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO incidents(created_at, source, incident_type, severity, details) VALUES(?,?,?,?,?)",
            (datetime.now().isoformat(timespec="seconds"), source, incident_type, severity, details)
        )

init_db()

# ------------------------- ML: ticket classifier -------------------------
TICKET_TRAINING = [
    ("wifi is connected but internet is not working", "Network"),
    ("cannot access company server and network drive", "Network"),
    ("vpn connection keeps disconnecting", "Network"),
    ("computer has no internet connection", "Network"),
    ("dns name cannot be resolved", "Network"),
    ("laptop is running very slowly", "Performance"),
    ("computer freezes when many applications are open", "Performance"),
    ("cpu usage is constantly very high", "Performance"),
    ("system is taking too long to boot", "Performance"),
    ("disk is full and applications cannot save files", "Storage"),
    ("hard drive has insufficient free space", "Storage"),
    ("cannot save document because storage is full", "Storage"),
    ("forgot password and cannot sign in", "Account"),
    ("account is locked after multiple login attempts", "Account"),
    ("user cannot access email account", "Account"),
    ("printer is not responding to print jobs", "Hardware"),
    ("keyboard keys are not working", "Hardware"),
    ("monitor display is blank", "Hardware"),
    ("application crashes immediately after opening", "Software"),
    ("software installation failed with an error", "Software"),
    ("operating system update is stuck", "Software"),
    ("many failed login attempts from an unknown address", "Security"),
    ("antivirus reported a suspicious file", "Security"),
    ("unexpected network connections were detected", "Security"),
]
TICKET_GUIDES = {
    "Network": "Check Wi-Fi/Ethernet status, run `ping 8.8.8.8`, then test DNS with `nslookup example.com`. If only an internal resource fails, verify VPN and report the hostname to IT.",
    "Performance": "Open Task Manager or run `top` on Linux. Identify unusually high CPU/RAM processes, close only known unnecessary apps, and restart if appropriate. Record process names and resource usage.",
    "Storage": "Check free space with `df -h` (Linux) or Storage Settings (Windows). Remove only approved temporary files and avoid deleting system folders.",
    "Account": "Verify username and keyboard layout, check service status, and use the approved password-reset process. Never ask a user to share their password.",
    "Hardware": "Check power and cable connections, reconnect peripherals, and test with a known-good cable/device. Record device model and any error indicators.",
    "Software": "Capture the exact error, verify application version and available updates, restart the application, and check relevant system logs before reinstalling.",
    "Security": "Do not open suspicious files or links. Preserve timestamps and logs, disconnect a suspected compromised device from the network if policy permits, and escalate to the security team."
}

@st.cache_resource
def ticket_model():
    model = Pipeline([
        ("tfidf", TfidfVectorizer(ngram_range=(1, 2), stop_words="english")),
        ("classifier", LogisticRegression(max_iter=1000, class_weight="balanced"))
    ])
    x = [row[0] for row in TICKET_TRAINING]
    y = [row[1] for row in TICKET_TRAINING]
    model.fit(x, y)
    return model

# ------------------------- ML: network anomaly detection -------------------------
@st.cache_resource
def network_model():
    rng = np.random.default_rng(42)
    # Synthetic baseline traffic: features are illustrative, not a production IDS.
    normal = np.column_stack([
        rng.normal(300, 100, 600).clip(20, 1500),       # bytes per flow
        rng.normal(8, 3, 600).clip(1, 25),              # packets per flow
        rng.normal(2, 1, 600).clip(0.1, 8),             # duration seconds
        rng.normal(3, 1.5, 600).clip(1, 12),            # destination ports contacted
        rng.normal(0.2, 0.15, 600).clip(0, 1),          # failed connection ratio
    ])
    model = IsolationForest(n_estimators=150, contamination=0.06, random_state=42)
    model.fit(normal)
    return model

FEATURES = ["bytes", "packets", "duration", "unique_ports", "failed_ratio"]

def make_demo_traffic():
    return pd.DataFrame([
        [420, 10, 2.4, 2, 0.05],
        [280, 7, 1.8, 3, 0.10],
        [1800, 55, 0.4, 75, 0.92],
        [360, 9, 2.1, 2, 0.00],
        [2200, 70, 0.7, 110, 0.88],
        [510, 12, 3.0, 4, 0.08],
    ], columns=FEATURES)

def analyse_logins(text):
    events = []
    for line_no, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        low = line.lower()
        if "failed" in low or "failure" in low or "invalid user" in low:
            severity = "High" if ("invalid user" in low or "root" in low) else "Medium"
            events.append((line_no, severity, "Failed authentication", line))
    return events

def run_read_only_command(args):
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=8, check=False)
        output = (result.stdout or result.stderr or "No output returned.").strip()
        return output[:5000]
    except Exception as exc:
        return f"Could not run command: {exc}"

# ------------------------- UI -------------------------
st.title("🛡️ AI-Powered IT Helpdesk & Cybersecurity Monitor")
st.caption("A student portfolio project demonstrating IT support workflows, applied ML, Linux diagnostics and security log analysis.")
with st.sidebar:
    st.header("System status")
    st.success("Application running")
    st.caption(f"Platform: {platform.system()} · Python {platform.python_version()}")
    st.info("Demo ML models are trained locally from illustrative sample data. Validate before real-world use.")

tab_help, tab_network, tab_login, tab_linux, tab_analytics = st.tabs([
    "🎫 IT Helpdesk", "🌐 Network Anomaly", "🔐 Login Monitor", "🐧 Linux Diagnostics", "📊 Analytics"
])

with tab_help:
    st.subheader("Create and classify a support ticket")
    description = st.text_area("Describe the user's technical issue", placeholder="Example: My laptop connects to Wi-Fi but websites do not load...")
    c1, c2 = st.columns(2)
    with c1:
        priority = st.selectbox("Priority", ["Low", "Medium", "High", "Critical"], index=1)
    with c2:
        st.markdown("**How it works**")
        st.caption("TF-IDF converts the issue text into numerical features; Logistic Regression predicts the ticket category.")
    if st.button("Analyse issue", type="primary", key="analyse_ticket"):
        if not description.strip():
            st.warning("Enter an issue description first.")
        else:
            model = ticket_model()
            category = model.predict([description])[0]
            confidence = float(model.predict_proba([description]).max())
            st.session_state["ticket_result"] = (description, category, confidence, TICKET_GUIDES[category], priority)
    if "ticket_result" in st.session_state:
        desc, cat, conf, guide, prio = st.session_state["ticket_result"]
        st.success(f"Predicted category: {cat} · Model confidence: {conf:.0%}")
        st.markdown("**Suggested troubleshooting**")
        st.write(guide)
        if st.button("Save ticket to database", key="save_ticket"):
            save_ticket(desc, cat, prio, guide)
            st.toast("Ticket saved.")
            del st.session_state["ticket_result"]
            st.rerun()
    st.caption("Note: This is a demonstration classifier trained on a small built-in example set, not a production support decision system.")

with tab_network:
    st.subheader("Network traffic anomaly detection")
    st.write("Upload a CSV with the five numeric features below, or load the built-in demonstration traffic.")
    st.code("bytes, packets, duration, unique_ports, failed_ratio", language="text")
    uploaded = st.file_uploader("Upload network-flow CSV", type=["csv"], key="network_csv")
    if uploaded:
        try:
            traffic = pd.read_csv(uploaded)
            missing = [c for c in FEATURES if c not in traffic.columns]
            if missing:
                st.error("Missing required columns: " + ", ".join(missing))
                traffic = None
            else:
                traffic = traffic[FEATURES].apply(pd.to_numeric, errors="coerce").dropna()
        except Exception as exc:
            st.error(f"Could not read CSV: {exc}")
            traffic = None
    else:
        traffic = make_demo_traffic()
        st.info("Showing illustrative demo traffic. Rows with many ports and high failed ratios are designed to look unusual.")
    if traffic is not None and not traffic.empty:
        if st.button("Run anomaly detection", type="primary", key="run_network"):
            predictions = network_model().predict(traffic[FEATURES])
            results = traffic.copy()
            results["result"] = np.where(predictions == -1, "Potential anomaly", "Looks normal")
            st.session_state["network_results"] = results
            for _, row in results[results["result"] == "Potential anomaly"].iterrows():
                save_incident("Network flow", "Unusual traffic pattern", "Medium", row.to_json())
        if "network_results" in st.session_state:
            st.dataframe(st.session_state["network_results"], use_container_width=True)
            count = int((st.session_state["network_results"]["result"] == "Potential anomaly").sum())
            st.metric("Potential anomalies detected", count)
    st.caption("Isolation Forest flags outliers relative to its synthetic baseline. It does not prove malicious activity; inspect context before escalation.")

with tab_login:
    st.subheader("Authentication log review")
    st.write("Paste sample Linux authentication log lines. The parser flags failed authentication events for review.")
    sample = """Nov 30 09:10:12 workstation sshd[101]: Failed password for user from 203.0.113.10 port 5001 ssh2
Nov 30 09:11:02 workstation sshd[102]: Failed password for root from 203.0.113.10 port 5002 ssh2
Nov 30 09:12:40 workstation sshd[103]: Accepted password for student from 192.0.2.20 port 5003 ssh2"""
    log_text = st.text_area("Authentication logs", value=sample, height=170)
    if st.button("Analyse authentication logs", type="primary"):
        events = analyse_logins(log_text)
        st.session_state["login_events"] = events
        for line_no, severity, event_type, line in events:
            save_incident("Authentication log", event_type, severity, f"Line {line_no}: {line}")
    if "login_events" in st.session_state:
        events = st.session_state["login_events"]
        if events:
            st.warning(f"{len(events)} failed authentication event(s) found.")
            st.dataframe(pd.DataFrame(events, columns=["Line", "Severity", "Event", "Log entry"]), use_container_width=True)
        else:
            st.success("No failed authentication patterns found in the supplied text.")
    st.caption("This starter parser uses transparent rules, not a trained login ML classifier. Use authorised logs only and redact personal data.")

with tab_linux:
    st.subheader("Read-only Linux system diagnostics")
    st.write("These checks collect basic system information. Commands do not change system settings.")
    if platform.system() != "Linux":
        st.info("You are not running this app on Linux. The buttons below are enabled only on Linux; run the project on Ubuntu/Linux to demonstrate them.")
    checks = {
        "Disk usage": ["df", "-h"],
        "Memory": ["free", "-h"],
        "IP addresses": ["ip", "addr"],
        "Listening sockets": ["ss", "-tuln"],
        "Top processes": ["ps", "-eo", "pid,comm,%cpu,%mem", "--sort=-%cpu"],
    }
    for label, command in checks.items():
        if st.button(f"Run {label}", key=f"linux_{label}"):
            if platform.system() == "Linux":
                st.code(run_read_only_command(command))
            else:
                st.warning("Run this module on a Linux machine to execute the command.")
    st.markdown("**Useful manual troubleshooting commands**")
    st.code("ping -c 4 8.8.8.8\nip addr\nip route\ndf -h\nfree -h\ntop\njournalctl -p err -n 30", language="bash")

with tab_analytics:
    st.subheader("Support and security overview")
    with get_conn() as conn:
        tickets = pd.read_sql_query("SELECT * FROM tickets ORDER BY id DESC", conn)
        incidents = pd.read_sql_query("SELECT * FROM incidents ORDER BY id DESC", conn)
    m1, m2, m3 = st.columns(3)
    m1.metric("Total tickets", len(tickets))
    m2.metric("Open tickets", int((tickets["status"] == "Open").sum()) if not tickets.empty else 0)
    m3.metric("Security incidents", len(incidents))
    left, right = st.columns(2)
    with left:
        st.markdown("**Ticket history**")
        if tickets.empty:
            st.caption("No tickets saved yet.")
        else:
            st.dataframe(tickets[["id", "created_at", "category", "priority", "status", "description"]], use_container_width=True)
            st.bar_chart(tickets["category"].value_counts())
    with right:
        st.markdown("**Incident history**")
        if incidents.empty:
            st.caption("No incidents saved yet.")
        else:
            st.dataframe(incidents[["id", "created_at", "source", "incident_type", "severity", "details"]], use_container_width=True)
            st.bar_chart(incidents["severity"].value_counts())
    if st.button("Refresh analytics"):
        st.rerun()

st.divider()
st.caption("Built for educational demonstration. Do not use model outputs as the sole basis for security or operational decisions.")
