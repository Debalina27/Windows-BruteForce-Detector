
import json
import ipaddress
from pathlib import Path

import pandas as pd
import streamlit as st
from datetime import datetime

st.set_page_config(
    page_title="Windows Brute-Force Detector",
    page_icon="🛡️",
    layout="wide"
)

REPORT_FILE = Path("reports/brute_force_report.json")


def load_report():
    if not REPORT_FILE.exists():
        return {}

    with open(REPORT_FILE, "r", encoding="utf-8") as file:
        data = json.load(file)

    # Support both the new structured report and the older list format
    if isinstance(data, list):
        return {
            "summary": {},
            "alerts": data,
            "detection_configuration": {}
        }

    if isinstance(data, dict):
        return data

    raise ValueError("Unsupported JSON report format.")


def classify_ip(ip):

    if ip is None or str(ip).strip().lower() in (
        "", "unknown", "none"
    ):
        return "Unknown"

    try:
        address = ipaddress.ip_address(str(ip).strip())

        if address.is_loopback:
            return "Localhost"

        if address.is_private:
            return "Private IP"

        if address.is_global:
            return "Public IP"

        return "Other / Reserved"

    except ValueError:
        return "Invalid IP"


st.title("🛡️ Windows Brute-Force Detector")
st.caption("Windows Security Event Monitoring and Failed Login Analysis")

if st.button("🔄 Refresh Report"):
    st.rerun()

st.divider()

try:
    report = load_report()
except (json.JSONDecodeError, OSError, ValueError) as error:
    st.error(f"Unable to load security report: {error}")
    st.stop()

if not report:
    st.warning("No report found. Run `python analyzer.py` first.")
    st.stop()

summary = report.get("summary", {})
alerts = report.get("alerts", [])
config = report.get("detection_configuration", {})

if not isinstance(alerts, list):
    st.error("The report's alerts field must be a list.")
    st.stop()

# Use summary values when available; otherwise calculate from alerts.
total_events = summary.get("total_failed_login_events", 0)
total_incidents = summary.get("detected_incidents", len(alerts))

medium_count = summary.get(
    "medium_severity_alerts",
    sum(a.get("severity", "").upper() == "MEDIUM" for a in alerts)
)
high_count = summary.get(
    "high_severity_alerts",
    sum(a.get("severity", "").upper() == "HIGH" for a in alerts)
)
critical_count = summary.get(
    "critical_severity_alerts",
    sum(a.get("severity", "").upper() == "CRITICAL" for a in alerts)
)

unique_users = summary.get(
    "unique_targeted_accounts",
    len({a.get("username") for a in alerts if a.get("username")})
)
unique_ips = summary.get(
    "unique_source_ips",
    len({a.get("ip_address") for a in alerts if a.get("ip_address")})
)

# Report information
st.subheader("📋 Scan Information")

info1, info2, info3 = st.columns(3)
info1.metric("Scan Status", report.get("scan_status", "COMPLETED"))
info2.metric("Failed Login Events", total_events)
generated_at = report.get("report_generated_at")

if generated_at:
    try:
        generated_at = datetime.fromisoformat(
            generated_at.replace("Z", "+00:00")
        ).astimezone().strftime("%d %b %Y, %I:%M:%S %p")
    except (ValueError, TypeError):
        generated_at = str(generated_at)
else:
    generated_at = "Not available"

info3.metric("Report Generated", generated_at)

st.divider()

# Security metrics
st.subheader("📊 Security Overview")

col1, col2, col3, col4 = st.columns(4)

col1.metric("Failed Login Events", total_events)
col2.metric("Detected Incidents", total_incidents)
col3.metric("Targeted Accounts", unique_users)
col4.metric("Unique Source IPs", unique_ips)

st.divider()

# Severity metrics
st.subheader("🚨 Alert Severity")

col1, col2, col3 = st.columns(3)
col1.metric("MEDIUM", medium_count)
col2.metric("HIGH", high_count)
col3.metric("CRITICAL", critical_count)

if alerts:
    df = pd.DataFrame(alerts)

    required_columns = [
        "username",
        "ip_address",
        "failed_attempts",
        "start_time",
        "end_time",
        "severity"
    ]

    missing = [
        column for column in required_columns
        if column not in df.columns
    ]

    if missing:
        st.error(f"Missing alert fields: {', '.join(missing)}")
        st.stop()

    df["failed_attempts"] = pd.to_numeric(
        df["failed_attempts"], errors="coerce"
    ).fillna(0)

    df["severity"] = df["severity"].astype(str).str.upper()

    df["IP Classification"] = df["ip_address"].apply(classify_ip)

    df["start_time"] = pd.to_datetime(
        df["start_time"], errors="coerce", utc=True
    )
    df["end_time"] = pd.to_datetime(
        df["end_time"], errors="coerce", utc=True
    )

    st.divider()
    st.subheader("🚨 Detected Security Incidents")

    st.dataframe(
        df[
            [
                "username",
                "ip_address",
                "IP Classification",
                "failed_attempts",
                "severity",
                "start_time",
                "end_time"
            ]
        ],
        use_container_width=True,
        hide_index=True
    )


        # IP Address Analysis
    st.divider()
    st.subheader("🌐 Source IP Address Analysis")

    ip_analysis_df = (
        df.groupby(
            ["ip_address", "IP Classification"],
            as_index=False
        )
        .agg(
            total_failed_attempts=("failed_attempts", "sum"),
            detected_incidents=("ip_address", "size")
        )
    )

    st.dataframe(
        ip_analysis_df,
        use_container_width=True,
        hide_index=True
    )

    st.write("**Failed Login Attempts by Source IP**")

    st.bar_chart(
        ip_analysis_df,
        x="ip_address",
        y="total_failed_attempts"
    )

    # Severity chart
    st.divider()
    st.subheader("📈 Incident Analysis")

    col1, col2 = st.columns(2)

    with col1:
        severity_df = (
            df["severity"]
            .value_counts()
            .rename_axis("Severity")
            .reset_index(name="Incidents")
        )
        st.write("**Incidents by Severity**")
        st.bar_chart(
            severity_df,
            x="Severity",
            y="Incidents"
        )

    with col2:
        user_df = (
            df.groupby("username", as_index=False)["failed_attempts"]
            .sum()
        )
        st.write("**Failed Attempts by Account**")
        st.bar_chart(
            user_df,
            x="username",
            y="failed_attempts"
        )

    # Incident duration
    st.divider()
    st.subheader("🕒 Incident Timeline")

    timeline_df = df.dropna(
        subset=["start_time", "end_time"]
    ).copy()

    if not timeline_df.empty:
        timeline_df["duration_seconds"] = (
            timeline_df["end_time"] - timeline_df["start_time"]
        ).dt.total_seconds()

        st.dataframe(
            timeline_df[
                [
                    "username",
                    "ip_address",
                    "start_time",
                    "end_time",
                    "duration_seconds"
                ]
            ],
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("No valid incident timestamps are available.")

    # Export
    st.divider()
    st.subheader("📥 Export Incident Report")

    csv_data = df.to_csv(index=False).encode("utf-8")

    st.download_button(
        "Download Alerts as CSV",
        data=csv_data,
        file_name="brute_force_alerts.csv",
        mime="text/csv"
    )

else:
    st.info(
        "No brute-force incidents detected in this scan. "
        "The failed-login events were below the configured threshold."
    )

st.divider()

# Detection configuration
st.subheader("⚙️ Detection Configuration")

cfg1, cfg2, cfg3 = st.columns(3)
cfg1.metric("Attempt Threshold", config.get("threshold", 5))
cfg2.metric("Time Window", f'{config.get("time_window_minutes", 5)} minutes')
cfg3.metric("Monitored Event ID", config.get("event_id_monitored", 4625))

st.divider()

# Security Recommendations
st.subheader("🔐 Security Recommendations")

if critical_count > 0:

    st.error(
        "Critical brute-force activity detected. "
        "Investigate the affected account and source IP immediately."
    )

elif high_count > 0:

    st.warning(
        "High-severity login activity detected. "
        "Investigate the affected account and source IP."
    )

elif medium_count > 0:

    st.warning(
        "Repeated failed login attempts detected. "
        "Review the affected account and authentication activity."
    )

else:

    st.success(
        "No brute-force incidents detected in the current scan."
    )

st.write(
    "- Review repeated failed login attempts.\n\n"
    "- Investigate unfamiliar or public source IP addresses.\n\n"
    "- Review Windows Security Event ID 4625.\n\n"
    "- Consider account lockout policies and stronger authentication.\n\n"
    "- Investigate high and critical alerts promptly."
)
