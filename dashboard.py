"""Dashboard: streamlit run dashboard.py [-- --demo]"""

import ipaddress
import json
import sys
from datetime import datetime

import pandas as pd
import streamlit as st

from config import DEMO_REPORT_FILE, REPORT_FILE

REPORT = DEMO_REPORT_FILE if "--demo" in sys.argv else REPORT_FILE
SEVERITY_ICONS = {
    "CRITICAL": "🔴 CRITICAL", "HIGH": "🟠 HIGH", "MEDIUM": "🟡 MEDIUM"
}
RECOMMENDATIONS = {
    "Success after failures":
        "Contact the account owner now. If they did not log in, disable the "
        "account, end its sessions and reset the password.",
    "Brute force":
        "Block the source address and check that account lockout is on.",
    "Slow brute force":
        "Block the source address. Lockout policies often miss slow attacks.",
    "Password spraying":
        "Block the source address and require multi-factor authentication.",
    "Distributed brute force":
        "Put remote access behind a VPN and use multi-factor authentication; "
        "blocking single addresses will not stop this.",
}


def classify_ip(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return "Several" if value == "(multiple)" else "Unknown"
    if address.is_loopback:
        return "Localhost"
    if address.is_global:
        return "Public"
    return "Private / reserved"


def safe_csv(frame):
    """Attackers choose the usernames they try, so stop spreadsheets from
    running one as a formula."""
    def clean(value):
        if isinstance(value, str) and value.startswith(
            ("=", "+", "-", "@", "\t", "\r")
        ):
            return "'" + value
        return value

    return frame.map(clean).to_csv(index=False).encode("utf-8-sig")


def local_time(values):
    zone = datetime.now().astimezone().tzinfo
    return pd.to_datetime(values, utc=True, format="ISO8601").dt.tz_convert(
        zone
    ).dt.tz_localize(None)


def show_status(report):
    generated = datetime.fromisoformat(
        report["report_generated_at"]
    ).astimezone()
    st.caption(f"Last scan: {generated:%d %b %Y, %I:%M:%S %p}")

    if report.get("demo"):
        st.info("Demo data. These attacks are simulated.")

    if report["scan_status"] != "COMPLETED":
        st.error(
            "**The last scan failed, so current activity is unknown.** "
            f"{report.get('error') or ''}"
        )
    for warning in report.get("warnings", []):
        st.warning(warning)


def show_metrics(summary):
    columns = st.columns(6)
    for column, (label, key) in zip(columns, [
        ("Critical", "critical_severity_alerts"),
        ("High", "high_severity_alerts"),
        ("Medium", "medium_severity_alerts"),
        ("Failed logins", "total_failed_login_events"),
        ("Targeted accounts", "unique_targeted_accounts"),
        ("Source IPs", "unique_source_ips"),
    ]):
        column.metric(label, summary[key])


def show_timeline(per_hour):
    if not per_hour:
        return
    st.subheader("Failed logins per hour")
    frame = pd.DataFrame({
        "Time": local_time(pd.Series(list(per_hour))),
        "Failed logins": list(per_hour.values()),
    })
    # Fill quiet hours with zero so gaps are visible.
    frame = frame.set_index("Time").resample("h").sum().reset_index()
    st.bar_chart(frame, x="Time", y="Failed logins")


def show_incidents(alerts):
    st.subheader("Incidents")
    chosen = st.multiselect(
        "Severity", list(SEVERITY_ICONS), default=list(SEVERITY_ICONS)
    )
    frame = pd.DataFrame(alerts)
    frame = frame[frame["severity"].isin(chosen)]
    if frame.empty:
        st.info("No incidents match this filter.")
        return

    table = pd.DataFrame({
        "Severity": frame["severity"].map(SEVERITY_ICONS),
        "Type": frame["type"],
        "Account": frame["username"],
        "Source IP": frame["ip_address"],
        "IP type": frame["ip_address"].map(classify_ip),
        "Failures": frame["failed_attempts"],
        "Start": local_time(frame["start_time"]),
        "End": local_time(frame["end_time"]),
        "Details": frame["description"],
        "Logon type": frame["logon_types"],
        "Failure reason": frame["failure_reasons"],
        "MITRE ATT&CK": frame["mitre_technique"],
    })
    st.dataframe(table, width="stretch", hide_index=True)
    st.download_button(
        "Download as CSV", safe_csv(table.assign(Severity=frame["severity"])),
        file_name="brute_force_alerts.csv", mime="text/csv",
    )

    st.subheader("What to do")
    for kind in frame["type"].unique():
        st.markdown(f"- **{kind}:** {RECOMMENDATIONS.get(kind, 'Review.')}")


def show_report():
    if not REPORT.exists():
        command = "demo.py" if REPORT == DEMO_REPORT_FILE else "analyzer.py"
        st.warning(f"No report found. Run `python {command}` first.")
        return

    try:
        report = json.loads(REPORT.read_text(encoding="utf-8"))
        summary, alerts = report["summary"], report["alerts"]
        per_hour = report["failures_per_hour"]
        show_status(report)
    except (OSError, ValueError, KeyError, TypeError) as error:
        st.error(
            f"The report could not be read ({type(error).__name__}). "
            "Run `python analyzer.py` to create a new one."
        )
        return

    failed = report["scan_status"] != "COMPLETED"
    if failed and not per_hour and not alerts:
        return  # Zeros here would look like good news.

    show_metrics(summary)
    show_timeline(per_hour)
    if alerts:
        show_incidents(alerts)
    elif not failed:
        st.success("No attack patterns detected in this scan.")

    with st.expander("Detection settings used"):
        st.json(report["detection_configuration"])


st.set_page_config(
    page_title="Windows Brute-Force Detector", page_icon="🛡️", layout="wide"
)
st.title("🛡️ Windows Brute-Force Detector")

auto_refresh = st.toggle("Refresh every 30 seconds", value=False)
st.fragment(show_report, run_every=30 if auto_refresh else None)()
