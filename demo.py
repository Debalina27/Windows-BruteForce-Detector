"""Creates a report with simulated attacks: python demo.py

It is saved separately and never touches the real report.
View it with: streamlit run dashboard.py -- --demo
"""

from datetime import datetime, timedelta, timezone

from config import DEMO_REPORT_FILE, merge_config
from detector import detect
from report import build_report, save_report


def login(username, ip, time, reason="Wrong password", logon_type="RDP"):
    return {
        "username": username, "ip_address": ip, "time": time,
        "reason": reason, "logon_type": logon_type,
    }


def demo_events(now):
    """Addresses come from ranges reserved for documentation."""
    def ago(**time):
        return now - timedelta(**time)

    failures = []
    # Brute force that ends in a successful login
    failures += [
        login("administrator", "203.0.113.45", ago(hours=2, seconds=-6 * i))
        for i in range(34)
    ]
    # Password spraying
    failures += [
        login(f"employee{i:02d}", "198.51.100.23",
              ago(hours=6, minutes=-i), "Unknown username", "Network")
        for i in range(25)
    ]
    # Distributed attack
    failures += [
        login("backup", f"192.0.2.{i + 1}", ago(hours=11, minutes=-2 * i))
        for i in range(18)
    ]
    # Slow attack
    failures += [
        login("sqlservice", "203.0.113.99", ago(hours=22, minutes=-25 * i),
              logon_type="Network")
        for i in range(48)
    ]
    # Somebody mistyping their password: brute-force threshold only
    failures += [
        login("priya", "192.168.1.20", ago(hours=15, seconds=-20 * i),
              logon_type="Network")
        for i in range(5)
    ]
    successes = [
        login("administrator", "203.0.113.45", ago(hours=1, minutes=55), None)
    ]
    return failures, successes


def main():
    config = merge_config()
    failures, successes = demo_events(datetime.now(timezone.utc))
    alerts = detect(failures, successes, config)
    report = build_report(failures, alerts, config)
    report["demo"] = True
    print("Demo report saved:", save_report(report, DEMO_REPORT_FILE))
    for alert in alerts:
        print(f"  {alert['severity']:<8} {alert['type']}")
    print("View it with: streamlit run dashboard.py -- --demo")


if __name__ == "__main__":
    main()
