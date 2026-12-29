"""One-time scan: python analyzer.py"""

import sys

from config import ConfigError, load_config
from detector import detect
from event_parser import LogReadError, collect_logins
from report import build_report, save_report


def print_alert(alert):
    print(f"\n[{alert['severity']}] {alert['type']}")
    print("  Account:        ", alert["username"])
    print("  Source IP:      ", alert["ip_address"])
    print("  Failed attempts:", alert["failed_attempts"])
    print("  From:           ", alert["start_time"])
    print("  To:             ", alert["end_time"])
    print("  Details:        ", alert["description"])


def main():
    print("=" * 55)
    print("       WINDOWS BRUTE-FORCE DETECTOR")
    print("=" * 55)

    try:
        config = load_config()
    except ConfigError as error:
        print(f"\n[X] Configuration error: {error}", file=sys.stderr)
        return 2

    hours = config["lookback_hours"]
    print(f"\n[1] Reading the last {hours} hours of the Security log...")

    try:
        failures, successes, warnings = collect_logins(
            hours, config["max_events"]
        )
    except LogReadError as error:
        save_report(build_report([], [], config, error=error))
        print(f"\n[X] SCAN FAILED: {error}", file=sys.stderr)
        print("    Nothing was checked.", file=sys.stderr)
        return 1

    for warning in warnings:
        print("[!]", warning)

    print("\n[2] Analyzing login activity...")
    alerts = detect(failures, successes, config)

    for alert in alerts:
        print_alert(alert)
    if not alerts:
        print("\nNo attack patterns detected.")

    report = build_report(failures, alerts, config, warnings)
    path = save_report(report)
    summary = report["summary"]

    print("\n========== SCAN SUMMARY ==========")
    print("Failed login events:", summary["total_failed_login_events"])
    print("CRITICAL alerts:    ", summary["critical_severity_alerts"])
    print("HIGH alerts:        ", summary["high_severity_alerts"])
    print("MEDIUM alerts:      ", summary["medium_severity_alerts"])
    print("Report saved:       ", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
