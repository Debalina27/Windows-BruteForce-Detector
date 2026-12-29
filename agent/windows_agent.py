"""Continuous monitoring: python agent/windows_agent.py [--once]"""

import argparse
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import notifier  # noqa: E402
from analyzer import print_alert  # noqa: E402
from config import (  # noqa: E402
    DATABASE_FILE, REPORT_FILE, ConfigError, load_config
)
from detector import detect  # noqa: E402
from event_parser import (  # noqa: E402
    FAILED_LOGIN, SUCCESSFUL_LOGIN, LogReadError, collect_logins
)
from report import build_report, save_report  # noqa: E402
from storage import Storage  # noqa: E402

# Re-read a little each time so events written late are not missed.
OVERLAP = timedelta(minutes=2)


def poll(storage, config, now=None, report_file=REPORT_FILE):
    """Check the log once. Returns True if the log could be read."""
    now = now or datetime.now(timezone.utc)
    lookback = timedelta(hours=config["lookback_hours"])
    last_poll = storage.get_last_poll()
    since = now - lookback
    if last_poll:
        since = max(since, last_poll - OVERLAP)

    error, warnings = None, []
    try:
        failures, successes, warnings = collect_logins(
            (now - since).total_seconds() / 3600, config["max_events"]
        )
        storage.add_events(failures + successes)
        storage.set_last_poll(now)
    except LogReadError as problem:
        # last_poll stays the same, so the next poll covers this gap.
        error = problem
        print(f"[X] Could not read the log: {problem}", file=sys.stderr)

    for warning in warnings:
        print("[!]", warning)

    start = now - lookback
    storage.delete_events_before(start)
    failures = storage.get_events(FAILED_LOGIN, start)
    alerts = detect(
        failures, storage.get_events(SUCCESSFUL_LOGIN, start), config
    )

    for alert in alerts:
        alert_id, needs_notification = storage.record_alert(alert)
        if not needs_notification:
            continue
        print_alert(alert)
        wants_telegram = (
            notifier.is_configured() and alert["severity"] != "MEDIUM"
        )
        # A failed Telegram message is tried again at the next poll.
        if not wants_telegram or notifier.send_alert(alert):
            storage.mark_notified(alert_id)

    save_report(
        build_report(failures, alerts, config, warnings, error), report_file
    )
    return error is None


def main():
    options = argparse.ArgumentParser(description=__doc__)
    options.add_argument(
        "--once", action="store_true", help="check once and exit"
    )
    arguments = options.parse_args()

    try:
        config = load_config()
    except ConfigError as error:
        print(f"[X] Configuration error: {error}", file=sys.stderr)
        return 2

    storage = Storage(DATABASE_FILE)
    try:
        if arguments.once:
            return 0 if poll(storage, config) else 1

        print(f"Monitoring every {config['poll_seconds']} seconds.")
        print("Telegram:", "on" if notifier.is_configured() else "off")
        print("Press Ctrl+C to stop.")
        while True:
            poll(storage, config)
            time.sleep(config["poll_seconds"])
    except KeyboardInterrupt:
        print("\nStopped.")
        return 0
    finally:
        storage.close()


if __name__ == "__main__":
    sys.exit(main())
