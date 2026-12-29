"""SQLite storage for the monitoring agent."""

import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from detector import SEVERITIES

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    computer TEXT, record_id INTEGER, event_id INTEGER, time TEXT,
    username TEXT, ip_address TEXT, logon_type TEXT, reason TEXT,
    PRIMARY KEY (computer, record_id, time)
);
CREATE INDEX IF NOT EXISTS events_by_time ON events (event_id, time);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY, type TEXT, username TEXT, ip_address TEXT,
    start_time TEXT, end_time TEXT, severity TEXT,
    notified INTEGER DEFAULT 0, details TEXT
);
CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value TEXT);
"""

FIELDS = (
    "computer", "record_id", "event_id", "time",
    "username", "ip_address", "logon_type", "reason",
)


def _text(time):
    # A fixed width keeps text order equal to time order.
    return time.astimezone(timezone.utc).isoformat(timespec="microseconds")


class Storage:
    def __init__(self, path):
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.executescript(SCHEMA)

    def close(self):
        self.db.close()

    def add_events(self, events):
        """Save events. Ones already stored are ignored."""
        rows = [
            tuple(
                _text(e["time"]) if f == "time" else e.get(f) for f in FIELDS
            )
            for e in events
        ]
        with self.db:
            self.db.executemany(
                "INSERT OR IGNORE INTO events VALUES (?,?,?,?,?,?,?,?)", rows
            )

    def get_events(self, event_id, since):
        with closing(self.db.execute(
            f"SELECT {', '.join(FIELDS)} FROM events "
            "WHERE event_id = ? AND time >= ? ORDER BY time",
            (event_id, _text(since)),
        )) as cursor:
            events = [dict(zip(FIELDS, row)) for row in cursor]
        for event in events:
            event["time"] = datetime.fromisoformat(event["time"])
        return events

    def delete_events_before(self, time):
        with self.db:
            self.db.execute(
                "DELETE FROM events WHERE time < ?", (_text(time),)
            )

    def get_last_poll(self):
        row = self.db.execute(
            "SELECT value FROM state WHERE key = 'last_poll'"
        ).fetchone()
        return datetime.fromisoformat(row[0]) if row else None

    def set_last_poll(self, time):
        with self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO state VALUES ('last_poll', ?)",
                (_text(time),),
            )

    def record_alert(self, alert):
        """Save an alert. Returns (id, needs_notification).

        An attack still in progress updates its row, so it is announced
        once, and again only if it becomes more severe.
        """
        start = _text(datetime.fromisoformat(alert["start_time"]))
        end = _text(datetime.fromisoformat(alert["end_time"]))
        row = self.db.execute(
            "SELECT id, severity, notified, start_time FROM alerts "
            "WHERE type = ? AND username = ? AND ip_address = ? "
            "AND end_time >= ? AND start_time <= ? "
            "ORDER BY id DESC LIMIT 1",
            (alert["type"], alert["username"], alert["ip_address"],
             start, end),
        ).fetchone()

        with self.db:
            if row is None:
                cursor = self.db.execute(
                    "INSERT INTO alerts (type, username, ip_address, "
                    "start_time, end_time, severity, details) "
                    "VALUES (?,?,?,?,?,?,?)",
                    (alert["type"], alert["username"], alert["ip_address"],
                     start, end, alert["severity"], json.dumps(alert)),
                )
                return cursor.lastrowid, True

            alert_id, severity, notified, first_start = row
            worse = (
                SEVERITIES.index(alert["severity"])
                > SEVERITIES.index(severity)
            )
            self.db.execute(
                "UPDATE alerts SET start_time = ?, end_time = ?, "
                "severity = ?, details = ?, notified = ? WHERE id = ?",
                (min(start, first_start), end,
                 alert["severity"] if worse else severity,
                 json.dumps(alert), 0 if worse else notified, alert_id),
            )
        return alert_id, worse or not notified

    def mark_notified(self, alert_id):
        with self.db:
            self.db.execute(
                "UPDATE alerts SET notified = 1 WHERE id = ?", (alert_id,)
            )
