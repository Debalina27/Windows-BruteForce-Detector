import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "agent"))

START = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
IP = "203.0.113.5"


@pytest.fixture
def login():
    def make(seconds=0, username="admin", ip_address=IP):
        return {
            "username": username, "ip_address": ip_address,
            "time": START + timedelta(seconds=seconds),
            "logon_type": "RDP", "reason": "Wrong password",
        }
    return make


@pytest.fixture
def event_xml():
    def make(
        record_id=1, event_id=4625, username="Admin", ip=IP,
        time="2026-12-01T12:00:00.1234567Z", logon_type="10",
        status="0xc000006d", sub_status="0xc000006a",
    ):
        return (
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/"
            "event'><System><Provider Name='Microsoft-Windows-Security-"
            f"Auditing'/><EventID>{event_id}</EventID><TimeCreated "
            f"SystemTime='{time}'/><EventRecordID>{record_id}</EventRecordID>"
            "<Channel>Security</Channel><Computer>TEST-PC</Computer></System>"
            f"<EventData><Data Name='TargetUserName'>{username}</Data>"
            f"<Data Name='Status'>{status}</Data>"
            f"<Data Name='SubStatus'>{sub_status}</Data>"
            f"<Data Name='LogonType'>{logon_type}</Data>"
            f"<Data Name='IpAddress'>{ip}</Data></EventData></Event>\n"
        )
    return make
