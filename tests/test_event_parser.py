from types import SimpleNamespace

import pytest

import event_parser
from event_parser import (
    LogReadError, build_query, collect_logins, normalize_ip, parse_events_xml,
    parse_time, read_events,
)


def fake_wevtutil(monkeypatch, stdout="", returncode=0, stderr=""):
    calls = []

    def run(command, **_):
        calls.append(command)
        return SimpleNamespace(
            stdout=stdout, returncode=returncode, stderr=stderr
        )

    monkeypatch.setattr(event_parser.subprocess, "run", run)
    return calls


def test_reads_all_fields(event_xml):
    events, skipped = parse_events_xml(event_xml(record_id=42))
    assert skipped == 0
    event = events[0]
    assert event["time"].microsecond == 123456
    assert event["time"].utcoffset().total_seconds() == 0
    del event["time"]
    assert event == {
        "event_id": 4625, "record_id": 42, "computer": "TEST-PC",
        "username": "admin", "ip_address": "203.0.113.5",
        "logon_type": "RDP", "reason": "Wrong password",
    }


@pytest.mark.parametrize("value, microsecond", [
    ("2026-12-01T12:00:00.1234567Z", 123456),
    ("2026-12-01T12:00:00.5Z", 500000),
    ("2026-12-01T12:00:00Z", 0),
])
def test_time_precision(value, microsecond):
    assert parse_time(value).microsecond == microsecond


@pytest.mark.parametrize("value, expected", [
    ("-", None), ("", None), (None, None), ("0.0.0.0", None),
    ("::ffff:203.0.113.5", "203.0.113.5"), ("::1", "::1"),
])
def test_normalize_ip(value, expected):
    assert normalize_ip(value) == expected


def test_status_is_used_when_substatus_is_empty(event_xml):
    events, _ = parse_events_xml(
        event_xml(status="0xC0000234", sub_status="0x0")
    )
    assert events[0]["reason"] == "Account locked out"


def test_damaged_event_does_not_hide_others(event_xml):
    text = event_xml(1) + event_xml(2, username="bad\x01name") + event_xml(3)
    events, skipped = parse_events_xml(text)
    assert [e["record_id"] for e in events] == [1, 3]
    assert skipped == 1


def test_access_denied_is_an_error(monkeypatch):
    fake_wevtutil(monkeypatch, returncode=5, stderr="Access is denied.")
    with pytest.raises(LogReadError, match="Access is denied"):
        read_events(4625, 24, 100)


def test_missing_wevtutil_is_an_error(monkeypatch):
    def run(*_, **__):
        raise FileNotFoundError

    monkeypatch.setattr(event_parser.subprocess, "run", run)
    with pytest.raises(LogReadError, match="must run on Windows"):
        read_events(4625, 24, 100)


def test_unreadable_output_is_an_error(monkeypatch):
    fake_wevtutil(monkeypatch, stdout="something else")
    with pytest.raises(LogReadError):
        read_events(4625, 24, 100)


def test_warns_when_the_limit_is_reached(monkeypatch, event_xml):
    fake_wevtutil(monkeypatch, stdout=event_xml(1) + event_xml(2))
    assert read_events(4625, 24, 3)[1] == []
    assert "limit of 2" in read_events(4625, 24, 2)[1][0]


def test_no_failures_skips_the_successful_login_query(monkeypatch):
    calls = fake_wevtutil(monkeypatch)
    assert collect_logins(24, 100) == ([], [], [])
    assert len(calls) == 1


def test_query_uses_a_time_range():
    assert "<= 86400000" in build_query(4625, 24)
    assert "LogonType" in build_query(4624, 24)
