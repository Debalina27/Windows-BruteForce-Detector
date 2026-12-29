import json
from datetime import timedelta
from types import SimpleNamespace

import pytest

import analyzer
import demo
import event_parser
import report
import windows_agent
from config import DEFAULTS, ConfigError, load_config, merge_config
from conftest import START
from event_parser import LogReadError
from storage import Storage


@pytest.mark.parametrize("overrides", [
    {"typo": 1},
    {"brute_force": {"typo": 1}},
    {"brute_force": {"threshold": 0}},
    {"brute_force": 5},
    {"lookback_hours": "24"},
    {"ip_allowlist": ["not-an-ip"]},
])
def test_bad_config_is_rejected(overrides):
    with pytest.raises(ConfigError):
        merge_config(overrides)


def test_shipped_config_matches_defaults():
    assert load_config() == DEFAULTS


@pytest.fixture
def saved(monkeypatch, tmp_path):
    """Send analyzer reports to a temporary file, never the real one."""
    path = tmp_path / "report.json"
    monkeypatch.setattr(
        analyzer, "save_report", lambda data: report.save_report(data, path)
    )
    return lambda: json.loads(path.read_text(encoding="utf-8"))


def test_access_denied_is_reported_as_failed(monkeypatch, saved):
    monkeypatch.setattr(
        event_parser.subprocess, "run",
        lambda *_, **__: SimpleNamespace(
            stdout="", stderr="Access is denied.", returncode=5
        ),
    )
    assert analyzer.main() == 1
    assert saved()["scan_status"] == "FAILED"
    assert "Access is denied" in saved()["error"]


def test_full_scan(monkeypatch, saved, event_xml):
    def run(command, **_):
        if "4625" in command[3]:
            names = ["Admin", "admin"] * 4
            output = "".join(
                event_xml(i, username=name) for i, name in enumerate(names)
            )
        else:
            output = event_xml(
                99, event_id=4624, time="2026-12-01T12:01:00.0000000Z"
            )
        return SimpleNamespace(stdout=output, stderr="", returncode=0)

    monkeypatch.setattr(event_parser.subprocess, "run", run)
    assert analyzer.main() == 0
    assert saved()["scan_status"] == "COMPLETED"
    summary = saved()["summary"]
    assert summary["total_failed_login_events"] == 8
    assert summary["unique_targeted_accounts"] == 1
    assert summary["critical_severity_alerts"] == 1


def test_demo_shows_every_rule():
    alerts = demo.detect(*demo.demo_events(START))
    assert len({a["type"] for a in alerts}) == 5


class Agent:
    """Runs the agent against a fake log."""

    def __init__(self, monkeypatch, tmp_path):
        self.storage = Storage(":memory:")
        self.path = tmp_path / "report.json"
        self.failures, self.successes = [], []
        self.error, self.telegram_works = None, True
        self.hours, self.sent = [], []
        monkeypatch.setattr(windows_agent, "collect_logins", self.collect)
        monkeypatch.setattr(
            windows_agent.notifier, "is_configured", lambda: True
        )
        monkeypatch.setattr(windows_agent.notifier, "send_alert", self.send)

    def collect(self, hours, _):
        self.hours.append(hours)
        if self.error:
            raise self.error
        return self.failures, self.successes, []

    def send(self, alert):
        self.sent.append((alert["type"], alert["severity"]))
        return self.telegram_works

    def poll(self, minutes):
        return windows_agent.poll(
            self.storage, merge_config(),
            START + timedelta(minutes=minutes), self.path,
        )

    def report(self):
        return json.loads(self.path.read_text(encoding="utf-8"))


@pytest.fixture
def agent(monkeypatch, tmp_path):
    agent = Agent(monkeypatch, tmp_path)
    yield agent
    agent.storage.close()


@pytest.fixture
def stored(login):
    def make(record_id, seconds, event_id=4625):
        return dict(
            login(seconds), record_id=record_id, event_id=event_id,
            computer="TEST-PC",
        )
    return make


def test_agent_announces_an_attack_once(agent, stored):
    agent.failures = [stored(i, i) for i in range(8)]
    agent.poll(1)
    agent.poll(2)  # the same events are read again
    assert agent.report()["summary"]["total_failed_login_events"] == 8
    assert agent.sent == [("Brute force", "HIGH")]


def test_agent_joins_events_from_different_polls(agent, stored):
    agent.failures = [stored(i, i) for i in range(4)]
    agent.poll(1)
    assert agent.sent == []
    agent.failures = [stored(10 + i, 60 + i) for i in range(4)]
    agent.successes = [stored(20, 70, 4624)]
    agent.poll(2)
    assert ("Success after failures", "CRITICAL") in agent.sent


def test_agent_announces_again_when_severity_rises(agent, stored):
    agent.failures = [stored(i, i) for i in range(5)]
    agent.poll(1)
    assert agent.sent == []  # MEDIUM is not sent
    agent.failures = [stored(i, i) for i in range(9)]
    agent.poll(2)
    agent.poll(3)
    assert agent.sent == [("Brute force", "HIGH")]


def test_agent_retries_a_failed_message(agent, stored):
    agent.failures = [stored(i, i) for i in range(8)]
    agent.telegram_works = False
    agent.poll(1)
    agent.telegram_works = True
    agent.poll(2)
    agent.poll(3)
    assert len(agent.sent) == 2


def test_agent_covers_the_gap_after_a_failed_read(agent, stored):
    agent.failures = [stored(i, i) for i in range(8)]
    assert agent.poll(1)
    agent.error = LogReadError("denied")
    assert not agent.poll(30)
    assert agent.report()["scan_status"] == "FAILED"
    assert agent.report()["alerts"]  # known incidents stay visible
    agent.error = None
    agent.poll(61)
    assert agent.hours[-1] * 60 == pytest.approx(62)


def test_agent_forgets_old_events(agent, stored):
    agent.failures = [stored(i, i) for i in range(8)]
    agent.poll(1)
    agent.failures = []
    agent.poll(60 * 25)
    assert agent.report()["summary"]["total_failed_login_events"] == 0
