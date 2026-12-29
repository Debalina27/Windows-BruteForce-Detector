import pytest

from config import merge_config
from detector import detect

DAY = 86400


def found(alerts):
    return sorted((a["type"], a["severity"]) for a in alerts)


@pytest.mark.parametrize("attempts, severity", [
    (4, None), (5, "MEDIUM"), (7, "MEDIUM"), (8, "HIGH"), (200, "HIGH"),
])
def test_brute_force_severity(login, attempts, severity):
    alerts = detect([login(i * 10) for i in range(attempts)])
    assert found(alerts) == (
        [("Brute force", severity)] if severity else []
    )
    if severity:
        assert alerts[0]["failed_attempts"] == attempts


def test_window_boundary(login):
    assert detect([login(i * 75) for i in range(5)])
    assert not detect([login(i * 76) for i in range(5)])


def test_order_of_events_does_not_matter(login):
    events = [login(i) for i in range(6)]
    assert detect(events[::-1]) == detect(events)


def test_two_bursts_are_two_incidents(login):
    alerts = detect(
        [login(i) for i in range(20)] + [login(DAY + i) for i in range(6)]
    )
    assert [a["failed_attempts"] for a in alerts] == [20, 6]


def test_slow_brute_force(login):
    alerts = detect([login(i * 600) for i in range(30)])
    assert found(alerts) == [("Slow brute force", "MEDIUM")]


def test_password_spraying(login):
    alerts = detect([login(i, username=f"user{i}") for i in range(200)])
    assert found(alerts) == [("Password spraying", "HIGH")]
    assert alerts[0]["distinct_users"] == 200


def test_few_accounts_are_not_spraying(login):
    assert not detect([
        login(i, username=f"user{i % 9}") for i in range(27)
    ])


def test_distributed_attack(login):
    alerts = detect([
        login(i, ip_address=f"203.0.113.{i}") for i in range(200)
    ])
    assert found(alerts) == [("Distributed brute force", "HIGH")]


def test_unknown_addresses_are_not_one_attacker(login):
    assert not detect([
        login(i, username=f"user{i}", ip_address=None) for i in range(50)
    ])


def test_success_after_brute_force_is_critical(login):
    alerts = detect([login(i) for i in range(6)], [login(60)])
    assert found(alerts) == [
        ("Brute force", "MEDIUM"), ("Success after failures", "CRITICAL"),
    ]
    assert alerts[0]["severity"] == "CRITICAL"


def test_one_login_with_many_events_is_reported_once(login):
    alerts = detect(
        [login(i) for i in range(6)], [login(60), login(61), login(62)]
    )
    assert len(alerts) == 2


@pytest.mark.parametrize("success", [
    {"seconds": 1},                                      # before the attack
    {"seconds": 6 + 3601},                               # much later
    {"seconds": 60, "ip_address": "198.51.100.1"},       # another address
    {"seconds": 60, "username": "other"},                # another account
])
def test_unrelated_success_is_ignored(login, success):
    alerts = detect([login(i) for i in range(6)], [login(**success)])
    assert found(alerts) == [("Brute force", "MEDIUM")]


def test_a_few_typos_then_success_is_normal(login):
    assert not detect([login(i) for i in range(4)], [login(10)])


def test_local_success_is_not_critical(login):
    alerts = detect(
        [login(i, ip_address="127.0.0.1") for i in range(6)],
        [login(60, ip_address="127.0.0.1")],
    )
    assert alerts[0]["severity"] == "HIGH"


@pytest.mark.parametrize("username, critical", [
    ("lucky", True), ("anonymous logon", False), ("server01$", False),
])
def test_success_after_spraying(login, username, critical):
    alerts = detect(
        [login(i, username=f"user{i}") for i in range(10)],
        [login(60, username=username)],
    )
    assert ("Success after failures", "CRITICAL") in found(alerts) or (
        not critical
    )
    assert len(alerts) == (2 if critical else 1)


def test_allowlist(login):
    config = merge_config({"ip_allowlist": ["203.0.113.0/24"]})
    assert not detect([login(i) for i in range(50)], config=config)


def test_custom_threshold(login):
    config = merge_config({"brute_force": {"threshold": 3}})
    assert detect([login(i) for i in range(3)], config=config)
