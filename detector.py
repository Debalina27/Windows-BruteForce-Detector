"""Detection rules. Pure functions: no Windows access, no files."""

import ipaddress
from collections import Counter, defaultdict
from datetime import timedelta

from config import merge_config

BRUTE_FORCE = "Brute force"
SLOW_BRUTE_FORCE = "Slow brute force"
PASSWORD_SPRAY = "Password spraying"
DISTRIBUTED = "Distributed brute force"
SUCCESS_AFTER_FAILURES = "Success after failures"

MITRE = {
    BRUTE_FORCE: "T1110.001",
    SLOW_BRUTE_FORCE: "T1110.001",
    PASSWORD_SPRAY: "T1110.003",
    DISTRIBUTED: "T1110",
    SUCCESS_AFTER_FAILURES: "T1078",
}

SEVERITIES = ("MEDIUM", "HIGH", "CRITICAL")
MULTIPLE = "(multiple)"
UNKNOWN = "Unknown"


def find_bursts(events, window_minutes, threshold, distinct=None):
    """Split time-sorted events into bursts that reach the threshold.

    Counts events, or distinct values of the `distinct` field. Overlapping
    windows join into one burst, so a long attack is a single incident and
    two separate attacks are two.
    """
    window = timedelta(minutes=window_minutes)
    counts = Counter()
    spans = []
    left = 0

    def key(index):
        return events[index][distinct] if distinct else index

    for right, event in enumerate(events):
        counts[key(right)] += 1

        while event["time"] - events[left]["time"] > window:
            counts[key(left)] -= 1
            if not counts[key(left)]:
                del counts[key(left)]
            left += 1

        if len(counts) >= threshold:
            if spans and left <= spans[-1][1]:
                spans[-1][1] = right
            else:
                spans.append([left, right])

    return [events[start:end + 1] for start, end in spans]


def _group(events, *fields):
    groups = defaultdict(list)
    for event in events:
        groups[tuple(event.get(field) for field in fields)].append(event)
    return groups


def _is_remote(ip):
    return ip is not None and not ipaddress.ip_address(ip).is_loopback


def _most_common(events, field):
    values = Counter(e.get(field) for e in events if e.get(field))
    return ", ".join(value for value, _ in values.most_common(3)) or UNKNOWN


def _alert(kind, severity, failures, username, ip, description, end=None):
    return {
        "type": kind,
        "severity": severity,
        "username": username or UNKNOWN,
        "ip_address": ip or UNKNOWN,
        "failed_attempts": len(failures),
        "distinct_users": len(
            {e["username"] for e in failures if e["username"]}
        ),
        "distinct_ips": len(
            {e["ip_address"] for e in failures if e["ip_address"]}
        ),
        "start_time": failures[0]["time"].isoformat(),
        "end_time": (end or failures[-1]["time"]).isoformat(),
        "logon_types": _most_common(failures, "logon_type"),
        "failure_reasons": _most_common(failures, "reason"),
        "mitre_technique": MITRE[kind],
        "description": description,
    }


def remove_allowlisted(events, allowlist):
    networks = [ipaddress.ip_network(str(n), strict=False) for n in allowlist]
    if not networks:
        return list(events)
    return [
        e for e in events
        if e["ip_address"] is None or not any(
            ipaddress.ip_address(e["ip_address"]) in n for n in networks
        )
    ]


def detect(failures, successes=(), config=None):
    """Run every rule and return alerts, most severe and newest first."""
    config = config or merge_config()
    allowlist = config["ip_allowlist"]
    failures = sorted(
        remove_allowlisted(failures, allowlist), key=lambda e: e["time"]
    )
    successes = sorted(
        remove_allowlisted(successes, allowlist), key=lambda e: e["time"]
    )

    alerts = []
    # (rule, burst, failures needed before a success is suspicious)
    bursts = []

    # Rules 1 and 2: one address against one account, fast then slow
    fast, slow = config["brute_force"], config["slow_brute_force"]

    for (user, ip), events in _group(
        failures, "username", "ip_address"
    ).items():
        in_fast_burst = set()

        for burst in find_bursts(
            events, fast["window_minutes"], fast["threshold"]
        ):
            in_fast_burst.update(id(e) for e in burst)
            bursts.append((BRUTE_FORCE, burst, fast["threshold"]))
            high = len(burst) >= fast["high_threshold"]
            alerts.append(_alert(
                BRUTE_FORCE, "HIGH" if high else "MEDIUM", burst, user, ip,
                f"{len(burst)} failed logins in quick succession.",
            ))

        rest = [e for e in events if id(e) not in in_fast_burst]
        for burst in find_bursts(
            rest, slow["window_minutes"], slow["threshold"]
        ):
            bursts.append((SLOW_BRUTE_FORCE, burst, slow["threshold"]))
            high = len(burst) >= 5 * slow["threshold"]
            alerts.append(_alert(
                SLOW_BRUTE_FORCE, "HIGH" if high else "MEDIUM",
                burst, user, ip,
                f"{len(burst)} failed logins spread out over time.",
            ))

    # Rule 3: one address against many accounts
    spray = config["password_spray"]
    named = [e for e in failures if e["username"] and e["ip_address"]]

    for (ip,), events in _group(named, "ip_address").items():
        for burst in find_bursts(
            events, spray["window_minutes"], spray["distinct_users"],
            distinct="username",
        ):
            bursts.append((PASSWORD_SPRAY, burst, spray["distinct_users"]))
            users = len({e["username"] for e in burst})
            alerts.append(_alert(
                PASSWORD_SPRAY, "HIGH", burst, MULTIPLE, ip,
                f"One address tried {users} different accounts.",
            ))

    # Rule 4: many addresses against one account
    spread = config["distributed"]

    for (user,), events in _group(named, "username").items():
        for burst in find_bursts(
            events, spread["window_minutes"], spread["distinct_ips"],
            distinct="ip_address",
        ):
            bursts.append((DISTRIBUTED, burst, spread["distinct_ips"]))
            sources = len({e["ip_address"] for e in burst})
            alerts.append(_alert(
                DISTRIBUTED, "HIGH", burst, user, MULTIPLE,
                f"{sources} addresses tried the same account.",
            ))

    # Rule 5: a login that worked during or shortly after an attack
    alerts += _successes_after_attacks(
        successes, bursts, config["success_after_failures"]["window_minutes"]
    )

    alerts.sort(key=lambda a: a["end_time"], reverse=True)
    alerts.sort(key=lambda a: SEVERITIES.index(a["severity"]), reverse=True)
    return alerts


def _matches(success, kind, burst):
    user, ip = success["username"], success["ip_address"]

    if kind in (BRUTE_FORCE, SLOW_BRUTE_FORCE):
        return (user, ip) == (burst[0]["username"], burst[0]["ip_address"])

    if kind == PASSWORD_SPRAY:
        # The guessed account may have worked first time, so any account
        # counts, except computer accounts, which log in by themselves.
        return ip == burst[0]["ip_address"] and not user.endswith("$")

    return user == burst[0]["username"] and any(
        e["ip_address"] == ip for e in burst
    )


def _successes_after_attacks(successes, bursts, window_minutes):
    window = timedelta(minutes=window_minutes)
    alerts = []
    last_alert = {}

    for success in successes:
        user, ip, time = (
            success["username"], success["ip_address"], success["time"]
        )
        # Anonymous sessions prove nothing: no password was accepted.
        if user is None or user == "anonymous logon":
            continue

        # One login creates several 4624 events; report it once.
        previous = last_alert.get((user, ip))
        if previous is not None and time - previous <= window:
            continue

        for kind, burst, needed in bursts:
            if not burst[0]["time"] <= time <= burst[-1]["time"] + window:
                continue
            if not _matches(success, kind, burst):
                continue
            before = [e for e in burst if e["time"] <= time]
            reached = (
                len({e["username"] for e in before})
                if kind == PASSWORD_SPRAY else len(before)
            )
            if reached < needed:
                continue

            remote = _is_remote(ip)
            alerts.append(_alert(
                SUCCESS_AFTER_FAILURES, "CRITICAL" if remote else "HIGH",
                before, user, ip,
                f"Login succeeded after {len(before)} failures "
                f"({kind.lower()}). " + (
                    "The account may be compromised." if remote else
                    "Local login: confirm with the user."
                ),
                end=time,
            ))
            last_alert[(user, ip)] = time
            break

    return alerts
