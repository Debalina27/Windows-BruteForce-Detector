"""Reads failed (4625) and successful (4624) logins from the Security log."""

import ipaddress
import re
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

FAILED_LOGIN = 4625
SUCCESSFUL_LOGIN = 4624

NAMESPACE = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

LOGON_TYPES = {
    "2": "Interactive",
    "3": "Network",
    "4": "Batch",
    "5": "Service",
    "7": "Unlock",
    "8": "Network cleartext",
    "9": "New credentials",
    "10": "RDP",
    "11": "Cached interactive",
}

FAILURE_REASONS = {
    "0xc0000064": "Unknown username",
    "0xc000006a": "Wrong password",
    "0xc000006d": "Bad username or password",
    "0xc000006f": "Outside allowed hours",
    "0xc0000070": "Workstation not allowed",
    "0xc0000071": "Password expired",
    "0xc0000072": "Account disabled",
    "0xc0000193": "Account expired",
    "0xc0000224": "Password change required",
    "0xc0000234": "Account locked out",
}

_EVENT = re.compile(r"<Event[\s>].*?</Event>", re.DOTALL)
_TIME = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?Z?$")


class LogReadError(RuntimeError):
    """The Security log could not be read, so the result is unknown."""


def parse_time(value):
    """Parse a Windows UTC timestamp, which can have 7 decimal places."""
    match = _TIME.match(value or "")
    if not match:
        return None
    seconds, fraction = match.groups()
    microseconds = (fraction or "0")[:6].ljust(6, "0")
    return datetime.strptime(
        f"{seconds}.{microseconds}", "%Y-%m-%dT%H:%M:%S.%f"
    ).replace(tzinfo=timezone.utc)


def normalize_ip(value):
    """Return a clean IP address, or None when Windows did not record one."""
    try:
        address = ipaddress.ip_address((value or "").strip())
    except ValueError:
        return None
    if address.is_unspecified:
        return None
    mapped = getattr(address, "ipv4_mapped", None)
    return str(mapped or address)


def normalize_username(value):
    """Windows usernames are not case-sensitive, so compare in lowercase."""
    name = (value or "").strip().lower()
    return None if name in ("", "-") else name


def _parse_event(xml_text):
    root = ET.fromstring(xml_text)

    def system(name):
        return root.find(f"e:System/e:{name}", NAMESPACE)

    data = {
        item.get("Name"): (item.text or "").strip()
        for item in root.findall("e:EventData/e:Data", NAMESPACE)
    }

    time = parse_time(system("TimeCreated").get("SystemTime"))
    if time is None:
        raise ValueError("unreadable event time")

    status = data.get("SubStatus", "").lower()
    if status in ("", "0x0", "0x00000000"):
        status = data.get("Status", "").lower()

    record = system("EventRecordID")
    computer = system("Computer")
    logon_type = data.get("LogonType", "")

    return {
        "event_id": int(system("EventID").text),
        "record_id": int(record.text) if record is not None else None,
        "time": time,
        "computer": computer.text if computer is not None else None,
        "username": normalize_username(data.get("TargetUserName")),
        "ip_address": normalize_ip(data.get("IpAddress")),
        "logon_type": LOGON_TYPES.get(logon_type, logon_type or None),
        "reason": FAILURE_REASONS.get(status, status or None),
    }


def parse_events_xml(text):
    """Parse wevtutil output. Returns (events, number of unreadable events).

    Events are parsed one by one so a damaged event cannot hide the others.
    """
    events, skipped = [], 0
    for match in _EVENT.finditer(text):
        try:
            events.append(_parse_event(match.group()))
        except (ET.ParseError, ValueError, AttributeError, TypeError):
            skipped += 1
    return events, skipped


def build_query(event_id, hours):
    milliseconds = max(1, int(hours * 3600 * 1000))
    query = (
        f"*[System[(EventID={event_id}) and "
        f"TimeCreated[timediff(@SystemTime) <= {milliseconds}]]"
    )
    if event_id == SUCCESSFUL_LOGIN:
        # Service logins are constant background noise.
        query += " and EventData[Data[@Name='LogonType']!='5']"
    return query + "]"


def read_events(event_id, hours, max_events):
    """Return (events, warnings) for the last `hours`, newest first."""
    command = [
        "wevtutil", "qe", "Security",
        f"/q:{build_query(event_id, hours)}",
        f"/c:{max_events}",
        "/rd:true",
        "/f:xml",
    ]

    try:
        result = subprocess.run(
            command, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=300,
        )
    except FileNotFoundError as error:
        raise LogReadError(
            "wevtutil was not found. This tool must run on Windows."
        ) from error
    except (OSError, subprocess.TimeoutExpired) as error:
        raise LogReadError(f"Could not run wevtutil: {error}") from error

    if result.returncode != 0:
        detail = (result.stderr or "").strip() or "no details given"
        raise LogReadError(
            f"wevtutil failed with code {result.returncode}: {detail} "
            "(try running as Administrator)"
        )

    events, skipped = parse_events_xml(result.stdout)
    if result.stdout.strip() and not events:
        raise LogReadError("The Security log output could not be understood.")

    warnings = []
    if skipped:
        warnings.append(f"{skipped} event(s) {event_id} were unreadable.")
    if len(events) + skipped >= max_events:
        warnings.append(
            f"Hit the limit of {max_events} events for {event_id}; "
            "older events were not checked. Raise max_events in config.json."
        )
    return events, warnings


def collect_logins(hours, max_events):
    """Return (failures, successes, warnings)."""
    failures, warnings = read_events(FAILED_LOGIN, hours, max_events)
    if not failures:
        return [], [], warnings

    successes, more = read_events(SUCCESSFUL_LOGIN, hours, max_events)
    return failures, successes, warnings + more
