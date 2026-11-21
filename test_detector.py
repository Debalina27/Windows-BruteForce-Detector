
from datetime import datetime, timedelta, timezone
from detector import detect_brute_force


def create_events(
    attempts,
    interval_seconds=10,
    username="test_user",
    ip_address="192.168.1.10"
):
    start_time = datetime.now(timezone.utc)

    events = []

    for i in range(attempts):
        events.append({
            "username": username,
            "ip_address": ip_address,
            "time": start_time + timedelta(
                seconds=i * interval_seconds
            )
        })

    return events


print("\nTesting Brute-Force Detection\n")

# Test 1: 5 attempts - MEDIUM severity
events = create_events(5)
alerts = detect_brute_force(events)

print(
    "Test 1 - 5 attempts (MEDIUM):",
    "PASS" if alerts and alerts[0]["severity"] == "MEDIUM" else "FAIL"
)

# Test 2: Only 4 attempts - No alert
events = create_events(4)
alerts = detect_brute_force(events)

print(
    "Test 2 - 4 attempts (No Alert):",
    "PASS" if not alerts else "FAIL"
)

# Test 3: Attempts spread over more than 5 minutes
events = create_events(5, interval_seconds=100)
alerts = detect_brute_force(events)

print(
    "Test 3 - Attempts spread over 5 minutes:",
    "PASS" if not alerts else "FAIL"
)

# Test 4: Attempts from different IP addresses
events = (
    create_events(3, ip_address="192.168.1.10")
    + create_events(2, ip_address="192.168.1.20")
)
alerts = detect_brute_force(events)

print(
    "Test 4 - Different IP addresses:",
    "PASS" if not alerts else "FAIL"
)

# Test 5: 7 attempts - MEDIUM severity
events = create_events(7)
alerts = detect_brute_force(events)

print(
    "Test 5 - 7 attempts (MEDIUM):",
    "PASS" if alerts and alerts[0]["severity"] == "MEDIUM" else "FAIL"
)

# Test 6: 8 attempts - HIGH severity
events = create_events(8)
alerts = detect_brute_force(events)

print(
    "Test 6 - 8 attempts (HIGH):",
    "PASS" if alerts and alerts[0]["severity"] == "HIGH" else "FAIL"
)

# Test 7: 10 attempts - HIGH severity
events = create_events(10)
alerts = detect_brute_force(events)

print(
    "Test 7 - 10 attempts (HIGH):",
    "PASS" if alerts and alerts[0]["severity"] == "HIGH" else "FAIL"
)

# Test 8: 11 attempts - CRITICAL severity
events = create_events(11)
alerts = detect_brute_force(events)

print(
    "Test 8 - 11 attempts (CRITICAL):",
    "PASS" if alerts and alerts[0]["severity"] == "CRITICAL" else "FAIL"
)

print("\nSeverity classification testing completed.")

# Test 9 - Invalid threshold
try:
    detect_brute_force([], threshold=0)
    print("Test 9 - Invalid threshold: FAIL")
except ValueError:
    print("Test 9 - Invalid threshold: PASS")


# Test 10 - Invalid time window
try:
    detect_brute_force([], time_window_minutes=0)
    print("Test 10 - Invalid time window: FAIL")
except ValueError:
    print("Test 10 - Invalid time window: PASS")