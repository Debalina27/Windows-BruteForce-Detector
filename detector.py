
from collections import defaultdict


def detect_brute_force(
    events,
    threshold=5,
    time_window_minutes=5
):
    # Validate detection configuration
    if threshold < 1:
        raise ValueError("Threshold must be at least 1.")

    if time_window_minutes <= 0:
        raise ValueError("Time window must be greater than 0.")

    grouped_events = defaultdict(list)

    # Group events by username and IP address
    for event in events:

        username = event.get("username", "Unknown")
        ip_address = event.get("ip_address", "Unknown")
        event_time = event.get("time")

        if event_time is None:
            continue

        key = (username, ip_address)
        grouped_events[key].append(event_time)

    alerts = []

    window_seconds = time_window_minutes * 60

    # Analyze each username and IP combination
    for (username, ip_address), times in grouped_events.items():

        times.sort()

        left = 0
        max_attempts = 0
        best_start = None
        best_end = None

        for right in range(len(times)):

            # Remove events outside the time window
            while (
                times[right] - times[left]
            ).total_seconds() > window_seconds:

                left += 1

            failed_attempts = right - left + 1

            # Track the maximum attempts in the window
            if failed_attempts > max_attempts:
                max_attempts = failed_attempts
                best_start = times[left]
                best_end = times[right]

        # Generate alert if threshold is reached
        if max_attempts >= threshold:

            # Classify alert severity
            if max_attempts >= 11:
                severity = "CRITICAL"
            elif max_attempts >= 8:
                severity = "HIGH"
            else:
                severity = "MEDIUM"

            alert = {
                "username": username,
                "ip_address": ip_address,
                "failed_attempts": max_attempts,
                "start_time": best_start.isoformat(),
                "end_time": best_end.isoformat(),
                "severity": severity
            }

            alerts.append(alert)

    return alerts
