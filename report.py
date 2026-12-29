"""Builds and saves the JSON report used by the dashboard."""

import json
import os
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from config import REPORT_FILE


def build_report(failures, alerts, config, warnings=(), error=None):
    """Build the report. Pass `error` when the log could not be read."""
    severities = Counter(alert["severity"] for alert in alerts)
    per_hour = Counter(
        e["time"].replace(minute=0, second=0, microsecond=0).isoformat()
        for e in failures
    )

    return {
        "report_generated_at": datetime.now(timezone.utc).isoformat(),
        "scan_status": "FAILED" if error else "COMPLETED",
        "error": str(error) if error else None,
        "warnings": list(warnings),
        "summary": {
            "total_failed_login_events": len(failures),
            "detected_incidents": len(alerts),
            "medium_severity_alerts": severities["MEDIUM"],
            "high_severity_alerts": severities["HIGH"],
            "critical_severity_alerts": severities["CRITICAL"],
            "unique_targeted_accounts": len(
                {e["username"] for e in failures if e["username"]}
            ),
            "unique_source_ips": len(
                {e["ip_address"] for e in failures if e["ip_address"]}
            ),
        },
        "failures_per_hour": dict(sorted(per_hour.items())),
        "detection_configuration": config,
        "alerts": alerts,
    }


def save_report(report, path=REPORT_FILE):
    """Save in one step so the dashboard never reads a half-written file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(report, indent=4), encoding="utf-8")
    os.replace(temporary, path)
    return path
