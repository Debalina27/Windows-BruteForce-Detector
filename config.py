"""Loads config.json on top of safe defaults and validates it."""

import copy
import ipaddress
import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
CONFIG_FILE = BASE_DIR / "config.json"
REPORT_FILE = BASE_DIR / "reports" / "brute_force_report.json"
DEMO_REPORT_FILE = BASE_DIR / "reports" / "demo_report.json"
DATABASE_FILE = BASE_DIR / "logs" / "agent.db"

DEFAULTS = {
    "lookback_hours": 24,
    "max_events": 20000,
    "poll_seconds": 60,
    "ip_allowlist": [],
    "brute_force": {
        "threshold": 5, "window_minutes": 5, "high_threshold": 8
    },
    "slow_brute_force": {"threshold": 20, "window_minutes": 1440},
    "password_spray": {"distinct_users": 10, "window_minutes": 60},
    "distributed": {"distinct_ips": 10, "window_minutes": 60},
    "success_after_failures": {"window_minutes": 60},
}


class ConfigError(ValueError):
    """The configuration is invalid."""


def merge_config(overrides=None):
    """Return the defaults updated with `overrides`, after validation."""
    config = copy.deepcopy(DEFAULTS)

    for key, value in (overrides or {}).items():
        if key not in config:
            raise ConfigError(f"Unknown setting: {key}")

        if isinstance(config[key], dict):
            if not isinstance(value, dict):
                raise ConfigError(f"{key} must be an object")
            unknown = set(value) - set(config[key])
            if unknown:
                raise ConfigError(
                    f"Unknown setting: {key}.{sorted(unknown)[0]}"
                )
            config[key].update(value)
        else:
            config[key] = value

    _validate(config)
    return config


def load_config(path=CONFIG_FILE):
    path = Path(path)
    if not path.exists():
        return merge_config()

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise ConfigError(f"{path.name} is not valid JSON: {error}") from error

    if not isinstance(data, dict):
        raise ConfigError(f"{path.name} must contain a JSON object")
    return merge_config(data)


def _validate(config):
    for key, value in config.items():
        if key == "ip_allowlist":
            continue
        settings = (
            {f"{key}.{name}": item for name, item in value.items()}
            if isinstance(value, dict) else {key: value}
        )
        for name, number in settings.items():
            if (
                isinstance(number, bool)
                or not isinstance(number, (int, float))
                or number <= 0
            ):
                raise ConfigError(f"{name} must be a number greater than 0")

    if not isinstance(config["max_events"], int):
        raise ConfigError("max_events must be a whole number")

    if not isinstance(config["ip_allowlist"], list):
        raise ConfigError("ip_allowlist must be a list")
    for entry in config["ip_allowlist"]:
        try:
            ipaddress.ip_network(str(entry), strict=False)
        except ValueError as error:
            raise ConfigError(f"ip_allowlist: {error}") from error
