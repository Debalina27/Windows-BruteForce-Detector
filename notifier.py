"""Optional Telegram alerts, set up with environment variables."""

import json
import os
import urllib.request


def is_configured():
    return bool(
        os.environ.get("TELEGRAM_BOT_TOKEN")
        and os.environ.get("TELEGRAM_CHAT_ID")
    )


def format_alert(alert):
    return (
        f"[{alert['severity']}] {alert['type']}\n"
        f"Account: {alert['username']}\n"
        f"Source IP: {alert['ip_address']}\n"
        f"Failed attempts: {alert['failed_attempts']}\n"
        f"{alert['description']}"
    )


def send_alert(alert):
    """Send one alert. Returns True only if Telegram accepted it."""
    if not is_configured():
        return False

    token = os.environ["TELEGRAM_BOT_TOKEN"]
    request = urllib.request.Request(
        f"https://api.telegram.org/bot{token}/sendMessage",
        data=json.dumps({
            "chat_id": os.environ["TELEGRAM_CHAT_ID"],
            "text": format_alert(alert),
        }).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status == 200
    except (OSError, ValueError) as error:
        # Print the type only: the message could contain the bot token.
        print("Telegram alert failed:", type(error).__name__)
        return False
