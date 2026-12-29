# 🛡️ Windows Brute-Force Detector

[![Tests](https://github.com/Debalina27/Windows-BruteForce-Detector/actions/workflows/tests.yml/badge.svg)](https://github.com/Debalina27/Windows-BruteForce-Detector/actions/workflows/tests.yml)

A Python tool that finds password attacks in the Windows Security log and shows them in a Streamlit dashboard. It can scan once or monitor continuously.

![Dashboard with simulated attacks](screenshots/dashboard_overview.png)

*Simulated data from `demo.py`.*

## What it detects

| Attack | Default rule | Severity | MITRE ATT&CK |
|---|---|---|---|
| Brute force | 5 failures, same account and IP, in 5 minutes | MEDIUM; HIGH from 8 | T1110.001 |
| Slow brute force | 20 failures, same account and IP, in 24 hours | MEDIUM; HIGH from 100 | T1110.001 |
| Password spraying | 1 IP tries 10 accounts in 60 minutes | HIGH | T1110.003 |
| Distributed brute force | 10 IPs try 1 account in 60 minutes | HIGH | T1110 |
| Success after failures | A login works during one of these attacks or within 60 minutes after | CRITICAL; HIGH if local or the IP is unknown | T1078 |

It reads Event ID 4625 (failed login) and 4624 (successful login).

## How it works

```text
Windows Security log -> event_parser.py -> detector.py -> JSON report -> dashboard
```

The monitoring agent also stores events in SQLite, so it can link attempts across checks and announce each attack only once.

## Tested on real Windows events

I made five failed logins on my own PC, and the tool detected them from the Windows Security log:

![Real detection](screenshots/real_detection.png)

The other four rules have been tested with simulated events only.

## Setup

Requires Python 3.10 or newer. Scanning requires Windows; the demo runs on any OS.

```powershell
git clone https://github.com/Debalina27/Windows-BruteForce-Detector.git
cd Windows-BruteForce-Detector
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### Try the demo

No Administrator rights needed:

```powershell
python demo.py
streamlit run dashboard.py -- --demo
```

## Usage

Reading the Security log requires a terminal opened **as Administrator**. The dashboard does not.

| Task | Command |
|---|---|
| Scan once | `python analyzer.py` |
| Monitor continuously | `python agent/windows_agent.py` |
| Open the dashboard | `streamlit run dashboard.py` |

If the log cannot be read, the scan is reported as **FAILED**, never as clean.

### Telegram alerts (optional)

The agent sends HIGH and CRITICAL alerts when these are set:

```powershell
$env:TELEGRAM_BOT_TOKEN = "your-token"
$env:TELEGRAM_CHAT_ID = "your-chat-id"
```

Alerts include account names and IP addresses. Never commit the token.

## Settings

Edit `config.json` to change the detection limits. Each time setting has its unit in its name.

- `lookback_hours`: how far back to check. Keep it at least as long as the longest rule window.
- `max_events`: most events read per event type. You get a warning if it is reached.
- `ip_allowlist`: addresses or ranges to ignore, such as `["10.0.0.5", "192.168.1.0/24"]`. Attacks from them will not be reported.

## Project structure

```text
agent/windows_agent.py   Continuous monitoring
analyzer.py              One-time scan
event_parser.py          Reads the Windows Security log
detector.py              Detection rules
report.py                JSON report
storage.py               SQLite storage for the agent
notifier.py              Telegram alerts
dashboard.py             Streamlit dashboard
demo.py                  Simulated attacks
config.py, config.json   Settings
tests/                   Automated tests
```

## Tests

```bash
pip install -r requirements-dev.txt
pytest
```

Tests use sample events, so they run on any OS. GitHub Actions also runs a real scan on Windows.

## Limitations

- An alert is a reason to investigate, not proof of an attack.
- Windows does not always record a source IP. Rules that compare IPs skip those events.
- Users behind one shared IP can look like password spraying. Raise `distinct_users` if needed.
- It monitors one computer. On a domain, failed logins may be logged on other machines, and domain controllers log Kerberos failures as 4771, which is not read.
- Failed logins are only recorded if the Windows "Audit Logon" policy includes failures.

## Author

**Debalina Das** | [GitHub](https://github.com/Debalina27) | [LinkedIn](https://linkedin.com/in/debalina-das-0aab262a8)
