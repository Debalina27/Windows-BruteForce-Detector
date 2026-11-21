
import sys
from pathlib import Path

# Locate the main project directory
PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Allow the agent to reuse existing project modules
sys.path.insert(0, str(PROJECT_ROOT))

from parser import parse_events


def main():

    print("=" * 55)
    print("       WINDOWS SECURITY MONITORING AGENT")
    print("=" * 55)

    print("\n[1] Connecting to Windows Security Logs...")

    # Collect failed login events from this computer
    events = parse_events()

    if not events:
        print("\nNo failed login events found.")
        return

    print("\n[2] Local Log Collection Successful")

    print("Computer:", events[0]["computer"])
    print("Collected Events:", len(events))

    print("\n[3] Agent Status: RUNNING")

    print("\nSecurity events are currently processed locally.")
    print("Server connection will be added in the next step.")


if __name__ == "__main__":
    main()
