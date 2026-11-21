
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime


def parse_events():

    print("Starting Windows Security Log Parser...\n")

    command = [
        "wevtutil",
        "qe",
        "Security",
        "/q:*[System[(EventID=4625)]]",
        "/c:50",
        "/rd:true",
        "/f:xml"
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace"
        )

        if result.returncode != 0:
            print("Error reading Security logs:")
            print(result.stderr)
            return []

        if not result.stdout.strip():
            print("No failed login events found.")
            return []

        root = ET.fromstring(
            "<Events>" + result.stdout + "</Events>"
        )

        namespace = {
            "e": "http://schemas.microsoft.com/win/2004/08/events/event"
        }

        events = []

        for event in root.findall("e:Event", namespace):

            time_element = event.find(
                "e:System/e:TimeCreated",
                namespace
            )

            computer_element = event.find(
                "e:System/e:Computer",
                namespace
            )

            username_element = event.find(
                ".//e:Data[@Name='TargetUserName']",
                namespace
            )

            ip_element = event.find(
                ".//e:Data[@Name='IpAddress']",
                namespace
            )

            event_data = {
                "event_id": "4625",

                "username": (
                    username_element.text
                    if username_element is not None
                    else "Unknown"
                ),

                "ip_address": (
                    ip_element.text
                    if ip_element is not None
                    else "Unknown"
                ),

                "time": (
                    datetime.fromisoformat(
                        time_element.attrib["SystemTime"].replace(
                            "Z", "+00:00"
                        )
                    )
                    if time_element is not None
                    else None
                ),

                "computer": (
                    computer_element.text
                    if computer_element is not None
                    else "Unknown"
                )
            }

            events.append(event_data)

        print("Total failed login events:", len(events))

        for item in events:
            print("\nFAILED LOGIN DETECTED")
            print("Event ID:", item["event_id"])
            print("Username:", item["username"])
            print("IP Address:", item["ip_address"])
            print("Time:", item["time"])
            print("Computer:", item["computer"])
            print("-" * 50)

        return events

    except ET.ParseError as error:
        print("XML parsing error:", error)
        return []

    except Exception as error:
        print("Unexpected error:", error)
        return []
