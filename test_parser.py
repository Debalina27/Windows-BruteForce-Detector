from parser import parse_events

events = parse_events()

print("\nParser testing completed.")

if events:
    print("Parser is working successfully.")
else:
    print("No events returned. Check permissions or Security logs.")