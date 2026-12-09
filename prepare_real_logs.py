
import json
from pathlib import Path
from collections import Counter

source = Path("data/honeypot_original.json")
output = Path("data/eve_real.json")

raw = source.read_text(encoding="utf-8-sig")

try:
    data = json.loads(raw)
    events = data if isinstance(data, list) else [data]
except json.JSONDecodeError:
    events = [
        json.loads(line)
        for line in raw.splitlines()
        if line.strip()
    ]

alerts = [
    event for event in events
    if isinstance(event, dict)
    and event.get("event_type") == "alert"
    and isinstance(event.get("alert"), dict)
]

if not alerts:
    raise ValueError("No valid alerts found")

with output.open("w", encoding="utf-8") as file:
    for alert in alerts:
        file.write(json.dumps(alert) + "\n")

print("Source:", source)
print("Output:", output)
print("Total original events:", len(events))
print("Total valid alerts:", len(alerts))

print("\nAlert signatures:")

signatures = Counter(
    event["alert"].get("signature", "Unknown")
    for event in alerts
)

for signature, count in signatures.most_common():
    print(f"{count:5} | {signature}")
