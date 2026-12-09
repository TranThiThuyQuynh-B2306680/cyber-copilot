
import json
import random
from pathlib import Path
from datetime import datetime, timedelta, timezone

random.seed(42)

output = Path("data/eve_simulated.json")
output.parent.mkdir(parents=True, exist_ok=True)

scenarios = [
    ("DEMO Possible port scanning",
     "Attempted Information Leak", 2, "TCP", 443, 20),

    ("DEMO Possible SSH brute force",
     "Attempted Administrator Privilege Gain", 2, "TCP", 22, 20),

    ("DEMO Suspicious DNS query",
     "Potentially Bad Traffic", 2, "UDP", 53, 20),

    ("DEMO Suspicious HTTP activity",
     "Potentially Bad Traffic", 3, "TCP", 80, 5)
]

events = []
start = datetime(
    2026, 12, 9, 8, 0, 0,
    tzinfo=timezone(timedelta(hours=7))
)

for sid, scenario in enumerate(scenarios, 1000001):
    signature, category, severity, proto, port, count = scenario

    for i in range(count):
        events.append({
            "timestamp": (
                start + timedelta(seconds=random.randint(0, 7200))
            ).isoformat(),
            "flow_id": random.randint(100000, 999999),
            "event_type": "alert",
            "src_ip": f"192.0.2.{random.randint(1, 50)}",
            "src_port": random.randint(1024, 65535),
            "dest_ip": "198.51.100.10",
            "dest_port": port,
            "proto": proto,
            "alert": {
                "action": "allowed",
                "gid": 1,
                "signature_id": sid,
                "rev": 1,
                "signature": signature,
                "category": category,
                "severity": severity
            }
        })

for i in range(35):
    events.append({
        "timestamp": (
            start + timedelta(seconds=random.randint(0, 7200))
        ).isoformat(),
        "flow_id": random.randint(100000, 999999),
        "event_type": "flow",
        "src_ip": f"192.0.2.{random.randint(1, 50)}",
        "src_port": random.randint(1024, 65535),
        "dest_ip": "198.51.100.20",
        "dest_port": 443,
        "proto": "TCP",
        "flow": {
            "pkts_toserver": 10,
            "pkts_toclient": 12,
            "bytes_toserver": 1500,
            "bytes_toclient": 4500,
            "state": "closed"
        }
    })

events.sort(key=lambda event: event["timestamp"])

with output.open("w", encoding="utf-8") as file:
    for event in events:
        file.write(json.dumps(event) + "\n")

print(f"Created: {output}")
print(f"Total events: {len(events)}")
print(f"Total alerts: {sum(e['event_type'] == 'alert' for e in events)}")
