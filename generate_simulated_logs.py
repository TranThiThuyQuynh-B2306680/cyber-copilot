
import json
import random
from collections import Counter
from pathlib import Path
from datetime import datetime, timedelta, timezone

ROOT = Path(__file__).resolve().parent
OUTPUT = ROOT / "data" / "eve_simulated.json"

rng = random.Random(42)
events = []

START = datetime(
    2026, 12, 9, 8, 0, 0,
    tzinfo=timezone(timedelta(hours=7))
)


def create_event(
    seconds, src, dst, port, proto,
    event_type="alert", app_proto=None
):
    event = {
        "timestamp": (
            START + timedelta(seconds=seconds)
        ).isoformat(timespec="microseconds"),
        "flow_id": 100000 + len(events),
        "event_type": event_type,
        "src_ip": src,
        "src_port": rng.randint(49152, 65535),
        "dest_ip": dst,
        "dest_port": port,
        "proto": proto
    }

    if app_proto:
        event["app_proto"] = app_proto

    return event


def add_alert(event, sid, signature, category, severity):
    event["alert"] = {
        "action": "allowed",
        "gid": 1,
        "signature_id": sid,
        "rev": 1,
        "signature": signature,
        "category": category,
        "severity": severity
    }

    events.append(event)


# Scenario 1: Port scanning
ports = [21, 22, 25, 53, 80, 110, 143, 443, 445, 3306]

for i in range(20):
    event = create_event(
        i * 2,
        "192.0.2.10",
        "198.51.100.10",
        ports[i % len(ports)],
        "TCP"
    )

    add_alert(
        event, 1000001,
        "DEMO Possible port scanning",
        "Attempted Information Leak", 2
    )


# Scenario 2: SSH brute force alerts
for i in range(20):
    event = create_event(
        600 + i * 4,
        "192.0.2.30",
        "198.51.100.22",
        22, "TCP",
        app_proto="ssh"
    )

    add_alert(
        event, 1000002,
        "DEMO Possible SSH brute force",
        "Attempted Administrator Privilege Gain", 2
    )


# Scenario 3: Suspicious DNS
for i in range(20):
    event = create_event(
        1200 + i * 5,
        "192.0.2.20",
        "198.51.100.53",
        53, "UDP",
        app_proto="dns"
    )

    add_alert(
        event, 1000003,
        "DEMO Suspicious DNS query",
        "Potentially Bad Traffic", 2
    )

    # Related synthetic DNS record
    dns_event = {
        key: value
        for key, value in event.items()
        if key != "alert"
    }

    dns_event["event_type"] = "dns"

    dns_event["dns"] = {
        "type": "query",
        "id": i + 1,
        "rrname": f"sample-{i:03d}.test",
        "rrtype": "A"
    }

    events.append(dns_event)


# Scenario 4: Unknown alert
for i in range(5):
    event = create_event(
        1800 + i * 10,
        "192.0.2.40",
        "198.51.100.80",
        80, "TCP",
        app_proto="http"
    )

    add_alert(
        event, 1000004,
        "DEMO Suspicious HTTP activity",
        "Potentially Bad Traffic", 3
    )


# Scenario 5: Normal network flows
services = [
    (80, "TCP", "http"),
    (443, "TCP", "tls"),
    (53, "UDP", "dns"),
    (22, "TCP", "ssh")
]

for i in range(35):
    port, proto, app = rng.choice(services)

    event = create_event(
        rng.randint(0, 3600),
        f"192.0.2.{rng.randint(100, 150)}",
        "198.51.100.100",
        port, proto,
        event_type="flow",
        app_proto=app
    )

    event["flow"] = {
        "pkts_toserver": rng.randint(5, 30),
        "pkts_toclient": rng.randint(5, 30),
        "bytes_toserver": rng.randint(500, 3000),
        "bytes_toclient": rng.randint(1000, 10000),
        "state": "closed"
    }

    events.append(event)


events.sort(key=lambda event: event["timestamp"])

OUTPUT.parent.mkdir(parents=True, exist_ok=True)

with OUTPUT.open("w", encoding="utf-8") as file:
    for event in events:
        file.write(json.dumps(event) + "\n")


print("Created:", OUTPUT)
print("Total events:", len(events))

print("\nEvent distribution:")

for name, count in Counter(
    event["event_type"] for event in events
).items():
    print(f"{name}: {count}")

print("\nAlert distribution:")

for name, count in Counter(
    event["alert"]["signature"]
    for event in events
    if event["event_type"] == "alert"
).items():
    print(f"{name}: {count}")
