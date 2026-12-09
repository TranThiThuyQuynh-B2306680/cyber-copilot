import json
from pathlib import Path


def load_alerts(path):
    alerts = []

    with Path(path).open(encoding="utf-8") as log_file:
        for line_number, line in enumerate(log_file, start=1):
            if not line.strip():
                continue

            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                print(f"Skipping invalid JSON at line {line_number}")
                continue

            if not isinstance(event, dict) or event.get("event_type") != "alert":
                continue

            alert = event.get("alert")
            if not isinstance(alert, dict) or not alert.get("signature"):
                print(f"Skipping incomplete alert at line {line_number}")
                continue

            alerts.append({
                "timestamp": event.get("timestamp"),
                "src_ip": event.get("src_ip"),
                "dest_ip": event.get("dest_ip"),
                "dest_port": event.get("dest_port"),
                "protocol": event.get("proto"),
                "signature": alert["signature"],
                "category": alert.get("category"),
                "severity": alert.get("severity"),
            })

    return alerts


if __name__ == "__main__":
    alerts = load_alerts("data/eve.json")
    print(f"Total alerts: {len(alerts)}")
    for alert in alerts:
        print(alert["signature"])