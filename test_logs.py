
import json
import unittest
import tempfile
from pathlib import Path
from collections import Counter

from parser import load_alerts
from signature_mapper import resolve_signature

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"


class TestLogProcessing(unittest.TestCase):

    def test_original_dataset(self):
        alerts = load_alerts(DATA / "eve.json")
        self.assertEqual(len(alerts), 3)

    def test_simulated_dataset(self):
        alerts = load_alerts(DATA / "eve_simulated.json")
        self.assertEqual(len(alerts), 65)

    def test_real_dataset(self):
        alerts = load_alerts(DATA / "eve_real.json")
        self.assertEqual(len(alerts), 44)

    def test_event_distribution(self):
        with (DATA / "eve_simulated.json").open(
            encoding="utf-8"
        ) as file:
            events = [
                json.loads(line)
                for line in file
                if line.strip()
            ]

        self.assertEqual(len(events), 120)

        distribution = Counter(
            event["event_type"] for event in events
        )

        self.assertEqual(distribution["alert"], 65)
        self.assertEqual(distribution["flow"], 35)
        self.assertEqual(distribution["dns"], 20)

    def test_metadata_preserved(self):
        alerts = load_alerts(DATA / "eve_simulated.json")

        for alert in alerts:
            self.assertIsNotNone(alert["flow_id"])
            self.assertIsNotNone(alert["src_port"])
            self.assertIsNotNone(alert["signature_id"])

    def test_scanning_mapping(self):
        self.assertEqual(
            resolve_signature("ET SCAN Potential SSH Scan"),
            "DEMO Possible port scanning"
        )

    def test_ip_reputation_mapping(self):
        self.assertEqual(
            resolve_signature(
                "ET CINS Active Threat Intelligence "
                "Poor Reputation IP TCP group 1"
            ),
            "IP Reputation Alert"
        )

    def test_unknown_signature(self):
        signature = "Unknown IDS Alert"

        self.assertEqual(
            resolve_signature(signature),
            signature
        )

    def test_real_mapping_count(self):
        alerts = load_alerts(DATA / "eve_real.json")

        mapped = sum(
            resolve_signature(alert["signature"])
            != alert["signature"]
            for alert in alerts
        )

        self.assertEqual(mapped, 37)

    def test_empty_log(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "empty.json"
            path.write_text("", encoding="utf-8")

            self.assertEqual(load_alerts(path), [])

    def test_invalid_json(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "invalid.json"
            path.write_text("{invalid", encoding="utf-8")

            self.assertEqual(load_alerts(path), [])

    def test_non_alert_event(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "flow.json"

            path.write_text(
                json.dumps({"event_type": "flow"}),
                encoding="utf-8"
            )

            self.assertEqual(load_alerts(path), [])

    def test_missing_signature(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "missing.json"

            path.write_text(
                json.dumps({
                    "event_type": "alert",
                    "alert": {}
                }),
                encoding="utf-8"
            )

            self.assertEqual(load_alerts(path), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
