"""Exercise the CLI against isolated CSV inputs and inspect its JSON reports."""

import csv
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path


SCRIPT = Path(__file__).resolve().with_name("main.py")
START = datetime(2026, 11, 13, 10)
IP = "192.0.2.1"


def failures(seconds, ip=IP):
    return [(second, ip, "FAILED") for second in seconds]


def analyze(events):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "logs").mkdir()
        with (root / "logs/auth_logs.csv").open("w", newline="", encoding="utf-8") as file:
            writer = csv.writer(file)
            writer.writerow(["timestamp", "username", "source_ip", "status"])
            for second, ip, status in events:
                writer.writerow([START + timedelta(seconds=second), "ana", ip, status])
        subprocess.run(
            [sys.executable, str(SCRIPT)], cwd=root, check=True, stdout=subprocess.PIPE
        )
        return json.loads((root / "reports/security_alerts.json").read_text(encoding="utf-8"))


class AnalyzerTests(unittest.TestCase):
    def test_two_bursts_on_one_ip(self):
        alerts = analyze(failures(range(5)) + failures(range(3600, 3605)))
        self.assertEqual(
            [(a["rule"], a["timestamp"]) for a in alerts],
            [("BRUTE_FORCE", "2026-11-13T10:00:04"), ("BRUTE_FORCE", "2026-11-13T11:00:04")],
        )

    def test_overlapping_windows_do_not_duplicate_alerts(self):
        self.assertEqual(len(analyze(failures(range(12)))), 1)

    def test_gap_of_exactly_five_minutes_continues_burst(self):
        self.assertEqual(len(analyze(failures(range(5)) + failures(range(304, 309)))), 1)

    def test_gap_over_five_minutes_starts_new_burst(self):
        self.assertEqual(len(analyze(failures(range(5)) + failures(range(305, 310)))), 2)

    def test_window_includes_exactly_five_minutes(self):
        self.assertEqual(len(analyze(failures([0, 60, 120, 180, 300]))), 1)

    def test_window_excludes_five_minutes_and_one_second(self):
        self.assertEqual(analyze(failures([0, 60, 120, 180, 301])), [])

    def test_window_slides_even_if_first_five_failures_are_too_far_apart(self):
        alerts = analyze(failures([0, 200, 250, 300, 301, 302]))
        self.assertEqual([a["timestamp"] for a in alerts], ["2026-11-13T10:05:02"])

    def test_input_order_does_not_change_detection(self):
        events = failures(range(5)) + failures(range(3600, 3605))
        self.assertEqual(analyze(reversed(events)), analyze(events))

    def test_ips_are_independent(self):
        alerts = analyze(failures(range(5)) + failures(range(5), "192.0.2.2"))
        self.assertCountEqual([a["source_ip"] for a in alerts], [IP, "192.0.2.2"])

    def test_normal_login(self):
        self.assertEqual(analyze(failures([0, 1]) + [(2, IP, "SUCCESS")]), [])

    def test_success_after_five_failures(self):
        alerts = analyze(failures(range(5)) + [(5, IP, "SUCCESS")])
        self.assertEqual(
            [a["rule"] for a in alerts], ["BRUTE_FORCE", "SUSPICIOUS_SUCCESSFUL_LOGIN"]
        )
        self.assertEqual(alerts[1]["username"], "ana")


if __name__ == "__main__":
    unittest.main()
