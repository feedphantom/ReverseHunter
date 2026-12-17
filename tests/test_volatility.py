import json
import unittest
from pathlib import Path

from reversehunter.bundle import sandbox_bundle
from reversehunter.sandbox import parse_sandbox_report
from reversehunter.volatility import parse_volatility_report

EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / \
    "volatility-report.json"


class VolatilityTest(unittest.TestCase):
    def test_example_normalizes_to_timeline(self):
        report = parse_volatility_report(EXAMPLE.read_bytes())
        self.assertEqual(report["source"], "Volatility")
        kinds = {event["kind"] for event in report["events"]}
        self.assertTrue({"process", "command", "network", "injection",
                         "service"} <= kinds)
        self.assertIn("192.0.2.42", report["iocs"]["ips"])
        self.assertIn("T1055", report["techniques"])
        self.assertIn("T1543.003", report["techniques"])
        self.assertFalse(report["executed_locally"])
        self.assertTrue(any("malfind" in sig["name"]
                            for sig in report["signatures"]))

    def test_sandbox_entry_point_detects_volatility(self):
        report = parse_sandbox_report(EXAMPLE.read_bytes())
        self.assertEqual(report["source"], "Volatility")

    def test_treegrid_children_are_flattened(self):
        raw = json.dumps({"windows.pstree": [
            {"PID": 1, "ImageFileName": "parent.exe", "__children": [
                {"PID": 2, "ImageFileName": "child.exe",
                 "__children": []}]}]})
        report = parse_volatility_report(raw)
        titles = [event["title"] for event in report["events"]]
        self.assertEqual(titles, ["parent.exe", "child.exe"])

    def test_bundle_carries_volatility_findings(self):
        report = parse_volatility_report(EXAMPLE.read_bytes())
        bundle = sandbox_bundle(report, "0" * 64)
        finding = bundle["findings"][0]
        self.assertIn("Volatility", finding["title"])
        self.assertEqual(finding["evidence"]["techniques"],
                         report["techniques"])

    def test_garbage_is_rejected(self):
        with self.assertRaises(ValueError):
            parse_volatility_report(b'{"nope": true}')


if __name__ == "__main__":
    unittest.main()
