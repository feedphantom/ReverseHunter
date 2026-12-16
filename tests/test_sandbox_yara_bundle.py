import json
import unittest
from pathlib import Path

from hunter_common import load_bundle
from reversehunter.bundle import sandbox_bundle, static_bundle
from reversehunter.sandbox import parse_sandbox_report
from reversehunter.static import analyze_bytes
from reversehunter.synthetic import synthetic_pe
from reversehunter.yara import yara_rule

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


class SandboxTests(unittest.TestCase):
    def _load(self, name):
        return parse_sandbox_report((EXAMPLES / name).read_bytes())

    def test_cape(self):
        report = self._load("cape-report.json")
        self.assertEqual(report["source"], "CAPE")
        self.assertIn("T1547.001", report["techniques"])
        self.assertIn("gateway.example.test", report["iocs"]["domains"])
        self.assertFalse(report["executed_locally"])

    def test_anyrun(self):
        report = self._load("anyrun-report.json")
        self.assertEqual(report["source"], "ANY.RUN")
        self.assertTrue(any(e["kind"] == "process" for e in report["events"]))

    def test_hybrid(self):
        report = self._load("hybrid-report.json")
        self.assertEqual(report["source"], "Hybrid Analysis")
        self.assertIn("T1547.001", report["techniques"])

    def test_virustotal(self):
        report = self._load("virustotal-behaviour.json")
        self.assertEqual(report["source"], "VirusTotal Behaviour")
        kinds = {e["kind"] for e in report["events"]}
        self.assertTrue({"process", "dns", "registry"} <= kinds)

    def test_invalid_report(self):
        with self.assertRaises(ValueError):
            parse_sandbox_report(b"not json")
        with self.assertRaises(ValueError):
            parse_sandbox_report(b"[1,2]")


class YaraBundleTests(unittest.TestCase):
    def setUp(self):
        self.report = analyze_bytes(synthetic_pe(), "demo.exe")

    def test_yara_draft(self):
        rule = yara_rule(self.report)
        self.assertIn("rule ReverseHunter_", rule)
        self.assertIn("experimental", rule)
        self.assertIn("$mz at 0", rule)
        self.assertIn("gateway.example.test", rule)
        # Deterministic for the same report.
        self.assertEqual(rule, yara_rule(self.report))

    def test_static_bundle_validates(self):
        bundle = static_bundle(self.report)
        loaded = load_bundle(json.dumps(bundle))
        self.assertEqual(loaded["producer"], "ReverseHunter")
        self.assertTrue(any(f["kind"] == "capability" for f in loaded["findings"]))
        self.assertTrue(any(e["type"] == "hash_sha256" for e in loaded["entities"]))

    def test_sandbox_bundle_validates(self):
        report = parse_sandbox_report((EXAMPLES / "cape-report.json").read_bytes())
        bundle = sandbox_bundle(report, self.report["hashes"]["sha256"])
        loaded = load_bundle(json.dumps(bundle))
        self.assertEqual(loaded["findings"][0]["kind"], "sandbox_report")
        self.assertFalse(loaded["findings"][0]["evidence"]["executed_locally"])


if __name__ == "__main__":
    unittest.main()
