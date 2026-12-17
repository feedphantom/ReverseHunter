import unittest
from pathlib import Path
from unittest import mock

from reversehunter import yara_scan
from reversehunter.bundle import static_bundle
from reversehunter.static import analyze_bytes
from reversehunter.synthetic import synthetic_pe
from reversehunter.yara_scan import scan_bytes, yara_available

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"

RULES = """
rule Synthetic_Demo_Lead : demo inert
{
    meta:
        description = "Synthetic demo strings"
        severity = 3
    strings:
        $mz = { 4D 5A }
        $gateway = "gateway.example.test" ascii
        $mutex = "Global\\\\ReverseHunterDemoMutex" ascii
    condition:
        $mz at 0 and $gateway and $mutex
}

rule Does_Not_Match
{
    strings:
        $absent = "string-that-is-not-in-the-demo"
    condition:
        $absent
}
"""


@unittest.skipUnless(yara_available(), "yara-python not installed")
class YaraScanTests(unittest.TestCase):
    def setUp(self):
        self.data = synthetic_pe()

    def test_match_reports_rule_tags_meta_and_offsets(self):
        result = scan_bytes(self.data, RULES)
        self.assertTrue(result["available"])
        self.assertFalse(result["executed"])
        self.assertEqual([m["rule"] for m in result["matches"]],
                         ["Synthetic_Demo_Lead"])
        match = result["matches"][0]
        self.assertEqual(match["tags"], ["demo", "inert"])
        self.assertEqual(match["meta"]["severity"], 3)
        by_id = {s["identifier"]: s for s in match["strings"]}
        gateway = by_id["$gateway"]["instances"][0]
        self.assertEqual(gateway["offset"],
                         self.data.index(b"gateway.example.test"))
        self.assertEqual(gateway["matched_length"],
                         len(b"gateway.example.test"))
        self.assertIn("gateway.example.test", gateway["preview"]["ascii"])
        self.assertIn("not a malware verdict", result["note"])

    def test_no_match_is_empty_not_clean(self):
        result = scan_bytes(b"plain inert bytes",
                            'rule R { strings: $a = "absent" condition: $a }')
        self.assertEqual(result["matches"], [])
        self.assertIn("does not prove", result["note"])

    def test_example_rule_matches_synthetic_demo(self):
        rules = (EXAMPLES / "demo.yar").read_text(encoding="utf-8")
        result = scan_bytes(self.data, rules)
        self.assertEqual([m["rule"] for m in result["matches"]],
                         ["ReverseHunter_Synthetic_Demo"])

    def test_compile_error_is_value_error(self):
        with self.assertRaises(ValueError):
            scan_bytes(self.data, "rule Broken { condition: }")

    def test_include_directive_rejected(self):
        with self.assertRaises(ValueError):
            scan_bytes(self.data, 'include "other.yar"\n' + RULES)

    def test_empty_and_oversized_rules_rejected(self):
        with self.assertRaises(ValueError):
            scan_bytes(self.data, "   ")
        with self.assertRaises(ValueError):
            scan_bytes(self.data, "x" * (yara_scan.MAX_RULE_BYTES + 1))

    def test_bundle_carries_yara_findings_with_provenance(self):
        report = analyze_bytes(self.data, "demo.exe")
        result = scan_bytes(self.data, RULES)
        bundle = static_bundle(report, yara_scan=result)
        findings = [f for f in bundle["findings"] if f["kind"] == "yara_match"]
        self.assertEqual(len(findings), 1)
        evidence = findings[0]["evidence"]
        self.assertEqual(evidence["rule"], "Synthetic_Demo_Lead")
        self.assertEqual(evidence["rules_sha256"], result["rules_sha256"])
        self.assertFalse(evidence["executed"])
        # A scan of different bytes must not leak into this bundle.
        other = scan_bytes(b"other inert bytes", RULES)
        bundle = static_bundle(report, yara_scan=other)
        self.assertFalse(
            [f for f in bundle["findings"] if f["kind"] == "yara_match"])


class YaraUnavailableTests(unittest.TestCase):
    def test_missing_engine_degrades_with_warning(self):
        with mock.patch.object(yara_scan, "_load_yara", return_value=None):
            result = scan_bytes(b"inert", RULES)
        self.assertFalse(result["available"])
        self.assertEqual(result["matches"], [])
        self.assertFalse(result["executed"])
        self.assertTrue(any("yara-python" in w for w in result["warnings"]))


if __name__ == "__main__":
    unittest.main()
