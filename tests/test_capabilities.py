import unittest

from reversehunter.capabilities import deep_capabilities
from reversehunter.static import analyze_bytes
from reversehunter.synthetic import synthetic_pe


def report_with(imports=(), strings=(), **extra):
    report = {"imports": [{"library": "KERNEL32.dll", "function": f}
                          for f in imports],
              "strings": [{"offset": i, "text": t}
                          for i, t in enumerate(strings)],
              "sections": [], "obfuscation": {}, "disassembly": {}}
    report.update(extra)
    return report


class DeepCapabilitiesTest(unittest.TestCase):
    def test_synthetic_pe_matches_classic_injection(self):
        report = analyze_bytes(synthetic_pe(), "demo.exe")
        rules = {r["rule"]: r for r in report["deep_capabilities"]}
        self.assertIn("classic process injection", rules)
        self.assertEqual(rules["classic process injection"]["technique"],
                         "T1055")
        self.assertTrue(rules["classic process injection"]["evidence"])

    def test_partial_features_do_not_match_all_rule(self):
        report = report_with(imports=["VirtualAllocEx"])
        names = [r["rule"] for r in deep_capabilities(report)]
        self.assertNotIn("classic process injection", names)

    def test_run_key_persistence_needs_api_and_string(self):
        report = report_with(
            imports=["RegSetValueExW"],
            strings=[r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\X"])
        names = [r["rule"] for r in deep_capabilities(report)]
        self.assertIn("Run-key persistence", names)

    def test_unpacking_rule_uses_traits(self):
        report = report_with(
            imports=["VirtualProtect"],
            sections=[{"name": ".text", "executable": True, "writable": True,
                       "entropy": 5.0, "raw_size": 2048}])
        names = [r["rule"] for r in deep_capabilities(report)]
        self.assertIn("unpacking / deobfuscation surface", names)

    def test_no_features_no_rules(self):
        self.assertEqual(deep_capabilities(report_with()), [])


if __name__ == "__main__":
    unittest.main()
