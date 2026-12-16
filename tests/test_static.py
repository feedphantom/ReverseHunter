import unittest

from reversehunter.static import analyze_bytes, entropy, extract_iocs, extract_strings
from reversehunter.synthetic import synthetic_elf, synthetic_pe


class StaticTests(unittest.TestCase):
    def test_synthetic_pe(self):
        report = analyze_bytes(synthetic_pe(), "demo.exe")
        self.assertEqual(report["format"], "PE")
        self.assertFalse(report["executed"])
        names = {s["name"] for s in report["sections"]}
        self.assertEqual(names, {".text", ".rdata"})
        funcs = {i["function"] for i in report["imports"]}
        self.assertIn("VirtualAllocEx", funcs)
        self.assertIn("CreateRemoteThread", funcs)
        techniques = {c["technique"] for c in report["capabilities"]}
        self.assertIn("T1055", techniques)
        self.assertIn("gateway.example.test", report["iocs"]["domains"])
        self.assertIn("192.0.2.42", report["iocs"]["ips"])
        self.assertTrue(any("CurrentVersion\\Run" in k
                            for k in report["iocs"]["registry_keys"]))
        self.assertEqual(len(report["hashes"]["sha256"]), 64)

    def test_synthetic_elf(self):
        report = analyze_bytes(synthetic_elf(), "demo.elf")
        self.assertEqual(report["format"], "ELF")
        names = {s["name"] for s in report["sections"]}
        self.assertIn(".dynsym", names)
        funcs = {i["function"] for i in report["imports"]}
        self.assertEqual(funcs, {"socket", "connect", "ptrace"})
        techniques = {c["technique"] for c in report["capabilities"]}
        self.assertIn("T1095", techniques)

    def test_unknown_and_limits(self):
        report = analyze_bytes(b"hello gateway.example.test world", "note.txt")
        self.assertEqual(report["format"], "unknown")
        with self.assertRaises(ValueError):
            analyze_bytes(b"")
        with self.assertRaises(ValueError):
            analyze_bytes(b"\x00" * (32 * 1024 * 1024 + 1))

    def test_truncated_pe_does_not_crash(self):
        report = analyze_bytes(b"MZ" + b"\x00" * 10, "broken.exe")
        self.assertEqual(report["format"], "PE")
        self.assertTrue(report["warnings"])

    def test_entropy_and_strings(self):
        self.assertEqual(entropy(b""), 0.0)
        self.assertAlmostEqual(entropy(b"\x00\xff" * 50), 1.0, places=6)
        strings = extract_strings(b"abcd\x00\x00" + "wide.example.test".encode("utf-16-le"))
        texts = {s["text"] for s in strings}
        self.assertIn("abcd", texts)
        self.assertIn("wide.example.test", texts)

    def test_ioc_boundaries(self):
        iocs = extract_iocs([{"text": "visit https://sub.gateway.example.test/x and 999.1.1.1"}])
        self.assertIn("sub.gateway.example.test", iocs["domains"])
        self.assertNotIn("999.1.1.1", iocs["ips"])


if __name__ == "__main__":
    unittest.main()
