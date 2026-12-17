import unittest

from reversehunter.obfuscation import obfuscation_report, packer_leads, xor_strings
from reversehunter.static import analyze_bytes
from reversehunter.synthetic import synthetic_pe


def xor_encode(text: bytes, key: int) -> bytes:
    return bytes(b ^ key for b in text)


class XorStringsTest(unittest.TestCase):
    def test_recovers_hidden_url_with_key_and_offset(self):
        hidden = xor_encode(b"https://gateway.example.test/beacon", 0x42)
        data = b"\x00" * 64 + hidden + b"\x00" * 32
        result = xor_strings(data)
        hits = [h for h in result["strings"] if "gateway.example.test" in h["text"]]
        self.assertTrue(hits)
        self.assertEqual(hits[0]["key"], 0x42)
        self.assertEqual(hits[0]["offset"], 64)

    def test_recovers_hidden_prose(self):
        hidden = xor_encode(b"the quick brown fox jumps over", 0x2A)
        result = xor_strings(b"\x90" * 16 + hidden + b"\x90" * 16)
        self.assertTrue(any("quick brown fox" in h["text"]
                            for h in result["strings"]))

    def test_plain_strings_are_not_reported_as_xor(self):
        result = xor_strings(b"https://gateway.example.test/beacon\x00" * 4,
                             {"https://gateway.example.test/beacon"})
        self.assertFalse(any(h["text"] == "https://gateway.example.test/beacon"
                             for h in result["strings"]))

    def test_random_bytes_do_not_flood(self):
        import os
        result = xor_strings(os.urandom(65536))
        self.assertLess(len(result["strings"]), 50)


class PackerLeadsTest(unittest.TestCase):
    def test_section_and_string_signatures(self):
        sections = [{"name": "UPX0"}, {"name": "UPX1"}]
        strings = [{"offset": 10, "text": "UPX!"}]
        leads = packer_leads(sections, strings, [])
        self.assertEqual([lead["name"] for lead in leads], ["UPX"])
        self.assertEqual(leads[0]["confidence"], "high")
        self.assertGreaterEqual(len(leads[0]["evidence"]), 2)

    def test_tiny_dynamic_import_table_is_low_confidence(self):
        imports = [{"library": "KERNEL32.dll", "function": "LoadLibraryA"},
                   {"library": "KERNEL32.dll", "function": "GetProcAddress"}]
        leads = packer_leads([], [], imports)
        self.assertEqual(leads[0]["confidence"], "low")

    def test_overlay_and_writable_executable_indicators(self):
        sections = [{"name": ".text", "raw_offset": 0, "raw_size": 100,
                     "virtual_size": 100, "entropy": 5.0,
                     "executable": True, "writable": True}]
        report = obfuscation_report(b"A" * 250, sections, [], [])
        self.assertEqual(report["overlay"], {"size": 150, "offset": 100})
        self.assertTrue(any("writable and executable" in i
                            for i in report["indicators"]))


class IntegrationTest(unittest.TestCase):
    def test_analyze_bytes_includes_obfuscation_and_xor_iocs(self):
        data = bytearray(synthetic_pe())
        hidden = xor_encode(b"https://hidden.example.test/x", 0x37)
        data += b"\x00" * 8 + hidden
        report = analyze_bytes(bytes(data), "demo.exe")
        self.assertIn("obfuscation", report)
        self.assertIn("hidden.example.test", report["iocs"]["domains"])
        self.assertFalse(report["executed"])


if __name__ == "__main__":
    unittest.main()
