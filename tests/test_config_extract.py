import base64
import unittest

from reversehunter.bundle import static_bundle
from reversehunter.config_extract import defang, extract_embedded_config
from reversehunter.static import analyze_bytes
from reversehunter.synthetic import synthetic_pe


def _item(text, offset=0, encoding="ascii"):
    return {"text": text, "offset": offset, "encoding": encoding}


class EmbeddedConfigTest(unittest.TestCase):
    def test_c2_url_host_port_and_config_pairs_with_evidence(self):
        result = extract_embedded_config([
            _item("https://gateway.example.test/beacon?id=demo", 16),
            _item("fallback gateway.example.test:8443 retry", 64),
            _item("campaign=demo-2026 sleep=60 mutex=Global\\Demo", 96),
            _item("Mozilla/5.0 (Windows NT 10.0; Win64; x64)", 128),
        ])
        kinds = {(c["kind"], c["value"]) for c in result["candidates"]}
        self.assertIn(("c2_url",
                       "https://gateway.example.test/beacon?id=demo"), kinds)
        self.assertIn(("host_port", "gateway.example.test:8443"), kinds)
        self.assertIn(("config:campaign", "demo-2026"), kinds)
        self.assertIn(("config:sleep", "60"), kinds)
        self.assertTrue(any(kind == "user_agent" for kind, _ in kinds))
        c2 = next(c for c in result["candidates"] if c["kind"] == "c2_url")
        self.assertEqual(c2["offset"], 16)
        self.assertEqual(c2["source"], "plain")
        self.assertEqual(c2["verification"], "unverified")
        self.assertIn("hxxps://gateway[.]example[.]test", c2["defanged"])
        self.assertIn("not prove runtime use", result["note"])

    def test_base64_and_hex_blobs_decoded_locally(self):
        url = "https://gateway.example.test/checkin"
        result = extract_embedded_config([
            _item(base64.b64encode(url.encode()).decode(), 8),
            _item(url.encode().hex(), 40),
            _item(base64.b64encode(b"just some plain prose here").decode(), 80),
        ])
        values = {(c["kind"], c["value"]) for c in result["candidates"]}
        self.assertIn(("c2_url", url), values)
        sources = {c["source"] for c in result["candidates"]}
        self.assertIn("base64-decoded", sources)
        self.assertIn("hex-decoded", sources)
        # Prose without an indicator shape is not kept as a candidate.
        self.assertFalse(any("prose" in c["value"]
                             for c in result["candidates"]))

    def test_detected_xor_key_applied_to_blob(self):
        url = b"https://gateway.example.test/xor-beacon"
        key = 0x42
        blob = base64.b64encode(bytes(b ^ key for b in url)).decode()
        xor_strings = [{"text": "hidden demo string", "offset": 4,
                        "key": key, "encoding": "xor-single-byte"}]
        result = extract_embedded_config([_item(blob, 32)], xor_strings)
        self.assertEqual(result["detected_xor_keys"], [key])
        hit = next(c for c in result["candidates"]
                   if c["value"] == url.decode())
        self.assertEqual(hit["source"], "base64+xor-decoded")
        self.assertEqual(hit["xor_key"], key)
        # Without a detected key the same blob yields nothing.
        plain = extract_embedded_config([_item(blob, 32)])
        self.assertFalse(any(url.decode() == c["value"]
                             for c in plain["candidates"]))

    def test_xor_string_evidence_carries_key(self):
        result = extract_embedded_config(
            [_item("https://gateway.example.test/hidden", 12,
                   "xor-single-byte")],
            [{"text": "https://gateway.example.test/hidden", "offset": 12,
              "key": 0x2A, "encoding": "xor-single-byte"}])
        hit = result["candidates"][0]
        self.assertEqual(hit["source"], "xor")
        self.assertEqual(hit["xor_key"], 0x2A)

    def test_synthetic_demo_report_and_bundle(self):
        report = analyze_bytes(synthetic_pe(), "demo.exe")
        embedded = report["embedded_config"]
        self.assertTrue(any(
            c["kind"] == "c2_url"
            and c["value"] == "https://gateway.example.test/beacon"
            for c in embedded["candidates"]))
        self.assertFalse(report["executed"])
        bundle = static_bundle(report)
        finding = next(f for f in bundle["findings"]
                       if f["kind"] == "embedded_config")
        self.assertEqual(finding["evidence"]["verification"], "unverified")
        self.assertFalse(finding["evidence"]["executed"])
        self.assertTrue(finding["evidence"]["candidates"])
        self.assertTrue(any(e["type"] == "url" for e in bundle["entities"]))

    def test_defang(self):
        self.assertEqual(defang("http://a.example.test/x"),
                         "hxxp://a[.]example[.]test/x")


if __name__ == "__main__":
    unittest.main()
