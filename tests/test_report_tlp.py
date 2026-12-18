"""Synthetic, offline tests for the triage report and TLP exports."""
import base64
import json
import re
import unittest
import zlib

from hunter_common import load_bundle
from reversehunter.bundle import static_bundle
from reversehunter.report import export_html, export_pdf
from reversehunter.static import analyze_bytes
from reversehunter.synthetic import synthetic_pe
from reversehunter.tlp import normalize_tlp
from reversehunter.yara import yara_rule


def pdf_text(data: bytes) -> str:
    chunks = [data.decode("latin-1", "ignore")]
    for match in re.finditer(rb"stream\r?\n(.*?)endstream", data, re.S):
        raw = match.group(1).strip()
        for candidate in (raw, None):
            try:
                if candidate is None:
                    candidate = base64.a85decode(raw, adobe=True)
                chunks.append(zlib.decompress(candidate)
                              .decode("latin-1", "ignore"))
                break
            except (zlib.error, ValueError):
                continue
    text = "\n".join(chunks)
    text = re.sub(r"\)\s*-?\d+(?:\.\d+)?\s*\(", "", text)
    return text.replace("\\(", "(").replace("\\)", ")")


class ReportTlpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = analyze_bytes(synthetic_pe(), "synthetic.exe")

    def test_pdf_spanish_tlp_capabilities_iocs(self):
        pdf = export_pdf(self.report, language="es", tlp="TLP:AMBER",
                         generated_at="2026-12-18T09:00:00+00:00")
        self.assertTrue(pdf.startswith(b"%PDF-"))
        text = pdf_text(pdf)
        for needle in ("TLP:AMBER", "Resumen ejecutivo", "Sin verificar",
                       "T1055", "gateway.example.test", "192.0.2.42",
                       self.report["hashes"]["sha256"], "Limitaciones"):
            self.assertIn(needle, text)
        self.assertIn(b"Keywords (TLP:AMBER", pdf)

    def test_html_english_tlp(self):
        html = export_html(self.report, language="en",
                           tlp="TLP:RED").decode("utf-8")
        self.assertIn('content="TLP:RED"', html)
        self.assertIn("Unverified", html)
        self.assertIn("T1055", html)

    def test_bundle_and_yara_carry_tlp(self):
        bundle = static_bundle(self.report, tlp="TLP:GREEN")
        self.assertEqual(bundle["tlp"], "TLP:GREEN")
        self.assertEqual(load_bundle(json.dumps(bundle))["tlp"],
                         "TLP:GREEN")
        self.assertIn('classification = "TLP:GREEN"',
                      yara_rule(self.report, tlp="TLP:GREEN"))

    def test_normalize_tlp_rejects_unknown(self):
        with self.assertRaises(ValueError):
            normalize_tlp("TLP:PURPLE")


if __name__ == "__main__":
    unittest.main()
