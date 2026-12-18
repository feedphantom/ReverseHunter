import unittest

from reversehunter.similarity import compare_bytes, imphash
from reversehunter.static import analyze_bytes
from reversehunter.synthetic import synthetic_elf, synthetic_pe


class SimilarityTest(unittest.TestCase):
    def test_identical_sample_scores_100(self):
        data = synthetic_pe()
        report = analyze_bytes(data, "demo.exe")
        result = compare_bytes(data, report, data, report)
        self.assertEqual(result["score"], 100)
        self.assertEqual(result["band"], "identical")
        self.assertTrue(result["imphash_match"])

    def test_small_variant_scores_high(self):
        data = bytearray(synthetic_pe())
        variant = bytearray(data)
        variant[0x210:0x218] = b"VARIANT!"
        result = compare_bytes(bytes(data), analyze_bytes(bytes(data), "a.exe"),
                               bytes(variant),
                               analyze_bytes(bytes(variant), "b.exe"))
        self.assertGreaterEqual(result["score"], 80)
        self.assertTrue(result["shared_imports"])

    def test_pe_vs_elf_scores_lower_than_variant(self):
        pe, elf = synthetic_pe(), synthetic_elf()
        cross = compare_bytes(pe, analyze_bytes(pe, "a.exe"),
                              elf, analyze_bytes(elf, "b.elf"))
        self.assertLess(cross["score"], 80)
        self.assertIn("not family", cross["note"])

    def test_diff_and_contributions_break_down_the_score(self):
        data = synthetic_pe()
        variant = bytearray(data)
        variant[0x210:0x218] = b"VARIANT!"
        result = compare_bytes(data, analyze_bytes(data, "a.exe"),
                               bytes(variant),
                               analyze_bytes(bytes(variant), "b.exe"))
        # Contributions are the points behind the score.
        self.assertAlmostEqual(sum(result["contributions"].values()),
                               result["score"], delta=1.0)
        for facet in ("imports", "strings", "techniques", "capabilities",
                      "sections"):
            facet_diff = result["diff"][facet]
            counts = facet_diff["counts"]
            self.assertEqual(counts["a"],
                             counts["shared"] + len(facet_diff["only_a"])
                             if counts["a"] <= 50 else counts["a"])
            self.assertFalse(set(facet_diff["only_a"])
                             & set(facet_diff["only_b"]))
        self.assertEqual(result["samples"]["a"]["name"], "a.exe")
        self.assertEqual(result["samples"]["b"]["name"], "b.exe")

    def test_diff_shows_what_only_one_side_has(self):
        pe, elf = synthetic_pe(), synthetic_elf()
        result = compare_bytes(pe, analyze_bytes(pe, "a.exe"),
                               elf, analyze_bytes(elf, "b.elf"))
        imports = result["diff"]["imports"]
        self.assertTrue(imports["only_a"] or imports["only_b"])
        self.assertEqual(imports["counts"]["shared"],
                         len(result["shared_imports"])
                         if imports["counts"]["shared"] <= 50
                         else imports["counts"]["shared"])

    def test_imphash_ignores_dll_extension_and_case(self):
        a = [{"library": "KERNEL32.dll", "function": "Sleep"}]
        b = [{"library": "kernel32", "function": "sleep"}]
        self.assertEqual(imphash(a), imphash(b))


if __name__ == "__main__":
    unittest.main()
