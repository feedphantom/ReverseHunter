import unittest

from reversehunter.apthunter import apthunter_url, valid_techniques


class ApthunterLinkTests(unittest.TestCase):
    def test_valid_techniques_filters_and_dedupes(self):
        self.assertEqual(
            valid_techniques(["t1055", "T1055", "T1547.001", "nope", "T12", ""]),
            ["T1055", "T1547.001"],
        )

    def test_url_carries_only_technique_ids(self):
        url = apthunter_url(["T1055", "T1547.001"], "http://127.0.0.1:8501/")
        self.assertEqual(
            url,
            "http://127.0.0.1:8501/?view=techniques&techniques=T1055%2CT1547.001",
        )

    def test_no_valid_technique_no_link(self):
        self.assertEqual(apthunter_url(["junk"], "http://x"), "")
        self.assertEqual(apthunter_url([], "http://x"), "")


if __name__ == "__main__":
    unittest.main()
