"""Opt-in global-search indexing without a case (tanda 3 cobertura)."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter_common import make_bundle
from reversehunter.indexing import (
    NAMESPACE,
    index_analysis,
    indexed_bundle,
    remove_indexed_analysis,
)

SHA = "a" * 64


def bundle():
    return make_bundle("ReverseHunter", [{
        "id": "rh-fixture1", "title": "Static triage: fixture.exe",
        "summary": "Entropy 7.1; sample was not executed.",
        "source": "ReverseHunter static triage",
        "observed_at": "2026-12-20T10:00:00Z", "event_at": "",
        "severity": "info", "kind": "static_triage",
        "entity_values": [SHA, "fixture-c2.example.test"],
        "evidence": {"hashes": {"sha256": SHA}, "executed": False,
                     "constructed_strings": ["fixture-c2.example.test"]}}],
        entities=[{"type": "hash_sha256", "value": SHA,
                   "label": "Analysed file hash (not executed)"}])


class IndexingTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        env = patch.dict(os.environ,
                         {"HUNTER_SUITE_DIR": str(Path(directory.name))})
        env.start()
        self.addCleanup(env.stop)

    def test_prefix_and_original_untouched(self):
        original = bundle()
        result = indexed_bundle(original)
        self.assertEqual(result["findings"][0]["id"],
                         NAMESPACE + "rh-fixture1")
        self.assertEqual(original["findings"][0]["id"], "rh-fixture1")
        self.assertTrue(result["findings"][0]["evidence"]
                        ["indexed_opt_in"])
        self.assertFalse(result["findings"][0]["evidence"]
                         ["sample_stored"])

    def test_rejects_other_producers_and_sample_bytes(self):
        with self.assertRaises(ValueError):
            indexed_bundle(make_bundle("InfoHunter", []))
        poisoned = bundle()
        poisoned["findings"][0]["evidence"]["sample_bytes"] = "TVqQ..."
        with self.assertRaises(ValueError):
            indexed_bundle(poisoned)
        raw = bundle()
        raw["findings"][0]["evidence"]["blob"] = b"MZ"
        with self.assertRaises(ValueError):
            indexed_bundle(raw)

    def test_index_search_remove_without_case_delivery(self):
        from hunter_bridge import deliveries, index_bundle, search_index
        # A case-delivered row with the unprefixed id must survive.
        index_bundle(bundle())
        self.assertEqual(index_analysis(bundle()), 1)
        hits = search_index("fixture-c2.example.test", ["ReverseHunter"])
        self.assertEqual({hit["id"] for hit in hits},
                         {"rh-fixture1", NAMESPACE + "rh-fixture1"})
        self.assertEqual(deliveries(), [])
        self.assertEqual(remove_indexed_analysis(bundle()), 1)
        hits = search_index("fixture-c2.example.test", ["ReverseHunter"])
        self.assertEqual([hit["id"] for hit in hits], ["rh-fixture1"])


if __name__ == "__main__":
    unittest.main()
