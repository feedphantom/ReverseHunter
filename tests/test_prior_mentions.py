"""«Ya visto en la suite» panel tests: synthetic local index, no network.

The sample is never executed or stored: fixtures are hashes/hosts only.
"""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter_bridge import index_bundle
from hunter_common import make_bundle
from reversehunter.bundle import static_bundle
from reversehunter.prior_mentions import (
    MAX_ENTITIES,
    collect_prior_mentions,
    report_entities,
    report_exclude,
)

SHA256 = "c" * 64
SHA1 = "d" * 40
MD5 = "e" * 32
REPORT = {
    "name": "fixture.exe", "format": "PE", "size": 1234, "entropy": 7.1,
    "hashes": {"sha256": SHA256, "sha1": SHA1, "md5": MD5},
    "sections": [], "imports": [], "strings": [], "notes": [],
    "warnings": [], "capabilities": [],
    "iocs": {"domains": ["ioc.example.net"], "ips": ["192.0.2.20"],
             "urls": [], "emails": [], "registry_keys": [], "mutexes": []},
    "embedded_config": {"candidates": [
        {"kind": "c2_url", "value": "https://c2.example.com/beacon?id=1"},
        {"kind": "host_port", "value": "198.51.100.7:8443"},
        {"kind": "webhook", "value": "https://discord.com/api/webhooks/1/x"},
        {"kind": "config:interval", "value": "60"},
    ]},
}


def seed(producer, finding_id, title, summary="", entity_values=(),
         case_id="", case_label=""):
    bundle = make_bundle(producer, [{
        "id": finding_id, "title": title, "summary": summary,
        "source": "Fixture", "entity_values": list(entity_values),
        "observed_at": "2026-12-01T00:00:00Z",
    }])
    index_bundle(bundle, case_id=case_id, case_label=case_label)


class PriorMentionsTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="rh-xref-")
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        env = patch.dict(os.environ, {"HUNTER_SUITE_DIR": directory.name})
        env.start()
        self.addCleanup(env.stop)

    def test_report_entities_hashes_config_hosts_no_webhook(self):
        self.assertEqual(report_entities(REPORT), [
            SHA256, SHA1, MD5, "c2.example.com", "198.51.100.7",
            "ioc.example.net", "192.0.2.20"])

    def test_entity_match_vs_text_mention_and_own_rows_excluded(self):
        own = static_bundle(REPORT)
        index_bundle(own)  # as if delivered/indexed from this analysis
        from reversehunter.indexing import indexed_bundle
        index_bundle(indexed_bundle(own))
        seed("CaseHunter", "c1", "Previous case",
             entity_values=[SHA256], case_id="case-1",
             case_label="Caso fixture")
        seed("WatchHunter", "w1", "Advisory",
             summary="Report mentions c2.example.com as C2")
        seed("DetectionHunter", "d1", "IoC match",
             entity_values=["198.51.100.7"])
        collected = dict(collect_prior_mentions(
            report_entities(REPORT), exclude=report_exclude(REPORT)))
        self.assertEqual(
            [(row["producer"], row["match"], row["case_label"])
             for row in collected[SHA256]],
            [("CaseHunter", "entity", "Caso fixture")])
        self.assertEqual(collected["c2.example.com"][0]["match"], "mention")
        self.assertEqual(collected["198.51.100.7"][0]["match"], "entity")
        self.assertEqual(collected[MD5], [])

    def test_entities_capped(self):
        many = [f"host{i}.example.com" for i in range(MAX_ENTITIES + 5)]
        self.assertEqual(len(collect_prior_mentions(many)), MAX_ENTITIES)

    def test_absent_index_is_empty_and_not_created(self):
        missing = self.directory / "not-created"
        with patch.dict(os.environ, {"HUNTER_SUITE_DIR": str(missing)}):
            collected = collect_prior_mentions(report_entities(REPORT))
        self.assertTrue(all(mentions == [] for _e, mentions in collected))
        self.assertFalse(missing.exists())


if __name__ == "__main__":
    unittest.main()
