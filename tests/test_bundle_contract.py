"""Bundle contract tests (hunter.bundle/v1), synthetic and offline.

The bundle is the glue of the suite: every producer must emit bundles
that CaseHunter accepts on import and HunterSuite can index/queue.
CaseHunter enforces entity types (``ENTITY_TYPES`` in its storage),
severities and timezone-aware timestamps; a producer inventing a new
entity type breaks the import of the whole bundle, which is exactly the
class of bug these tests exist to catch before release.

This file is intentionally duplicated per repository (each repo's CI
only checks out itself). The true cross-repo run lives in
HunterSuite/contract/bundle_contract.py.
"""

import json
import os
import tempfile
import unittest
from datetime import datetime
from unittest.mock import patch

# Mirror of CaseHunter casehunter.storage.ENTITY_TYPES (the importer).
CASE_ENTITY_TYPES = {
    "domain",
    "ip",
    "organization",
    "actor",
    "threat-actor",
    "malware",
    "email",
    "username",
    "url",
    "hash",
    "hash_md5",
    "hash_sha1",
    "hash_sha256",
    "registry_key",
    "mutex",
    "keyword",
    "cve",
    "product",
    "technique",
    "other",
}
SEVERITIES = {"info", "low", "medium", "high", "critical"}
OBSERVED = "2026-12-18T09:00:00+00:00"


def assert_contract(case, bundle, producer):
    from hunter_common import load_bundle

    clean = load_bundle(json.dumps(bundle, ensure_ascii=False))
    case.assertEqual(clean["schema"], "hunter.bundle/v1")
    case.assertEqual(clean["producer"], producer)
    case.assertGreaterEqual(len(clean["findings"]), 1)
    ids = [finding["id"] for finding in clean["findings"]]
    case.assertEqual(len(ids), len(set(ids)), "finding ids must be unique")
    for finding in clean["findings"]:
        case.assertTrue(finding["title"].strip())
        case.assertIn(finding["severity"], SEVERITIES)
        case.assertTrue(all(isinstance(v, str) for v in finding["entity_values"]))
        if finding["observed_at"]:
            parsed = datetime.fromisoformat(finding["observed_at"].replace("Z", "+00:00"))
            case.assertIsNotNone(parsed.tzinfo, "observed_at needs a timezone")
        url = finding["source_url"]
        case.assertTrue(not url or url.startswith(("http://", "https://")))
    for entity in clean["entities"]:
        case.assertIn(
            entity["type"], CASE_ENTITY_TYPES, f"entity type {entity['type']!r} would be rejected by CaseHunter"
        )
        case.assertTrue(entity["value"].strip())
    return clean


def assert_bridge_roundtrip(case, bundle, search_term):
    """Index + queue through the local hunter_bridge copy (HunterSuite)."""
    import hunter_bridge as bridge

    with tempfile.TemporaryDirectory() as tmp:
        with patch.dict(os.environ, {"HUNTER_SUITE_DIR": tmp}):
            bridge.upsert_cases(
                [
                    {
                        "id": "contract-case",
                        "title": "Contract synthetic case",
                        "status": "open",
                        "priority": "medium",
                        "updated_at": OBSERVED,
                    }
                ]
            )
            delivery = bridge.queue_bundle(bundle, "contract-case")
            case.assertTrue(delivery)
            pending = bridge.pending_deliveries()
            case.assertEqual(len(pending), 1)
            case.assertEqual(pending[0]["bundle"]["producer"], bundle["producer"])
            hits = bridge.search_index(search_term)
            case.assertTrue(
                any(hit["producer"] == bundle["producer"] for hit in hits),
                f"search for {search_term!r} found no {bundle['producer']} hit",
            )


class ReverseHunterBundleContractTests(unittest.TestCase):
    def test_static_bundle_contract_and_bridge(self):
        from reversehunter.bundle import static_bundle

        sha256 = "6ef063c578295f35389c726da9ef474a6a3458d8903de6f8bd650a0eba8f7033"
        bundle = static_bundle(
            {
                "name": "demo-sample.bin",
                "format": "PE",
                "size": 1234,
                "entropy": 7.1,
                "sections": [],
                "imports": [],
                "strings": [],
                "notes": [],
                "capabilities": [],
                "deep_capabilities": [],
                "warnings": [],
                "hashes": {"sha256": sha256},
                "iocs": {
                    "domains": ["gateway.example.test"],
                    "ips": ["192.0.2.42"],
                    "urls": ["https://gateway.example.test/beacon"],
                    "emails": ["demo@example.test"],
                    "registry_keys": [],
                    "mutexes": ["Global\\DemoMutex"],
                },
            }
        )
        assert_contract(self, bundle, "ReverseHunter")
        assert_bridge_roundtrip(self, bundle, "gateway.example.test")


if __name__ == "__main__":
    unittest.main()
