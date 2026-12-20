"""Opt-in indexing of an analysis in the shared Hunter search index.

ReverseHunter is stateless by design: an analysis that was only
downloaded (never sent to a case) used to be invisible to the suite
global search, and there was no way to make it findable without
creating a case delivery. This module adds the explicit opt-in the
analyst asked for: index *this* analysis, without sending it to a
case and without storing the sample.

Only what the hunter.bundle/v1 export already carries is indexed —
finding metadata, hashes, IoCs and already-extracted strings/config
candidates inside finding evidence. The sample bytes never enter
the bundle and are rejected here if a hand-built bundle tries to
smuggle them in under a sample-shaped key.

Indexed finding ids get the stable ``rh-index:`` prefix, distinct
from the ``rh-`` ids of case deliveries, so the two routes never
collide and the opt-in rows can be removed again from ReverseHunter
(``remove_indexed_analysis``). There is deliberately no automatic
prune: ReverseHunter keeps no local source to enumerate a keep-set
from, so HunterSuite refresh/prune reports this producer as skipped
for the opt-in namespace instead of guessing — removal is the
explicit action here, or clearing the producer in HunterSuite.
"""
from __future__ import annotations

import copy

NAMESPACE = "rh-index:"
_SAMPLE_KEYS = {"sample", "sample_bytes", "file_bytes", "raw_bytes",
                "sample_data", "file_data", "content_bytes"}


def _reject_sample_bytes(node, path: str = "bundle") -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if str(key).casefold() in _SAMPLE_KEYS and value:
                raise ValueError(
                    f"{path}.{key}: sample content must never be indexed")
            _reject_sample_bytes(value, f"{path}.{key}")
    elif isinstance(node, (list, tuple)):
        for index, value in enumerate(node):
            _reject_sample_bytes(value, f"{path}[{index}]")
    elif isinstance(node, (bytes, bytearray)):
        raise ValueError(f"{path}: raw bytes must never be indexed")


def indexed_bundle(bundle: dict) -> dict:
    """Copy of a ReverseHunter bundle with ``rh-index:`` finding ids."""
    if not isinstance(bundle, dict) \
            or bundle.get("producer") != "ReverseHunter":
        raise ValueError("Only ReverseHunter bundles can be indexed here")
    findings = bundle.get("findings")
    if not isinstance(findings, list) or not findings:
        raise ValueError("Bundle has no findings to index")
    _reject_sample_bytes(bundle)
    result = copy.deepcopy(bundle)
    for finding in result["findings"]:
        finding_id = str(finding.get("id") or "")
        if not finding_id:
            raise ValueError("Finding without id cannot be indexed")
        if not finding_id.startswith(NAMESPACE):
            finding["id"] = NAMESPACE + finding_id
        evidence = finding.get("evidence")
        if isinstance(evidence, dict):
            evidence["indexed_opt_in"] = True
            evidence["sample_stored"] = False
    return result


def index_analysis(bundle: dict) -> int:
    """Index this analysis (opt-in); returns findings indexed.

    No case delivery is queued and nothing is sent anywhere: the
    rows land only in the local shared search index.
    """
    from hunter_bridge import index_bundle

    return index_bundle(indexed_bundle(bundle))


def remove_indexed_analysis(bundle: dict) -> int:
    """Remove this analysis' opt-in rows; case deliveries untouched."""
    from hunter_bridge import remove_search_items

    ids = [finding["id"] for finding in indexed_bundle(bundle)["findings"]]
    return remove_search_items("ReverseHunter", ids=ids)
