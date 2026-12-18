"""Sample similarity for grouping variants, without attribution.

Combines an imphash-style import hash, import/string/technique set overlap,
section shape, size ratio, chunk hashes and byte 4-gram shingles into a
weighted 0-100 score with a per-signal breakdown. Similarity groups files
for review; it does not identify a family, an author or a verdict, and
rebuilt/packed variants of the same code can score low.
"""
from __future__ import annotations

import hashlib
import re

CHUNKS = 64
MAX_SHINGLES = 20000
_INTERESTING = re.compile(
    r"https?://|\.(?:dll|exe|ps1|bat|sys)\b|powershell|CurrentVersion|"
    r"Software\\|Global\\|kernel32|user32|gateway|mutex", re.I)

WEIGHTS = {"imports": 25, "strings": 25, "shingles": 20, "chunks": 10,
           "sections": 10, "techniques": 5, "size": 5}


def imphash(imports: list[dict]) -> str:
    """Mandiant-style imphash: md5 of 'dll.function' list, order preserved."""
    parts = []
    for imp in imports:
        library = (imp.get("library") or "").lower()
        for ext in (".dll", ".ocx", ".sys"):
            if library.endswith(ext):
                library = library[:-len(ext)]
        parts.append(f"{library}.{imp['function'].lower()}"
                     if library else imp["function"].lower())
    return hashlib.md5(",".join(parts).encode()).hexdigest()


def _shingles(data: bytes) -> set[int]:
    if len(data) < 4:
        return set()
    step = max(1, (len(data) - 3) // MAX_SHINGLES)
    return {int.from_bytes(data[i:i + 4], "little")
            for i in range(0, len(data) - 3, step)}


def _chunk_hashes(data: bytes) -> list[str]:
    if not data:
        return []
    size = max(1, (len(data) + CHUNKS - 1) // CHUNKS)
    return [hashlib.sha256(data[i:i + size]).hexdigest()[:16]
            for i in range(0, len(data), size)]


def fingerprint(data: bytes, report: dict) -> dict:
    """Similarity fingerprint from raw bytes plus the static report."""
    strings = {item["text"].lower() for item in report.get("strings", [])
               if len(item["text"]) >= 6}
    interesting = {text for text in strings if _INTERESTING.search(text)}
    return {
        "name": report.get("name", "sample"), "size": len(data),
        "sha256": report.get("hashes", {}).get("sha256", ""),
        "format": report.get("format", "unknown"),
        "imphash": imphash(report.get("imports", [])),
        "imports": {f"{(i.get('library') or '').lower()}!"
                    f"{i['function'].lower()}"
                    for i in report.get("imports", [])},
        "strings": interesting or strings,
        "sections": {(s.get("name") or "", round(s.get("entropy", 0)))
                     for s in report.get("sections", [])},
        "techniques": {c["technique"] for c in report.get("capabilities", [])}
        | {r["technique"] for r in report.get("deep_capabilities", [])},
        "capabilities": {c.get("capability", "") for c in
                         report.get("capabilities", []) if c.get("capability")}
        | {r.get("rule", "") for r in report.get("deep_capabilities", [])
           if r.get("rule")},
        "section_names": {(s.get("name") or "") for s in
                          report.get("sections", [])},
        "shingles": _shingles(data), "chunks": _chunk_hashes(data),
    }


def _jaccard(a: set, b: set) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def compare(a: dict, b: dict) -> dict:
    """Weighted similarity between two fingerprints, with breakdown."""
    chunk_matches = sum(1 for x, y in zip(a["chunks"], b["chunks"], strict=False) if x == y)
    chunk_score = chunk_matches / max(len(a["chunks"]), len(b["chunks"]), 1)
    size_score = min(a["size"], b["size"]) / max(a["size"], b["size"], 1)
    signals = {
        "imports": _jaccard(a["imports"], b["imports"]),
        "strings": _jaccard(a["strings"], b["strings"]),
        "shingles": _jaccard(a["shingles"], b["shingles"]),
        "chunks": chunk_score,
        "sections": _jaccard(a["sections"], b["sections"]),
        "techniques": _jaccard(a["techniques"], b["techniques"]),
        "size": size_score,
    }
    score = round(sum(WEIGHTS[name] * value
                      for name, value in signals.items()))
    if a["sha256"] and a["sha256"] == b["sha256"]:
        score = 100
    band = ("identical" if score == 100 else
            "very similar" if score >= 80 else
            "similar" if score >= 55 else
            "some overlap" if score >= 30 else "little overlap")
    def diff(key: str, limit: int = 50) -> dict:
        # Older fingerprints (or hand-built ones) may lack the newer sets.
        set_a, set_b = a.get(key) or set(), b.get(key) or set()
        return {"shared": sorted(set_a & set_b)[:limit],
                "only_a": sorted(set_a - set_b)[:limit],
                "only_b": sorted(set_b - set_a)[:limit],
                "counts": {"a": len(set_a), "b": len(set_b),
                           "shared": len(set_a & set_b)}}

    return {
        "score": score, "band": band,
        "signals": {name: round(value, 3) for name, value in signals.items()},
        "weights": dict(WEIGHTS),
        # Points each signal actually contributed, so the breakdown adds
        # up to the score instead of only showing raw overlaps.
        "contributions": {name: round(WEIGHTS[name] * value, 1)
                          for name, value in signals.items()},
        "imphash_match": a["imphash"] == b["imphash"],
        "shared_imports": sorted(a["imports"] & b["imports"])[:50],
        "shared_strings": sorted(a["strings"] & b["strings"])[:50],
        "shared_techniques": sorted(a["techniques"] & b["techniques"]),
        # Visual diff: what only one side has, per facet. Lists are capped
        # at 50; counts always carry the full sizes.
        "diff": {"imports": diff("imports"), "strings": diff("strings"),
                 "techniques": diff("techniques"),
                 "capabilities": diff("capabilities"),
                 "sections": diff("section_names")},
        "samples": {"a": {"name": a.get("name", ""), "size": a["size"],
                          "sha256": a.get("sha256", ""),
                          "format": a.get("format", "")},
                    "b": {"name": b.get("name", ""), "size": b["size"],
                          "sha256": b.get("sha256", ""),
                          "format": b.get("format", "")}},
        "note": "Similarity groups files for review; it is not family "
                "identification or attribution.",
    }


def compare_bytes(data_a: bytes, report_a: dict,
                  data_b: bytes, report_b: dict) -> dict:
    return compare(fingerprint(data_a, report_a),
                   fingerprint(data_b, report_b))
