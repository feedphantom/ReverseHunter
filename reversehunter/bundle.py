"""Turn static/sandbox reports into hunter.bundle/v1 findings for CaseHunter."""
from __future__ import annotations

import hashlib
import json

from hunter_common import make_bundle, utc_now

from .tlp import bundle_metadata, normalize_tlp


def _fid(*parts: str) -> str:
    return "rh-" + hashlib.sha256("\0".join(parts).encode()).hexdigest()[:24]


def _entities(iocs: dict, hashes: dict | None = None) -> list[dict]:
    entities = []
    for kind, values in (("domain", iocs.get("domains", [])), ("ip", iocs.get("ips", [])),
                         ("url", iocs.get("urls", [])), ("email", iocs.get("emails", [])),
                         ("registry_key", iocs.get("registry_keys", [])),
                         ("mutex", iocs.get("mutexes", []))):
        for value in values[:200]:
            entities.append({"type": kind, "value": value, "label": "ReverseHunter static triage"})
    for algo, value in (hashes or {}).items():
        entities.append({"type": f"hash_{algo}", "value": value,
                         "label": "Analysed file hash (not executed)"})
    return entities


def _yara_findings(yara_scan: dict | None, sha256: str, now: str) -> list[dict]:
    """Findings for the analyst's own YARA rules, only for this sample.

    A scan whose sample hash differs from the report's is stale (another
    file was analysed since) and is dropped rather than misattributed.
    """
    if not yara_scan or yara_scan.get("sample_sha256") != sha256:
        return []
    findings = []
    for match in yara_scan.get("matches", []):
        findings.append({
            "id": _fid("yara", sha256, yara_scan.get("rules_sha256", ""),
                       match.get("namespace", ""), match.get("rule", "")),
            "title": f"YARA rule match: {match.get('rule', '')}",
            "summary": ("The analyst's own YARA rule matched over the sample "
                        "bytes; the sample was not executed. A match is a "
                        "lead, not a malware verdict or attribution."),
            "source": "ReverseHunter user YARA rules", "observed_at": now,
            "severity": "low", "kind": "yara_match",
            "entity_values": [sha256],
            "evidence": {"rule": match.get("rule", ""),
                         "namespace": match.get("namespace", ""),
                         "tags": match.get("tags", []),
                         "meta": match.get("meta", {}),
                         "strings": match.get("strings", []),
                         "rules_sha256": yara_scan.get("rules_sha256", ""),
                         "engine": yara_scan.get("engine", ""),
                         "engine_version": yara_scan.get("engine_version"),
                         "executed": False,
                         "verification": "unverified"}})
    return findings


def static_bundle(report: dict, yara_scan: dict | None = None,
                  tlp: str | None = None) -> dict:
    sha256 = report["hashes"]["sha256"]
    now = utc_now()
    findings = [{
        "id": _fid("static", sha256),
        "title": f"Static triage: {report['name']} ({report['format']}, {report['size']} bytes)",
        "summary": (f"Entropy {report['entropy']}; {len(report['sections'])} sections; "
                    f"{len(report['imports'])} imports; {len(report['strings'])} strings. "
                    "Sample was not executed. Capabilities are leads, not a verdict."),
        "source": "ReverseHunter static triage", "observed_at": now,
        "severity": "info", "kind": "static_triage",
        "entity_values": [sha256] + report["iocs"]["domains"][:20] + report["iocs"]["ips"][:20],
        "evidence": {"hashes": report["hashes"], "entropy": report["entropy"],
                     "sections": report["sections"], "notes": report["notes"],
                     "obfuscation": report.get("obfuscation", {}),
                     "disassembly": {k: v for k, v in
                                     report.get("disassembly", {}).items()
                                     if k != "regions"},
                     "macho": report.get("macho"),
                     "dotnet": report.get("dotnet"),
                     "constructed_strings":
                         report.get("constructed_strings"),
                     "warnings": report["warnings"], "executed": False,
                     "verification": "unverified"},
    }]
    for cap in report["capabilities"]:
        findings.append({
            "id": _fid("cap", sha256, cap["technique"]),
            "title": f"Capability lead: {cap['capability']} ({cap['technique']})",
            "summary": "Observed statically in imports/strings; does not prove the code runs.",
            "source": "ReverseHunter static triage", "observed_at": now,
            "severity": "low", "kind": "capability",
            "entity_values": [sha256],
            "evidence": {"technique": cap["technique"],
                         "attack_url": f"https://attack.mitre.org/techniques/"
                                       f"{cap['technique'].replace('.', '/')}/",
                         "observed": cap["evidence"], "verification": "unverified"},
        })
    for rule in report.get("deep_capabilities", []):
        findings.append({
            "id": _fid("rule", sha256, rule["rule"]),
            "title": f"Capability rule: {rule['rule']} ({rule['technique']})",
            "summary": "Combined import/string/disassembly features matched "
                       "statically; does not prove the code runs.",
            "source": "ReverseHunter capability rules", "observed_at": now,
            "severity": "low", "kind": "capability_rule",
            "entity_values": [sha256],
            "evidence": {"technique": rule["technique"],
                         "namespace": rule["namespace"],
                         "attack_url": f"https://attack.mitre.org/techniques/"
                                       f"{rule['technique'].replace('.', '/')}/",
                         "observed": rule["evidence"],
                         "verification": "unverified"}})
    embedded = report.get("embedded_config") or {}
    if embedded.get("candidates"):
        findings.append({
            "id": _fid("embedded-config", sha256),
            "title": (f"Embedded config/IoC candidates: "
                      f"{len(embedded['candidates'])} lead(s)"),
            "summary": ("Configuration-shaped strings recovered statically "
                        "(C2-style URLs/endpoints, config pairs, encoded "
                        "blobs decoded locally, XOR keys already detected "
                        "in this sample applied to blobs). Nothing was "
                        "executed, resolved or visited; a candidate does "
                        "not prove runtime use or attribution."),
            "source": "ReverseHunter embedded-config extraction",
            "observed_at": now, "severity": "low",
            "kind": "embedded_config",
            "entity_values": [sha256] + [
                c["value"] for c in embedded["candidates"]
                if c["kind"] in ("c2_url", "url", "webhook", "onion",
                                 "host_port")][:20],
            "evidence": {"candidates": embedded["candidates"][:100],
                         "counts": embedded.get("counts", {}),
                         "detected_xor_keys":
                             embedded.get("detected_xor_keys", []),
                         "executed": False,
                         "verification": "unverified"}})
    findings.extend(_yara_findings(yara_scan, sha256, now))
    entities = _entities(report["iocs"], report["hashes"])
    known = {(e["type"], e["value"]) for e in entities}
    for candidate in embedded.get("candidates", []):
        kind = {"c2_url": "url", "url": "url", "webhook": "url",
                "onion": "domain", "host_port": "domain"}.get(
                    candidate["kind"])
        if kind and (kind, candidate["value"]) not in known:
            known.add((kind, candidate["value"]))
            entities.append({"type": kind, "value": candidate["value"],
                             "label": "ReverseHunter embedded-config "
                                      "candidate (unverified)"})
    bundle = make_bundle("ReverseHunter", findings, entities)
    if tlp is not None:
        bundle.update(bundle_metadata(normalize_tlp(tlp)))
    return bundle


def sandbox_bundle(report: dict, sample_sha256: str = "",
                   tlp: str | None = None) -> dict:
    now = utc_now()
    findings = [{
        "id": _fid("sandbox", report["source"], sample_sha256,
                   json.dumps(report["events"][:5], sort_keys=True)),
        "title": f"External report ingested: {report['source']}",
        "summary": (f"{len(report['events'])} normalized events, "
                    f"{len(report['signatures'])} signatures. "
                    "Produced externally (sandbox or memory forensics); "
                    "nothing was executed locally."),
        "source": f"ReverseHunter sandbox ingest ({report['source']})",
        "observed_at": now, "severity": "info", "kind": "sandbox_report",
        "entity_values": ([sample_sha256] if sample_sha256 else [])
                         + report["iocs"]["domains"][:20] + report["iocs"]["ips"][:20],
        "evidence": {"techniques": report["techniques"],
                     "signatures": report["signatures"][:50],
                     "events": report["events"][:200],
                     "executed_locally": False, "verification": "unverified"},
    }]
    bundle = make_bundle("ReverseHunter", findings, _entities(report["iocs"]))
    if tlp is not None:
        bundle.update(bundle_metadata(normalize_tlp(tlp)))
    return bundle
