"""Turn static/sandbox reports into hunter.bundle/v1 findings for CaseHunter."""
from __future__ import annotations

import hashlib
import json

from hunter_common import make_bundle, utc_now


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


def static_bundle(report: dict) -> dict:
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
    return make_bundle("ReverseHunter", findings, _entities(report["iocs"], report["hashes"]))


def sandbox_bundle(report: dict, sample_sha256: str = "") -> dict:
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
    return make_bundle("ReverseHunter", findings, _entities(report["iocs"]))
