"""Normalize external sandbox reports. ReverseHunter never runs a sample;
it only reads JSON reports produced elsewhere (CAPE, ANY.RUN, Hybrid
Analysis, VirusTotal Behaviour) and turns them into a common timeline."""
from __future__ import annotations

import json
import re

MAX_REPORT_BYTES = 10 * 1024 * 1024
_TECHNIQUE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


def _walk_strings(node, depth=0):
    if depth > 12:
        return
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for value in node.values():
            yield from _walk_strings(value, depth + 1)
    elif isinstance(node, list):
        for value in node[:2000]:
            yield from _walk_strings(value, depth + 1)


def _get(node, *keys, default=None):
    for key in keys:
        if isinstance(node, dict) and key in node:
            node = node[key]
        else:
            return default
    return node


def _event(kind, title, detail="", at="", technique=""):
    return {"kind": kind, "title": str(title)[:300], "detail": str(detail)[:500],
            "at": str(at or "")[:64], "technique": technique}


def _detect(data: dict) -> str:
    if isinstance(data.get("behavior"), dict) or isinstance(data.get("signatures"), list) \
            and isinstance(data.get("target"), dict):
        return "CAPE"
    if "analysis" in data and isinstance(data.get("analysis"), dict) \
            and ("content" in data["analysis"] or "tasks" in data):
        return "ANY.RUN"
    if "vx_family" in data or "verdict" in data and "processes" in data \
            or "mitre_attcks" in data:
        return "Hybrid Analysis"
    attrs = _get(data, "data", "attributes", default={})
    if isinstance(attrs, dict) and any(k in attrs for k in
                                       ("processes_created", "files_written", "dns_lookups",
                                        "ip_traffic", "registry_keys_set")):
        return "VirusTotal Behaviour"
    if isinstance(data.get("processes"), list) or isinstance(data.get("network"), dict):
        return "generic"
    return "unknown"


def _from_cape(data: dict, events: list, signatures: list) -> None:
    for sig in data.get("signatures", []) or []:
        if isinstance(sig, dict):
            techniques = _TECHNIQUE.findall(json.dumps(sig.get("ttp", "")))
            signatures.append({"name": str(sig.get("name", "signature"))[:200],
                               "description": str(sig.get("description", ""))[:500],
                               "severity": sig.get("severity", ""),
                               "techniques": techniques})
    behavior = data.get("behavior", {}) or {}
    for proc in behavior.get("processes", []) or []:
        if isinstance(proc, dict):
            events.append(_event("process", proc.get("process_name") or proc.get("name", "process"),
                                 proc.get("command_line", "")))
    summary = behavior.get("summary", {}) or {}
    for key, kind in (("files", "file"), ("keys", "registry"), ("mutexes", "mutex"),
                      ("executed_commands", "command")):
        for value in summary.get(key, []) or []:
            events.append(_event(kind, value))
    network = data.get("network", {}) or {}
    for dns in network.get("dns", []) or []:
        if isinstance(dns, dict):
            events.append(_event("dns", dns.get("request", ""), dns.get("answers", "")))
    for host in network.get("hosts", []) or []:
        events.append(_event("network", host.get("ip", host) if isinstance(host, dict) else host))
    for http in network.get("http", []) or []:
        if isinstance(http, dict):
            events.append(_event("http", http.get("uri") or http.get("url", ""),
                                 http.get("method", "")))


def _from_anyrun(data: dict, events: list, signatures: list) -> None:
    analysis = data.get("analysis", {}) or {}
    content = analysis.get("content", {}) or {}
    main = content.get("mainObject", {}) or {}
    if main:
        events.append(_event("sample", main.get("filename", "main object"),
                             main.get("hashes", {}).get("sha256", "") if isinstance(
                                 main.get("hashes"), dict) else ""))
    for proc in content.get("processes", []) or []:
        if isinstance(proc, dict):
            events.append(_event("process", proc.get("image", "process"),
                                 proc.get("commandLine", ""), proc.get("startTime", "")))
    for conn in content.get("connections", []) or []:
        if isinstance(conn, dict):
            events.append(_event("network", conn.get("domain") or conn.get("ip", ""),
                                 conn.get("url", "")))
    for sig in analysis.get("signatures", []) or data.get("signatures", []) or []:
        if isinstance(sig, dict):
            signatures.append({"name": str(sig.get("name", "signature"))[:200],
                               "description": str(sig.get("description", ""))[:500],
                               "severity": sig.get("threatLevel", ""),
                               "techniques": _TECHNIQUE.findall(json.dumps(sig))})


def _from_hybrid(data: dict, events: list, signatures: list) -> None:
    for proc in data.get("processes", []) or []:
        if isinstance(proc, dict):
            events.append(_event("process", proc.get("name", "process"),
                                 proc.get("command_line", "")))
    for attack in data.get("mitre_attcks", []) or []:
        if isinstance(attack, dict):
            technique = str(attack.get("attck_id") or attack.get("technique", ""))
            signatures.append({"name": str(attack.get("tactic", "ATT&CK"))[:200],
                               "description": str(attack.get("technique", ""))[:500],
                               "severity": "", "techniques": _TECHNIQUE.findall(technique)})
    for domain in data.get("domains", []) or []:
        events.append(_event("dns", domain))
    for host in data.get("hosts", []) or []:
        events.append(_event("network", host))
    for dropped in data.get("extracted_files", []) or []:
        if isinstance(dropped, dict):
            events.append(_event("file", dropped.get("name", "extracted file"),
                                 dropped.get("sha256", "")))


def _from_vt(data: dict, events: list, signatures: list) -> None:
    attrs = _get(data, "data", "attributes", default={}) or {}
    for proc in attrs.get("processes_created", []) or []:
        events.append(_event("process", proc))
    for path in attrs.get("files_written", []) or []:
        events.append(_event("file", path))
    for key in attrs.get("registry_keys_set", []) or []:
        events.append(_event("registry", key.get("key", key) if isinstance(key, dict) else key,
                             key.get("value", "") if isinstance(key, dict) else ""))
    for dns in attrs.get("dns_lookups", []) or []:
        if isinstance(dns, dict):
            events.append(_event("dns", dns.get("hostname", ""),
                                 ", ".join(dns.get("resolved_ips", []) or [])))
    for traffic in attrs.get("ip_traffic", []) or []:
        if isinstance(traffic, dict):
            events.append(_event("network", traffic.get("destination_ip", ""),
                                 f"{traffic.get('transport_layer_protocol', '')} "
                                 f"{traffic.get('destination_port', '')}"))
    for url in attrs.get("http_conversations", []) or []:
        if isinstance(url, dict):
            events.append(_event("http", url.get("url", ""), url.get("request_method", "")))
    for tag in attrs.get("tags", []) or []:
        signatures.append({"name": str(tag)[:200], "description": "", "severity": "",
                           "techniques": _TECHNIQUE.findall(str(tag))})


_PARSERS = {"CAPE": _from_cape, "ANY.RUN": _from_anyrun,
            "Hybrid Analysis": _from_hybrid, "VirusTotal Behaviour": _from_vt}


def parse_sandbox_report(raw: bytes | str) -> dict:
    """Parse one external report into {source, events, signatures, iocs}."""
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    if len(raw) > MAX_REPORT_BYTES:
        raise ValueError("Sandbox report exceeds 10 MiB")
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except (ValueError, UnicodeDecodeError) as error:
        raise ValueError("Sandbox report is not valid UTF-8 JSON") from error
    from .volatility import is_volatility, parse_volatility_report
    if is_volatility(data):
        return parse_volatility_report(data)
    if not isinstance(data, dict):
        raise ValueError("Sandbox report must be a JSON object")
    source = _detect(data)
    events: list[dict] = []
    signatures: list[dict] = []
    parser = _PARSERS.get(source)
    if parser:
        parser(data, events, signatures)
    else:
        # Generic fallback: keep process/network-looking lists, never guess a verdict.
        for proc in data.get("processes", []) or []:
            if isinstance(proc, dict):
                events.append(_event("process", proc.get("name", "process"),
                                     proc.get("command_line", "")))
    from .static import extract_iocs
    iocs = extract_iocs([{"text": text} for text in _walk_strings(
        {"events": events, "signatures": signatures})])
    techniques = sorted({t for sig in signatures for t in sig["techniques"]})
    return {"source": source, "events": events[:2000], "signatures": signatures[:500],
            "iocs": iocs, "techniques": techniques, "executed_locally": False}
