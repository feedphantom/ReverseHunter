"""Normalize Volatility memory-forensics reports into the common timeline.

ReverseHunter never reads a memory image and never runs Volatility; it only
ingests JSON output produced elsewhere (Volatility 3 ``--renderer json`` or
a ``{plugin: rows}`` mapping) and turns processes, network connections,
injected regions, modules, commands and services into the same event shape
as sandbox ingest, with IoCs and ATT&CK leads for CaseHunter. A malfind hit
is a lead, not proof of injection.
"""
from __future__ import annotations

import json
import re

MAX_REPORT_BYTES = 10 * 1024 * 1024
_TECHNIQUE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_PLUGIN = re.compile(r"^(windows|linux|mac)\.([a-z0-9_]+)", re.I)

# plugin suffix -> (event kind, title keys, detail keys, technique)
_PLUGINS = {
    "pslist": ("process", ("ImageFileName", "COMM", "Name"),
               ("PID", "PPID", "CreateTime"), ""),
    "pstree": ("process", ("ImageFileName", "COMM"),
               ("PID", "PPID", "Cmd"), ""),
    "psscan": ("process", ("ImageFileName", "COMM"), ("PID", "PPID"), ""),
    "cmdline": ("command", ("Process", "ImageFileName"), ("PID", "Args"), ""),
    "netscan": ("network", ("ForeignAddr", "RemoteAddr", "ForeignAddress"),
                ("Proto", "LocalAddr", "ForeignPort", "State", "Owner"), ""),
    "netstat": ("network", ("ForeignAddr", "RemoteAddr"),
                ("Proto", "LocalAddr", "ForeignPort", "State", "Owner"), ""),
    "sockstat": ("network", ("Destination", "RemoteAddr"),
                 ("Protocol", "Source", "State"), ""),
    "malfind": ("injection", ("Process", "ImageFileName"),
                ("PID", "Start VPN", "End VPN", "Protection", "Tag"),
                "T1055"),
    "dlllist": ("module", ("Name", "Path"), ("PID", "Base", "Size"), ""),
    "ldrmodules": ("module", ("MappedPath", "Path"),
                   ("PID", "Base", "InLoad", "InInit", "InMem"), "T1055"),
    "svcscan": ("service", ("Name", "Display"),
                ("State", "Start", "Binary", "BinaryPath"), "T1543.003"),
    "handles": ("handle", ("Name", "Type"), ("PID", "HandleValue"), ""),
    "filescan": ("file", ("Name", "Path"), ("Offset",), ""),
    "bash": ("command", ("Command",), ("PID", "CommandTime"), "T1059.004"),
    "envars": ("environment", ("Variable",), ("PID", "Value"), ""),
    "registry.hivelist": ("registry", ("FileFullPath",), ("Offset",), ""),
    "userassist": ("execution", ("Path",), ("Count", "LastUpdated"),
                   "T1204.002"),
    "shimcachemem": ("execution", ("Path",), ("LastModifiedTime",),
                     "T1204.002"),
    "amcache": ("execution", ("Path",), ("SHA1",), "T1204.002"),
}


def _event(kind, title, detail="", at="", technique=""):
    return {"kind": kind, "title": str(title)[:300],
            "detail": str(detail)[:500], "at": str(at or "")[:64],
            "technique": technique}


def _rows(node) -> list[dict]:
    """Flatten Volatility 3 TreeGrid JSON (__children) into plain rows."""
    rows: list[dict] = []
    if isinstance(node, list):
        for item in node[:5000]:
            rows.extend(_rows(item))
    elif isinstance(node, dict):
        children = node.get("__children") or []
        row = {k: v for k, v in node.items() if k != "__children"}
        if row:
            rows.append(row)
        for child in children[:5000]:
            rows.extend(_rows(child))
    return rows


def _plugin_rows(data) -> dict[str, list[dict]]:
    """Accept {plugin: rows}, [{plugin, rows}...] or a bare row list."""
    plugins: dict[str, list[dict]] = {}
    if isinstance(data, dict):
        for key, value in data.items():
            if _PLUGIN.match(str(key)) or str(key).lower() in _PLUGINS:
                plugins[str(key).lower()] = _rows(value)
        if not plugins and isinstance(data.get("rows"), list):
            name = str(data.get("plugin", "volatility")).lower()
            plugins[name] = _rows(data["rows"])
    elif isinstance(data, list):
        for item in data:
            if isinstance(item, dict) and "plugin" in item:
                name = str(item["plugin"]).lower()
                plugins.setdefault(name, []).extend(
                    _rows(item.get("rows") or item.get("data") or []))
        if not plugins:
            plugins["volatility"] = _rows(data)
    return plugins


def is_volatility(data) -> bool:
    if isinstance(data, list):
        return bool(data) and all(isinstance(item, dict) for item in data)
    if isinstance(data, dict):
        return any(_PLUGIN.match(str(key)) for key in data) or \
            str(data.get("plugin", "")).lower().startswith(
                ("windows.", "linux.", "mac."))
    return False


def parse_volatility_report(raw: bytes | str | dict | list) -> dict:
    """Parse Volatility JSON into {source, events, signatures, iocs...}."""
    if isinstance(raw, (bytes, str)):
        if isinstance(raw, str):
            raw = raw.encode("utf-8")
        if len(raw) > MAX_REPORT_BYTES:
            raise ValueError("Volatility report exceeds 10 MiB")
        try:
            data = json.loads(raw.decode("utf-8-sig"))
        except (ValueError, UnicodeDecodeError) as error:
            raise ValueError("Volatility report is not valid UTF-8 JSON") \
                from error
    else:
        data = raw
    plugins = _plugin_rows(data)
    if not plugins:
        raise ValueError("No Volatility plugin output recognised")
    events: list[dict] = []
    signatures: list[dict] = []
    for plugin, rows in sorted(plugins.items()):
        suffix = plugin.split(".", 1)[-1]
        kind, title_keys, detail_keys, technique = _PLUGINS.get(
            suffix, ("memory", ("Name", "Process", "Path"), (), ""))
        for row in rows:
            title = next((row[k] for k in title_keys
                          if row.get(k) not in (None, "")), plugin)
            detail = " · ".join(f"{k}={row[k]}" for k in detail_keys
                                 if row.get(k) not in (None, ""))
            at = row.get("CreateTime") or row.get("CommandTime") or ""
            events.append(_event(kind, title, detail, at, technique))
            if suffix == "malfind":
                signatures.append({
                    "name": "malfind region (possible injection)",
                    "description": f"{title} {detail}".strip()[:500],
                    "severity": "medium", "techniques": ["T1055"]})
            if suffix == "ldrmodules" and (
                    row.get("InLoad") is False or row.get("InMem") is False):
                signatures.append({
                    "name": "unlinked module (possible injection)",
                    "description": f"{title} {detail}".strip()[:500],
                    "severity": "medium", "techniques": ["T1055"]})
    from .sandbox import _walk_strings
    from .static import extract_iocs
    iocs = extract_iocs([{"text": text} for text in _walk_strings(
        {"events": events, "signatures": signatures})])
    techniques = sorted({t for sig in signatures for t in sig["techniques"]}
                        | {e["technique"] for e in events if e["technique"]})
    return {"source": "Volatility", "events": events[:2000],
            "signatures": signatures[:500], "iocs": iocs,
            "techniques": techniques, "plugins": sorted(plugins),
            "executed_locally": False}
