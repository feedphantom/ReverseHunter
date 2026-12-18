"""Experimental YARA draft generation from observed static evidence.

Drafts are anchored to strings actually present in the analysed file.
They are starting points for analyst review, not production rules.
"""
from __future__ import annotations

import hashlib
import re
import uuid

from .tlp import normalize_tlp

MAX_RULE_STRINGS = 40
_INTERESTING = re.compile(
    r"(https?://|CurrentVersion\\Run|powershell|cmd\.exe|schtasks|vssadmin|"
    r"Global\\|HKCU\\|HKLM\\|\.example\.|\.test\b)", re.I)


def _escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"')


def select_strings(report: dict) -> list[str]:
    chosen: list[str] = []
    seen: set[str] = set()
    candidates = [s["text"] for s in report.get("strings", [])]
    candidates.sort(key=lambda t: (0 if _INTERESTING.search(t) else 1, -len(t)))
    for text in candidates:
        text = text.strip()
        if not (6 <= len(text) <= 200) or text in seen:
            continue
        if not all(32 <= ord(ch) < 127 for ch in text):
            continue
        seen.add(text)
        chosen.append(text)
        if len(chosen) >= MAX_RULE_STRINGS:
            break
    return chosen


def yara_rule(report: dict, author: str = "ReverseHunter",
              tlp: str | None = None) -> str:
    strings = select_strings(report)
    sha256 = report.get("hashes", {}).get("sha256", "")
    rule_id = uuid.UUID(hashlib.sha256((sha256 + "|".join(strings)).encode()).hexdigest()[:32])
    name = "ReverseHunter_" + (sha256[:12] or "draft")
    techniques = ", ".join(c["technique"] for c in report.get("capabilities", [])) or "none observed"
    lines = [
        f"rule {name}",
        "{",
        "    meta:",
        f'        description = "Experimental draft from static triage of {report.get("name", "sample")}"',
        f'        author = "{author}"',
        f'        reference_sha256 = "{sha256}"',
        f'        attack_techniques = "{techniques}"',
        f'        classification = "{normalize_tlp(tlp)}"' if tlp is not None else '        classification = "unclassified draft"',
        f'        id = "{rule_id}"',
        "        status = \"experimental - review before use\"",
        "    strings:",
    ]
    for i, text in enumerate(strings):
        lines.append(f'        $s{i} = "{_escape(text)}" ascii wide')
    if report.get("format") == "PE":
        lines.append('        $mz = { 4D 5A }')
        condition = "$mz at 0 and "
    elif report.get("format") == "ELF":
        lines.append('        $elf = { 7F 45 4C 46 }')
        condition = "$elf at 0 and "
    else:
        condition = ""
    threshold = max(1, min(3, len(strings)))
    lines += ["    condition:",
              f"        {condition}filesize < 32MB and {threshold} of ($s*)",
              "}"]
    return "\n".join(lines) + "\n"
