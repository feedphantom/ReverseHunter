"""Packer / obfuscation leads and single-byte XOR string recovery.

Everything here reads bytes only. A packer name or an XOR-decoded string is
an investigative lead, never proof that the file is packed with that tool,
that the decoded text is used at runtime, or that the file is malicious.
Legitimate protectors, installers and self-extracting archives trigger the
same indicators.
"""
from __future__ import annotations

import re

MAX_XOR_SCAN = 2 * 1024 * 1024
MAX_XOR_STRINGS = 200

# Section-name signatures of well-known packers/protectors. Names are
# truncated to 8 bytes in PE section tables, so match on the stored form.
SECTION_PACKERS = {
    "upx0": "UPX", "upx1": "UPX", "upx2": "UPX", ".upx": "UPX",
    ".aspack": "ASPack", ".adata": "ASPack",
    ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".vmp2": "VMProtect",
    ".themida": "Themida", ".winlice": "Themida",
    ".enigma1": "Enigma Protector", ".enigma2": "Enigma Protector",
    ".petite": "Petite", ".mpress1": "MPRESS", ".mpress2": "MPRESS",
    ".nsp0": "NsPack", ".nsp1": "NsPack", ".nsp2": "NsPack",
    ".packed": "generic packed section", ".pec2": "PECompact",
    ".pec1": "PECompact", ".obsidium": "Obsidium", ".armadillo": "Armadillo",
    ".molebox": "MoleBox", ".boxedapp": "BoxedApp", ".pelock": "PELock",
    ".shrinker": "Shrinker", ".exe32pack": "Exe32Pack", ".fsg": "FSG",
    ".mew": "MEW", ".morphine": "Morphine", ".yp": "Yoda's Protector",
    ".y0da": "Yoda's Protector", ".sforce": "StarForce",
    ".securom": "SecuROM", ".tages": "Tagès", ".denuvo": "Denuvo",
    ".gmbh": "generic protector section", ".rlpack": "RLPack",
    ".wwpack": "WWPack", ".kkrunchy": "kkrunchy", ".crinkler": "Crinkler",
    ".pklstb": "PKLite", ".lzx": "LZX", ".dimp": "generic packed section",
}

# Marker strings left by packers/protectors in the clear.
STRING_PACKERS = [
    (re.compile(r"\bUPX!"), "UPX"),
    (re.compile(r"This program cannot be run in DOS mode.*UPX", re.S), "UPX"),
    (re.compile(r"\bMPRESS\b"), "MPRESS"),
    (re.compile(r"\bASPack\b"), "ASPack"),
    (re.compile(r"\bThemida\b"), "Themida"),
    (re.compile(r"\bVMProtect\b"), "VMProtect"),
    (re.compile(r"Enigma Protector"), "Enigma Protector"),
    (re.compile(r"\bPECompact\b"), "PECompact"),
    (re.compile(r"\bObsidium\b"), "Obsidium"),
    (re.compile(r"\bBoxedApp\b"), "BoxedApp"),
    (re.compile(r"\bPELock\b"), "PELock"),
    (re.compile(r"\bNsPack\b"), "NsPack"),
    (re.compile(r"\bPetite\b.*pack", re.I), "Petite"),
    (re.compile(r"Inno Setup"), "Inno Setup installer"),
    (re.compile(r"Nullsoft Install System|NSIS Error"), "NSIS installer"),
    (re.compile(r"7-Zip.*SFX|7zS\.sfx", re.I), "7-Zip SFX archive"),
    (re.compile(r"WinRAR SFX|RarSFX"), "WinRAR SFX archive"),
    (re.compile(r"PyInstaller"), "PyInstaller bundle"),
    (re.compile(r"pyi-runtime-tmpdir|_MEIPASS"), "PyInstaller bundle"),
    (re.compile(r"\.NET Reactor|ConfuserEx|Dotfuscator|SmartAssembly"),
     ".NET obfuscator"),
]

_INTERESTING = re.compile(
    r"https?://|www\.|\.(?:dll|exe|bat|ps1|vbs|js|scr|com|sys|dat|bin)\b|"
    r"powershell|cmd\.exe|rundll32|regsvr32|schtasks|CurrentVersion|"
    r"Software\\|HKLM|HKCU|HKEY_|Global\\|Local\\|kernel32|user32|ntdll|"
    r"VirtualAlloc|CreateRemoteThread|WriteProcessMemory|GetProcAddress|"
    r"LoadLibrary|password|passwd|token|mutex|beacon|gateway|"
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b|"
    r"\b[a-z0-9-]+\.(?:com|net|org|io|info|xyz|top|test|example)\b",
    re.I)
_PRINTABLE_RUN = re.compile(rb"[\x20-\x7e]{8,300}")
_XOR_TABLES = [bytes(b ^ key for b in range(256)) for key in range(256)]


def _looks_like_text(text: str) -> bool:
    """Heuristic for decoded prose: spaces plus a sane vowel ratio."""
    if text.count(" ") < 2:
        return False
    letters = [c for c in text if c.isalpha()]
    if len(letters) < 8:
        return False
    vowels = sum(1 for c in letters if c.lower() in "aeiou")
    return 0.2 <= vowels / len(letters) <= 0.65


def xor_strings(data: bytes, plain_texts: set[str] | None = None,
                limit: int = MAX_XOR_STRINGS) -> dict:
    """Recover strings hidden with a single-byte XOR key.

    Scans at most MAX_XOR_SCAN bytes. Only decoded runs that look like an
    indicator (URL, path, API, registry key...) or like prose are kept, so
    random high-entropy data does not flood the report. Each hit carries
    the key and offset as evidence; it does not prove runtime use.
    """
    plain_texts = plain_texts or set()
    scanned = data[:MAX_XOR_SCAN]
    hits: dict[str, dict] = {}
    for key in range(1, 256):
        decoded = scanned.translate(_XOR_TABLES[key])
        for match in _PRINTABLE_RUN.finditer(decoded):
            raw = match.group()
            start = match.start()
            # Zero padding decodes to a repeated character glued to the
            # string; trim identical-byte padding from both ends.
            if len(raw) > 8 and raw[0] == raw[1] == raw[2]:
                pad = len(raw) - len(raw.lstrip(raw[:1]))
                raw, start = raw[pad:], start + pad
            if len(raw) > 8 and raw[-1] == raw[-2] == raw[-3]:
                raw = raw.rstrip(raw[-1:])
            # A run that is already printable in the original at this offset
            # is a plain string seen through the wrong key, not a hidden one,
            # unless the decoded form is a strong indicator.
            text = raw.decode("ascii").strip()
            if len(text) < 8 or text in plain_texts:
                continue
            interesting = bool(_INTERESTING.search(text))
            if not interesting and not _looks_like_text(text):
                continue
            original = scanned[start:start + len(raw)]
            if all(0x20 <= b <= 0x7E for b in original) and not interesting:
                continue
            score = (3 if interesting else 1) + min(len(text) // 24, 2)
            previous = hits.get(text)
            if previous is None or score > previous["score"]:
                hits[text] = {"offset": start, "key": key,
                              "text": text[:500], "score": score,
                              "encoding": "xor-single-byte"}
    ranked = sorted(hits.values(), key=lambda h: (-h["score"], h["offset"]))
    return {"strings": ranked[:limit], "scanned_bytes": len(scanned),
            "truncated": len(data) > MAX_XOR_SCAN,
            "total_candidates": len(ranked)}


def packer_leads(sections: list[dict], strings: list[dict],
                 imports: list[dict]) -> list[dict]:
    """Named packer/protector/installer leads with their evidence."""
    found: dict[str, dict] = {}

    def add(name: str, evidence: str, confidence: str) -> None:
        entry = found.setdefault(name, {"name": name, "evidence": [],
                                        "confidence": confidence})
        if evidence not in entry["evidence"]:
            entry["evidence"].append(evidence)
        if confidence == "high":
            entry["confidence"] = "high"

    for sec in sections:
        name = (sec.get("name") or "").strip().lower()
        packer = SECTION_PACKERS.get(name)
        if packer:
            add(packer, f"section name {sec['name']!r}", "high")
    for item in strings:
        for pattern, packer in STRING_PACKERS:
            if pattern.search(item["text"]):
                add(packer, f"string at {item['offset']}: {item['text'][:120]!r}",
                    "high")
    # A tiny import table that only resolves APIs dynamically is the classic
    # packed shape; on its own it is a weak lead.
    functions = {imp["function"].lower() for imp in imports}
    dynamic = functions & {"loadlibrarya", "loadlibraryw", "loadlibrary",
                           "getprocaddress", "ldrloaddll", "dlsym"}
    if imports and len(imports) <= 6 and dynamic:
        add("packed-shape import table",
            f"only {len(imports)} imports, including dynamic resolution "
            f"({', '.join(sorted(dynamic))})", "low")
    return sorted(found.values(), key=lambda e: e["name"])


def obfuscation_report(data: bytes, sections: list[dict],
                       strings: list[dict], imports: list[dict]) -> dict:
    """Packer leads, structural indicators, overlay and XOR strings."""
    indicators: list[str] = []
    for sec in sections:
        label = sec.get("name") or "?"
        if sec.get("entropy", 0) > 7.2 and sec.get("raw_size", 0) > 1024:
            indicators.append(
                f"Section {label} entropy {sec['entropy']} (>7.2): "
                "compressed or encrypted content is possible")
        if sec.get("executable") and sec.get("writable"):
            indicators.append(f"Section {label} is writable and executable")
        raw_size, virtual_size = sec.get("raw_size", 0), sec.get("virtual_size", 0)
        if virtual_size and raw_size and virtual_size > raw_size * 4 \
                and virtual_size - raw_size > 4096:
            indicators.append(
                f"Section {label} virtual size {virtual_size} is much larger "
                f"than raw size {raw_size} (unpacking space?)")
    overlay = {"size": 0, "offset": None}
    ends = [sec["raw_offset"] + sec["raw_size"] for sec in sections
            if sec.get("raw_offset") is not None and sec.get("raw_size")]
    if ends:
        end = max(ends)
        if 0 < end < len(data):
            overlay = {"size": len(data) - end, "offset": end}
            indicators.append(
                f"{overlay['size']} overlay bytes after the last section "
                f"(offset {end}): appended data, signature or archive")
    xor = xor_strings(data, {item["text"] for item in strings})
    if xor["strings"]:
        indicators.append(
            f"{len(xor['strings'])} single-byte XOR string candidate(s) "
            "recovered (see xor_strings)")
    return {"packers": packer_leads(sections, strings, imports),
            "indicators": indicators, "overlay": overlay,
            "xor_strings": xor["strings"],
            "xor_scan": {"scanned_bytes": xor["scanned_bytes"],
                         "truncated": xor["truncated"],
                         "total_candidates": xor["total_candidates"]}}
