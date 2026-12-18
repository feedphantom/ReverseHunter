"""FLOSS-style constructed-string recovery without emulation.

Real FLOSS emulates the sample; ReverseHunter never executes or emulates
code. Instead this layer pattern-matches the byte shapes compilers use to
build strings at runtime -- immediate stores to stack slots, byte pushes
and immediate-register chunks (x86/x86-64) -- and reassembles the text.
That recovers classic stack strings, but not strings built by loops,
decoders or arithmetic; those limits are stated in the report. Every hit
carries its file offset and chunk count as evidence, passes an
interesting/prose filter so random immediates do not flood the report,
and is a lead only: it does not prove the string is used at runtime.
"""
from __future__ import annotations

import re

MAX_SCAN = 4 * 1024 * 1024
MAX_CONSTRUCTED = 200
MAX_EVENTS = 20000
MIN_LENGTH = 6
_MAX_GAP = 24          # bytes allowed between chunks of one string
_MAX_TEXT = 300

_INTERESTING = re.compile(
    r"https?://|www\.|\.(?:dll|exe|bat|ps1|vbs|js|scr|com|sys|dat|bin|"
    r"dylib|plist|sh)\b|powershell|cmd\.exe|/bin/(?:sh|bash)|osascript|"
    r"launchctl|rundll32|schtasks|CurrentVersion|Software\\|HKLM|HKCU|"
    r"HKEY_|Global\\|Local\\|LaunchAgents|LaunchDaemons|kernel32|"
    r"VirtualAlloc|CreateRemoteThread|WriteProcessMemory|GetProcAddress|"
    r"LoadLibrary|DownloadString|password|passwd|token|mutex|beacon|"
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b|"
    r"\b[a-z0-9-]+\.(?:com|net|org|io|info|xyz|top|test|example)\b",
    re.I)

# mov byte ptr [rbp+disp8], imm8   /   mov byte ptr [rsp+disp8], imm8
_STACK_BYTE = re.compile(rb"\xc6(?:\x45(.)|\x44\x24(.))(.)", re.S)
# mov dword ptr [rbp+disp8], imm32 /   mov dword ptr [rsp+disp8], imm32
_STACK_DWORD = re.compile(rb"\xc7(?:\x45(.)|\x44\x24(.))(.{4})", re.S)
# mov dword ptr [rbp+disp32], imm32
_STACK_DWORD32 = re.compile(rb"\xc7\x85(.{4})(.{4})", re.S)
# push imm8
_PUSH_BYTE = re.compile(rb"\x6a(.)", re.S)
# mov reg32, imm32 (B8+r) -- chunk only counts inside a run of >=3
_MOV_REG = re.compile(rb"[\xb8-\xbf](.{4})", re.S)
# movabs reg64, imm64 (48 B8+r)
_MOVABS = re.compile(rb"\x48[\xb8-\xbf](.{8})", re.S)


def _printable(raw: bytes) -> bool:
    return bool(raw) and all(0x20 <= b <= 0x7E for b in raw)


def _chunk_text(raw: bytes) -> str | None:
    """Decode an immediate chunk as ASCII or UTF-16LE, allowing NUL pad."""
    trimmed = raw.rstrip(b"\x00")
    if _printable(trimmed) and len(trimmed) >= 2:
        return trimmed.decode("ascii")
    if len(raw) >= 4 and len(raw) % 2 == 0 and \
            all(raw[i + 1] == 0 and 0x20 <= raw[i] <= 0x7E
                for i in range(0, len(raw), 2)):
        return raw.decode("utf-16-le")
    return None


def _keep(text: str) -> bool:
    if len(text) < MIN_LENGTH or len(set(text)) < 4:
        return False
    if _INTERESTING.search(text):
        return True
    letters = [c for c in text if c.isalpha()]
    if len(letters) < MIN_LENGTH - 1:
        return False
    vowels = sum(1 for c in letters if c.lower() in "aeiou")
    ratio = vowels / len(letters)
    # Prose/identifier shape: sane vowels, mostly letters, and either a
    # separator typical of paths/names or mixed case (API-like).
    if not 0.15 <= ratio <= 0.7:
        return False
    if len(letters) / len(text) < 0.6:
        return False
    return any(c in text for c in " ./\\:_-") or \
        (any(c.isupper() for c in text) and any(c.islower() for c in text))


def _events(data: bytes, regions: list[tuple[int, int]]) -> list[dict]:
    events: list[dict] = []
    for start, end in regions:
        blob = data[start:end]
        for match in _STACK_BYTE.finditer(blob):
            imm = match.group(3)
            if _printable(imm):
                disp = (match.group(1) or match.group(2))[0]
                events.append({"offset": start + match.start(),
                               "end": start + match.end(), "kind": "stack",
                               "slot": disp if disp < 128 else disp - 256,
                               "text": imm.decode("ascii")})
        for pattern in (_STACK_DWORD, _STACK_DWORD32):
            for match in pattern.finditer(blob):
                imm = match.group(3) if pattern is _STACK_DWORD \
                    else match.group(2)
                text = _chunk_text(imm)
                if text is None:
                    continue
                if pattern is _STACK_DWORD:
                    disp = (match.group(1) or b"\x00")[0]
                    slot = disp if disp < 128 else disp - 256
                else:
                    slot = int.from_bytes(match.group(1), "little",
                                          signed=True)
                events.append({"offset": start + match.start(),
                               "end": start + match.end(), "kind": "stack",
                               "slot": slot, "text": text})
        for match in _PUSH_BYTE.finditer(blob):
            imm = match.group(1)
            if _printable(imm):
                events.append({"offset": start + match.start(),
                               "end": start + match.end(), "kind": "push",
                               "slot": None, "text": imm.decode("ascii")})
        for match in _MOV_REG.finditer(blob):
            text = _chunk_text(match.group(1))
            if text is not None and len(text) == 4:
                events.append({"offset": start + match.start(),
                               "end": start + match.end(),
                               "kind": "immediate", "slot": None,
                               "text": text})
        for match in _MOVABS.finditer(blob):
            text = _chunk_text(match.group(1))
            if text is not None and len(text) >= 7:
                events.append({"offset": start + match.start(),
                               "end": start + match.end(),
                               "kind": "immediate", "slot": None,
                               "text": text})
        if len(events) > MAX_EVENTS:
            break
    return sorted(events[:MAX_EVENTS], key=lambda e: e["offset"])


def _assemble(run: list[dict]) -> str:
    """Join a run of chunks; stack slots order by displacement when the
    slots look like a layout (distinct, roughly covering the text)."""
    if run[0]["kind"] == "stack" and all(e["slot"] is not None
                                         for e in run):
        slots = [e["slot"] for e in run]
        if len(set(slots)) == len(slots):
            ordered = sorted(run, key=lambda e: e["slot"])
            # Only trust slot order if displacements step like the chunk
            # sizes (1 for bytes, 4 for dwords); otherwise keep code order.
            steps = [b["slot"] - a["slot"]
                     for a, b in zip(ordered, ordered[1:], strict=False)]
            sizes = [len(e["text"]) for e in ordered[:-1]]
            if all(step in (size, 1, 4) and step > 0
                   for step, size in zip(steps, sizes, strict=False)):
                return "".join(e["text"] for e in ordered)
    if run[0]["kind"] == "push":
        # Bytes pushed one by one land on the stack in reverse order.
        joined = "".join(e["text"] for e in run)
        reversed_text = joined[::-1]
        if _INTERESTING.search(reversed_text) and \
                not _INTERESTING.search(joined):
            return reversed_text
        return joined
    return "".join(e["text"] for e in run)


def constructed_strings(data: bytes, sections: list[dict],
                        plain_texts: set[str] | None = None) -> dict:
    """Recover stack/push/immediate-built strings from executable bytes.

    Scans executable sections when the format provides them, otherwise
    the first MAX_SCAN bytes. Bounded events, bounded output, and the
    interesting/prose filter keep false positives in check.
    """
    plain_texts = plain_texts or set()
    regions = []
    for sec in sections:
        if sec.get("executable") and sec.get("raw_size"):
            start = max(0, sec.get("raw_offset", 0))
            regions.append((start, min(len(data),
                                       start + sec["raw_size"])))
    truncated = False
    if not regions:
        regions = [(0, min(len(data), MAX_SCAN))]
        truncated = len(data) > MAX_SCAN
    else:
        total = sum(end - start for start, end in regions)
        if total > MAX_SCAN:
            trimmed, budget = [], MAX_SCAN
            for start, end in regions:
                if budget <= 0:
                    break
                take = min(end - start, budget)
                trimmed.append((start, start + take))
                budget -= take
            regions, truncated = trimmed, True
    events = _events(data, regions)
    hits: dict[str, dict] = {}
    # Group same-kind events that sit close together in the code stream.
    runs: list[list[dict]] = []
    for event in events:
        if runs and runs[-1][-1]["kind"] == event["kind"] and \
                event["offset"] - runs[-1][-1]["end"] <= _MAX_GAP:
            runs[-1].append(event)
        else:
            runs.append([event])
    for run in runs:
        kind = run[0]["kind"]
        min_chunks = 3 if kind == "immediate" else 2
        if len(run) < min_chunks and not (
                kind == "immediate" and len(run[0]["text"]) >= 7
                and len(run) >= 2):
            continue
        text = _assemble(run).strip()[:_MAX_TEXT]
        if text in plain_texts or not _keep(text):
            continue
        score = (3 if _INTERESTING.search(text) else 1) \
            + min(len(text) // 24, 2)
        previous = hits.get(text)
        if previous is None or score > previous["score"]:
            hits[text] = {
                "offset": run[0]["offset"], "end_offset": run[-1]["end"],
                "kind": f"{kind}-string", "chunks": len(run),
                "text": text, "score": score,
                "encoding": f"constructed-{kind}"}
    ranked = sorted(hits.values(), key=lambda h: (-h["score"], h["offset"]))
    return {"strings": ranked[:MAX_CONSTRUCTED],
            "scanned_bytes": sum(end - start for start, end in regions),
            "truncated": truncated,
            "total_candidates": len(ranked),
            "note": "Pattern-matched immediate/stack construction only "
                    "(no emulation): loop- or decoder-built strings are "
                    "not recovered, and a hit does not prove runtime use."}
