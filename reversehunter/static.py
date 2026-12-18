"""Static triage of a file's bytes. The sample is never executed, loaded,
or mapped; every parser here is bounds-checked and read-only."""
from __future__ import annotations

import hashlib
import ipaddress
import math
import re
import struct
from collections import Counter

from .constructed import constructed_strings
from .dotnet import parse_dotnet
from .macho import is_macho, parse_macho

MAX_BYTES = 32 * 1024 * 1024
MAX_STRINGS = 4000
MAX_IMPORTS = 2000

# Imported API -> (capability, ATT&CK technique). A capability is a lead for
# the analyst, never proof the code path runs or that the file is malicious.
API_CAPABILITIES = {
    "virtualallocex": ("Remote memory allocation", "T1055"),
    "writeprocessmemory": ("Writing into another process", "T1055"),
    "createremotethread": ("Remote thread creation", "T1055"),
    "ntcreatethreadex": ("Remote thread creation", "T1055"),
    "queueuserapc": ("APC injection", "T1055.004"),
    "setwindowshookex": ("Hook injection / keylogging surface", "T1056.001"),
    "getasynckeystate": ("Key-state polling", "T1056.001"),
    "getkeyboardstate": ("Key-state polling", "T1056.001"),
    "urldownloadtofile": ("Download from URL", "T1105"),
    "internetopen": ("HTTP client setup", "T1071.001"),
    "internetopenurl": ("HTTP request", "T1071.001"),
    "httpsendrequest": ("HTTP request", "T1071.001"),
    "winhttpopen": ("HTTP client setup", "T1071.001"),
    "winhttpsendrequest": ("HTTP request", "T1071.001"),
    "wsastartup": ("Socket networking", "T1095"),
    "connect": ("Socket networking", "T1095"),
    "shellexecute": ("Launching another program", "T1204.002"),
    "createprocess": ("Process creation", "T1106"),
    "winexec": ("Process creation", "T1106"),
    "regsetvalue": ("Registry write (possible persistence)", "T1547.001"),
    "regcreatekey": ("Registry key creation", "T1112"),
    "createservice": ("Service creation", "T1543.003"),
    "cryptencrypt": ("Encryption API use", "T1027"),
    "cryptdecrypt": ("Decryption API use", "T1140"),
    "isdebuggerpresent": ("Debugger check", "T1622"),
    "checkremotedebuggerpresent": ("Debugger check", "T1622"),
    "gettickcount": ("Timing check surface", "T1497.003"),
    "sleep": ("Delay surface", "T1497.003"),
    "loadlibrary": ("Dynamic library loading", "T1129"),
    "getprocaddress": ("Dynamic API resolution", "T1129"),
    "ptrace": ("Tracing / anti-debug surface", "T1622"),
    "mprotect": ("Memory protection change", "T1055"),
    "execve": ("Process execution", "T1106"),
    "socket": ("Socket networking", "T1095"),
    "curl_easy_perform": ("HTTP request", "T1071.001"),
    # macOS / Mach-O symbols (leading underscore stripped before lookup)
    "dlopen": ("Dynamic library loading", "T1129"),
    "dlsym": ("Dynamic API resolution", "T1129"),
    "system": ("Shell command execution", "T1059.004"),
    "popen": ("Shell command execution", "T1059.004"),
    "posix_spawn": ("Process creation", "T1106"),
    "task_for_pid": ("Access to another task (injection surface)", "T1055"),
    "mach_vm_write": ("Writing into another task", "T1055"),
    "vm_write": ("Writing into another task", "T1055"),
    "thread_create_running": ("Remote thread creation", "T1055"),
    "cgeventtapcreate": ("Event tap / keylogging surface", "T1056.001"),
    "secitemcopymatching": ("Keychain item access", "T1555.001"),
    "nsurlsession": ("HTTP client surface", "T1071.001"),
}

STRING_CAPABILITIES = [
    (re.compile(r"powershell(\.exe)?\s+.*-(enc|encodedcommand|e)\b", re.I),
     "Encoded PowerShell command string", "T1059.001"),
    (re.compile(r"\bcmd(\.exe)?\s+/c\b", re.I), "cmd.exe invocation string", "T1059.003"),
    (re.compile(r"CurrentVersion\\Run", re.I), "Run-key persistence string", "T1547.001"),
    (re.compile(r"schtasks(\.exe)?\s+/create", re.I), "Scheduled-task creation string", "T1053.005"),
    (re.compile(r"\bsc(\.exe)?\s+create\b", re.I), "Service creation string", "T1543.003"),
    (re.compile(r"vssadmin.*delete\s+shadows", re.I), "Shadow-copy deletion string", "T1490"),
    (re.compile(r"\bbcdedit\b.*recoveryenabled\s+no", re.I), "Recovery disabling string", "T1490"),
    (re.compile(r"sekurlsa|mimikatz", re.I), "Credential-dumping tool string", "T1003.001"),
    (re.compile(r"Library/(LaunchAgents|LaunchDaemons)/", re.I),
     "Launch agent/daemon persistence string", "T1543.001"),
    (re.compile(r"\blaunchctl\s+(load|bootstrap)\b", re.I),
     "launchctl persistence string", "T1543.001"),
    (re.compile(r"\bosascript\b", re.I), "AppleScript execution string", "T1059.002"),
    (re.compile(r"xattr\s+.*com\.apple\.quarantine", re.I),
     "Quarantine-attribute removal string", "T1553.001"),
    (re.compile(r"spctl\s+--master-disable|csrutil\s+disable", re.I),
     "Gatekeeper/SIP disabling string", "T1562.001"),
    (re.compile(r"\b(DownloadString|DownloadFile|DownloadData)\b"),
     ".NET download method reference", "T1105"),
    (re.compile(r"Assembly\.(Load|LoadFrom|LoadFile)\b|Reflection\.Assembly"),
     ".NET reflective assembly loading reference", "T1620"),
    (re.compile(r"FromBase64String"),
     ".NET Base64 decoding reference", "T1140"),
]

_URL = re.compile(r"https?://[^\s\"'<>\\]{4,300}", re.I)
_DOMAIN = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|info|biz|xyz|top|club|site|online|ru|su|cn|tk|ml|ga|cf|gq|test|example|invalid|local)\b", re.I)
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
_REGISTRY = re.compile(r"\b(?:HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER)\\[^\s\"']{3,200}", re.I)
_MUTEX = re.compile(r"\b(?:Global|Local)\\[A-Za-z0-9_.\-]{3,80}")
_WIN_PATH = re.compile(r"\b[A-Za-z]:\\[^\s\"'<>|]{3,200}")
_ASCII = re.compile(rb"[\x20-\x7e]{4,}")
_UTF16 = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


def extract_strings(data: bytes, limit: int = MAX_STRINGS) -> list[dict]:
    found: list[dict] = []
    seen: set[str] = set()
    for match in _ASCII.finditer(data):
        text = match.group().decode("ascii", "replace").strip()
        if len(text) >= 4 and text not in seen:
            seen.add(text)
            found.append({"offset": match.start(), "encoding": "ascii", "text": text[:500]})
            if len(found) >= limit:
                return found
    for match in _UTF16.finditer(data):
        text = match.group().decode("utf-16-le", "replace").strip()
        if len(text) >= 4 and text not in seen:
            seen.add(text)
            found.append({"offset": match.start(), "encoding": "utf-16le", "text": text[:500]})
            if len(found) >= limit:
                break
    return sorted(found, key=lambda item: item["offset"])


def extract_iocs(strings: list[dict]) -> dict:
    iocs: dict[str, list[str]] = {"urls": [], "domains": [], "ips": [], "emails": [],
                                  "registry_keys": [], "mutexes": [], "paths": []}
    seen: dict[str, set[str]] = {key: set() for key in iocs}

    def add(kind: str, value: str) -> None:
        value = value.strip().rstrip(".,;)")
        if value and value.casefold() not in seen[kind] and len(iocs[kind]) < 500:
            seen[kind].add(value.casefold())
            iocs[kind].append(value)

    for item in strings:
        text = item["text"]
        for url in _URL.findall(text):
            add("urls", url)
            host = re.sub(r"^https?://", "", url, flags=re.I).split("/")[0].split(":")[0]
            if _IPV4.fullmatch(host):
                add("ips", host)
            elif "." in host:
                add("domains", host.lower())
        for domain in _DOMAIN.findall(text):
            add("domains", domain.lower())
        for ip in _IPV4.findall(text):
            try:
                parsed = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if not (parsed.is_unspecified or str(parsed).endswith(".0.0")):
                add("ips", ip)
        for email in _EMAIL.findall(text):
            add("emails", email.lower())
        for key in _REGISTRY.findall(text):
            add("registry_keys", key)
        for mutex in _MUTEX.findall(text):
            add("mutexes", mutex)
        for path in _WIN_PATH.findall(text):
            add("paths", path)
    return iocs


def _cstring(data: bytes, offset: int, limit: int = 512) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, min(len(data), offset + limit))
    if end < 0:
        end = min(len(data), offset + limit)
    return data[offset:end].decode("utf-8", "replace")


def _parse_pe(data: bytes) -> dict:
    result: dict = {"format": "PE", "sections": [], "imports": [], "warnings": []}
    if len(data) < 0x40:
        result["warnings"].append("Truncated DOS header")
        return result
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
        result["warnings"].append("PE signature not found at e_lfanew")
        return result
    machine, num_sections, timestamp, _sym, _nsym, opt_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, pe_off + 4)
    result.update(machine=hex(machine), timestamp=timestamp,
                  characteristics=hex(characteristics), num_sections=num_sections)
    opt_off = pe_off + 24
    magic = struct.unpack_from("<H", data, opt_off)[0] if opt_off + 2 <= len(data) else 0
    result["pe32_plus"] = magic == 0x20B
    dd_base = opt_off + (112 if result["pe32_plus"] else 96)
    if opt_off + 32 <= len(data):
        result["entry_rva"] = struct.unpack_from("<I", data, opt_off + 16)[0]
        result["image_base"] = struct.unpack_from(
            "<Q" if result["pe32_plus"] else "<I", data,
            opt_off + (24 if result["pe32_plus"] else 28))[0]
    import_rva = import_size = export_rva = 0
    if dd_base + 16 <= len(data):
        export_rva = struct.unpack_from("<I", data, dd_base)[0]
        import_rva, import_size = struct.unpack_from("<II", data, dd_base + 8)
    # Data directory 14 is the CLR (.NET) header, when present.
    if dd_base + 15 * 8 <= len(data):
        clr_rva, clr_size = struct.unpack_from("<II", data, dd_base + 14 * 8)
        if clr_rva:
            result["clr_directory"] = {"rva": clr_rva, "size": clr_size}
    sec_off = opt_off + opt_size
    sections = []
    for i in range(min(num_sections, 96)):
        off = sec_off + i * 40
        if off + 40 > len(data):
            result["warnings"].append("Truncated section table")
            break
        name = data[off:off + 8].split(b"\x00")[0].decode("ascii", "replace")
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
        chars = struct.unpack_from("<I", data, off + 36)[0]
        blob = data[raw_ptr:raw_ptr + raw_size] if raw_ptr < len(data) else b""
        sections.append({"name": name, "virtual_size": vsize, "virtual_address": vaddr,
                         "raw_size": raw_size, "raw_offset": raw_ptr,
                         "entropy": round(entropy(blob), 3),
                         "executable": bool(chars & 0x20000000),
                         "writable": bool(chars & 0x80000000)})
    result["sections"] = sections

    def rva_to_off(rva: int) -> int:
        for sec in sections:
            span = max(sec["virtual_size"], sec["raw_size"])
            if sec["virtual_address"] <= rva < sec["virtual_address"] + span:
                return sec["raw_offset"] + (rva - sec["virtual_address"])
        return rva if rva < len(data) else -1

    imports: list[dict] = []
    if import_rva:
        desc_off = rva_to_off(import_rva)
        for d in range(256):
            off = desc_off + d * 20
            if off < 0 or off + 20 > len(data):
                break
            oft, _ts, _fwd, name_rva, ft = struct.unpack_from("<IIIII", data, off)
            if not any((oft, name_rva, ft)):
                break
            dll = _cstring(data, rva_to_off(name_rva))
            thunk_rva = oft or ft
            thunk_off = rva_to_off(thunk_rva)
            step = 8 if result["pe32_plus"] else 4
            fmt = "<Q" if result["pe32_plus"] else "<I"
            ordinal_flag = 1 << (63 if result["pe32_plus"] else 31)
            for t in range(MAX_IMPORTS):
                toff = thunk_off + t * step
                if toff < 0 or toff + step > len(data):
                    break
                value = struct.unpack_from(fmt, data, toff)[0]
                if value == 0:
                    break
                if value & ordinal_flag:
                    func = f"ordinal_{value & 0xFFFF}"
                else:
                    func = _cstring(data, rva_to_off(value & 0x7FFFFFFF) + 2)
                if func:
                    imports.append({"library": dll, "function": func,
                                    "iat_rva": ft + t * step if ft else None})
                if len(imports) >= MAX_IMPORTS:
                    break
            if len(imports) >= MAX_IMPORTS:
                break
    result["imports"] = imports
    exports: list[dict] = []
    if export_rva:
        exp_off = rva_to_off(export_rva)
        if 0 <= exp_off and exp_off + 40 <= len(data):
            (_chars, _ts, _maj, _min, _name_rva, base, num_funcs, num_names,
             addr_funcs, addr_names, addr_ordinals) = struct.unpack_from(
                "<IIHHIIIIIII", data, exp_off)
            for i in range(min(num_names, 1024)):
                name_ptr_off = rva_to_off(addr_names) + i * 4
                ordinal_off = rva_to_off(addr_ordinals) + i * 2
                if name_ptr_off + 4 > len(data) or ordinal_off + 2 > len(data):
                    break
                name_rva = struct.unpack_from("<I", data, name_ptr_off)[0]
                ordinal = struct.unpack_from("<H", data, ordinal_off)[0]
                func_off = rva_to_off(addr_funcs) + ordinal * 4
                func_rva = struct.unpack_from("<I", data, func_off)[0] \
                    if 0 <= func_off and func_off + 4 <= len(data) else 0
                name = _cstring(data, rva_to_off(name_rva))
                if name:
                    exports.append({"name": name, "rva": func_rva,
                                    "ordinal": base + ordinal})
    result["exports"] = exports
    return result


def _parse_elf(data: bytes) -> dict:
    result: dict = {"format": "ELF", "sections": [], "imports": [], "warnings": []}
    if len(data) < 64:
        result["warnings"].append("Truncated ELF header")
        return result
    is64 = data[4] == 2
    little = data[5] != 2
    en = "<" if little else ">"
    result.update(bits=64 if is64 else 32, endian="little" if little else "big")
    try:
        if is64:
            e_type, e_machine = struct.unpack_from(en + "HH", data, 16)
            result["entry"] = struct.unpack_from(en + "Q", data, 24)[0]
            shoff = struct.unpack_from(en + "Q", data, 40)[0]
            shentsize, shnum, shstrndx = struct.unpack_from(en + "HHH", data, 58)
        else:
            e_type, e_machine = struct.unpack_from(en + "HH", data, 16)
            result["entry"] = struct.unpack_from(en + "I", data, 24)[0]
            shoff = struct.unpack_from(en + "I", data, 32)[0]
            shentsize, shnum, shstrndx = struct.unpack_from(en + "HHH", data, 46)
    except struct.error:
        result["warnings"].append("Unparseable ELF header")
        return result
    result.update(type=e_type, machine=e_machine)
    raw_sections = []
    for i in range(min(shnum, 256)):
        off = shoff + i * shentsize
        try:
            if is64:
                name_i, s_type, flags, addr, offset, size, link, _info, _align, entsize = \
                    struct.unpack_from(en + "IIQQQQIIQQ", data, off)
            else:
                name_i, s_type, flags, addr, offset, size, link, _info, _align, entsize = \
                    struct.unpack_from(en + "IIIIIIIIII", data, off)
        except struct.error:
            result["warnings"].append("Truncated section header table")
            break
        raw_sections.append({"name_index": name_i, "type": s_type, "flags": flags,
                             "addr": addr, "offset": offset, "size": size,
                             "link": link, "entsize": entsize})
    shstr = b""
    if 0 <= shstrndx < len(raw_sections):
        sec = raw_sections[shstrndx]
        shstr = data[sec["offset"]:sec["offset"] + sec["size"]]
    sections = []
    for sec in raw_sections:
        name = _cstring(shstr, sec["name_index"], 128) if shstr else ""
        blob = data[sec["offset"]:sec["offset"] + sec["size"]] if sec["type"] != 8 else b""
        sections.append({"name": name, "raw_size": sec["size"], "raw_offset": sec["offset"],
                         "virtual_address": sec["addr"], "virtual_size": sec["size"],
                         "entropy": round(entropy(blob), 3),
                         "executable": bool(sec["flags"] & 0x4),
                         "writable": bool(sec["flags"] & 0x1),
                         "_type": sec["type"], "_link": sec["link"], "_entsize": sec["entsize"]})
    # Imported symbols from .dynsym (type 11) via its linked string table.
    imports = []
    exports = []
    for sec in sections:
        if sec["_type"] != 11 or not sec["_entsize"]:
            continue
        strsec = sections[sec["_link"]] if 0 <= sec["_link"] < len(sections) else None
        strtab = data[strsec["raw_offset"]:strsec["raw_offset"] + strsec["raw_size"]] if strsec else b""
        count = sec["raw_size"] // sec["_entsize"] if sec["_entsize"] else 0
        for i in range(min(count, MAX_IMPORTS)):
            off = sec["raw_offset"] + i * sec["_entsize"]
            try:
                name_i = struct.unpack_from(en + "I", data, off)[0]
                if is64:
                    _info, _other, shndx = struct.unpack_from(en + "BBH", data, off + 4)
                    value = struct.unpack_from(en + "Q", data, off + 8)[0]
                else:
                    shndx = struct.unpack_from(en + "H", data, off + 14)[0]
                    value = struct.unpack_from(en + "I", data, off + 4)[0]
            except struct.error:
                break
            name = _cstring(strtab, name_i, 256)
            if name and shndx == 0:  # SHN_UNDEF: imported
                imports.append({"library": "", "function": name.split("@")[0]})
            elif name and value:
                exports.append({"name": name.split("@")[0], "rva": value})
    for sec in sections:
        for key in ("_type", "_link", "_entsize"):
            sec.pop(key, None)
    result["sections"] = sections
    result["imports"] = imports[:MAX_IMPORTS]
    result["exports"] = exports[:1024]
    return result


def capabilities(imports: list[dict], strings: list[dict]) -> list[dict]:
    found: dict[str, dict] = {}
    for imp in imports:
        func = imp["function"].lstrip("_").split("@")[0].split("$")[0]
        key = func.lower().rstrip("aw")
        for suffix in ("ex",):
            base = key[:-len(suffix)] if key.endswith(suffix) else key
            if base in API_CAPABILITIES:
                key = base
                break
        hit = API_CAPABILITIES.get(key) or API_CAPABILITIES.get(func.lower())
        if hit:
            label, technique = hit
            entry = found.setdefault(technique, {"capability": label, "technique": technique,
                                                 "evidence": []})
            entry["evidence"].append(f"{imp['library']}!{imp['function']}" if imp["library"]
                                     else imp["function"])
    for item in strings:
        for pattern, label, technique in STRING_CAPABILITIES:
            if pattern.search(item["text"]):
                entry = found.setdefault(technique, {"capability": label, "technique": technique,
                                                     "evidence": []})
                if item["text"][:200] not in entry["evidence"]:
                    entry["evidence"].append(item["text"][:200])
    for entry in found.values():
        entry["evidence"] = sorted(set(entry["evidence"]))[:20]
    return sorted(found.values(), key=lambda e: e["technique"])


def analyze_bytes(data: bytes, name: str = "sample") -> dict:
    """Full static report. Raises ValueError only for empty/oversized input."""
    if not data:
        raise ValueError("Empty file")
    if len(data) > MAX_BYTES:
        raise ValueError(f"File exceeds {MAX_BYTES // (1024 * 1024)} MiB triage limit")
    if data[:2] == b"MZ":
        parsed = _parse_pe(data)
    elif data[:4] == b"\x7fELF":
        parsed = _parse_elf(data)
    elif is_macho(data):
        parsed = parse_macho(data)
    else:
        parsed = {"format": "unknown", "sections": [], "imports": [], "exports": [], "warnings": []}
    strings = extract_strings(data)
    # .NET layer: CLR metadata names, #US user strings and P/Invoke
    # imports join the same IoC/capability pipeline as everything else.
    dotnet = None
    clr = parsed.get("clr_directory")
    if parsed["format"] == "PE" and clr:
        dotnet = parse_dotnet(data, parsed["sections"], clr["rva"],
                              clr["size"])
        known = {(i["library"], i["function"]) for i in parsed["imports"]}
        for pinvoke in dotnet["pinvoke_imports"]:
            key = (pinvoke["library"], pinvoke["function"])
            if key not in known:
                parsed["imports"].append(
                    {"library": pinvoke["library"],
                     "function": pinvoke["function"], "pinvoke": True})
    from .obfuscation import obfuscation_report
    obfuscation = obfuscation_report(data, parsed["sections"], strings,
                                     parsed["imports"])
    # XOR-recovered, constructed (stack/push/immediate) and .NET strings
    # feed IoC/capability extraction too: a hidden URL is still only a
    # lead, but the analyst should not have to retype it.
    constructed = constructed_strings(
        data, parsed["sections"], {item["text"] for item in strings})
    extra_strings = [{"offset": h["offset"], "encoding": h["encoding"],
                      "text": h["text"]}
                     for h in obfuscation["xor_strings"]]
    extra_strings += [{"offset": h["offset"], "encoding": h["encoding"],
                       "text": h["text"]}
                      for h in constructed["strings"]]
    member_strings = []
    if dotnet:
        extra_strings += dotnet["user_strings"]
        # Member/type names feed capabilities but not IoC extraction:
        # System.Net.WebClient is a type, not a domain.
        member_strings = [{"offset": 0, "encoding": "dotnet-member",
                           "text": name}
                          for name in dotnet["member_refs"]
                          + dotnet["type_refs"]]
    iocs = extract_iocs(strings + extra_strings)
    from .config_extract import extract_embedded_config
    embedded_config = extract_embedded_config(
        strings + extra_strings, obfuscation["xor_strings"])
    caps = capabilities(parsed["imports"],
                        strings + extra_strings + member_strings)
    notes = []
    if parsed["format"] == "Mach-O":
        detail = parsed.get("detail") or {}
        if detail.get("fat"):
            notes.append("Fat Mach-O with slices: "
                         + ", ".join(detail.get("architectures", [])))
        if detail.get("code_signature") or any(
                s.get("code_signature") for s in detail.get("slices", [])):
            notes.append("Code-signature blob present (presence only; "
                         "the signature is not verified)")
        encryption = detail.get("encryption") or {}
        if encryption.get("encrypted"):
            notes.append("Mach-O encryption_info cryptid is set: part of "
                         "the file may be encrypted (FairPlay)")
    if dotnet:
        assembly = (dotnet.get("assembly") or {}).get("name") or "?"
        notes.append(f".NET assembly {assembly} "
                     f"(metadata {dotnet.get('metadata_version', '?')}, "
                     f"{len(dotnet['user_strings'])} user strings, "
                     f"{len(dotnet['pinvoke_imports'])} P/Invoke imports)")
    if constructed["strings"]:
        notes.append(f"{len(constructed['strings'])} constructed "
                     "string candidate(s) recovered from "
                     "stack/push/immediate patterns (no emulation)")
    if entropy(data) > 7.2:
        notes.append("High overall entropy (>7.2): packed or encrypted content is possible")
    for sec in parsed["sections"]:
        if sec.get("entropy", 0) > 7.2 and sec.get("raw_size", 0) > 1024:
            notes.append(f"Section {sec['name'] or '?'} entropy {sec['entropy']}")
        if sec.get("executable") and sec.get("writable"):
            notes.append(f"Section {sec['name'] or '?'} is writable and executable")
    report = {
        "name": name, "size": len(data), "format": parsed["format"],
        "hashes": {"md5": hashlib.md5(data).hexdigest(),
                   "sha1": hashlib.sha1(data).hexdigest(),
                   "sha256": hashlib.sha256(data).hexdigest()},
        "entropy": round(entropy(data), 3),
        "header": parsed.get("header") or {
            k: v for k, v in parsed.items()
            if k not in ("format", "sections", "imports", "exports",
                         "warnings", "detail", "clr_directory")},
        "exports": parsed.get("exports", []),
        "sections": parsed["sections"], "imports": parsed["imports"],
        "strings": strings, "iocs": iocs, "capabilities": caps,
        "embedded_config": embedded_config,
        "obfuscation": obfuscation,
        "macho": parsed.get("detail"),
        "dotnet": dotnet,
        "constructed_strings": constructed,
        "notes": notes,
        "warnings": parsed["warnings"]
        + ([f".NET: {w}" for w in dotnet["warnings"]] if dotnet else []),
        "executed": False,
    }
    from .disasm import disassemble
    report["disassembly"] = disassemble(data, report)
    from .capabilities import deep_capabilities
    report["deep_capabilities"] = deep_capabilities(report)
    return report
