"""Deep capability rules in the spirit of Mandiant capa.

Each rule combines features from imports, strings, disassembly patterns and
obfuscation indicators with all/any logic, and maps to one ATT&CK technique
with the matched evidence listed. A matched rule is an investigative lead:
the same APIs appear in debuggers, installers, updaters and admin tools.
No rule here produces a malware verdict or an attribution.
"""
from __future__ import annotations

import re

# Feature syntax:
#   api:<name>            imported API (case-insensitive, A/W suffix ignored)
#   string:<regex>        any plain or XOR-recovered string matches
#   pattern:<technique>   disassembly instruction pattern for that technique
#   call:<name>           disassembly call site into that imported API
#   trait:<name>          structural trait (see _traits)
# Strings include plain, XOR-recovered, constructed (stack/push) and
# .NET #US/member-reference text; APIs include Mach-O symbols (leading
# underscore ignored) and .NET P/Invoke imports.
# A rule is (name, namespace, technique, logic) where logic is a nested
# ("all", [...]) / ("any", [...]) tree of feature strings.


def _api(*names: str) -> tuple:
    return ("any", [f"api:{name}" for name in names])


RULES: list[tuple[str, str, str, tuple]] = [
    ("classic process injection", "injection", "T1055", ("all", [
        _api("VirtualAllocEx"), _api("WriteProcessMemory"),
        ("any", ["api:CreateRemoteThread", "api:NtCreateThreadEx",
                 "call:CreateRemoteThread"])])),
    ("APC injection", "injection", "T1055.004", ("all", [
        _api("QueueUserAPC"),
        ("any", ["api:OpenThread", "api:VirtualAllocEx",
                 "api:WriteProcessMemory"])])),
    ("process hollowing indicators", "injection", "T1055.012", ("all", [
        _api("NtUnmapViewOfSection", "ZwUnmapViewOfSection"),
        _api("VirtualAllocEx"), _api("WriteProcessMemory"),
        ("any", ["api:SetThreadContext", "api:ResumeThread"])])),
    ("keylogging surface", "collection", "T1056.001", ("all", [
        ("any", ["api:SetWindowsHookEx", "api:GetAsyncKeyState",
                 "api:GetKeyboardState"]),
        ("any", ["api:GetForegroundWindow", "api:GetMessage",
                 "api:CallNextHookEx", "string:keylog"])])),
    ("screen capture surface", "collection", "T1113", ("all", [
        _api("BitBlt"),
        ("any", ["api:GetDC", "api:GetWindowDC",
                 "api:CreateCompatibleBitmap", "api:CreateCompatibleDC"])])),
    ("LSASS credential access indicators", "credential-access", "T1003.001",
     ("any", [
         ("all", [_api("MiniDumpWriteDump"),
                  ("any", ["api:OpenProcess", "string:lsass"])]),
         "string:sekurlsa|mimikatz|logonpasswords"])),
    ("Run-key persistence", "persistence", "T1547.001", ("all", [
        ("any", ["api:RegSetValue", "api:RegCreateKey",
                 "api:SHSetValue"]),
        "string:CurrentVersion\\\\Run"])),
    ("service persistence", "persistence", "T1543.003", ("all", [
        _api("CreateService", "OpenSCManager"),
        ("any", ["string:sc(\\.exe)?\\s+create", "api:StartService",
                 "api:ChangeServiceConfig"])])),
    ("scheduled-task persistence", "persistence", "T1053.005", ("any", [
        "string:schtasks(\\.exe)?\\s+/create",
        ("all", [_api("ITaskService", "CoCreateInstance"),
                 "string:Schedule\\\\Task|\\\\Microsoft\\\\Windows"])])),
    ("download and execute", "execution", "T1105", ("all", [
        ("any", ["api:URLDownloadToFile", "api:InternetOpenUrl",
                 "api:WinHttpSendRequest", "api:HttpSendRequest"]),
        ("any", ["api:CreateProcess", "api:ShellExecute", "api:WinExec",
                 "string:powershell|cmd\\.exe"])])),
    ("HTTP C2 channel surface", "c2", "T1071.001", ("all", [
        ("any", ["api:InternetOpen", "api:WinHttpOpen"]),
        ("any", ["api:HttpSendRequest", "api:WinHttpSendRequest",
                 "api:InternetReadFile", "api:WinHttpReadData"])])),
    ("socket C2 channel surface", "c2", "T1095", ("all", [
        ("any", ["api:WSAStartup", "api:socket"]),
        _api("connect"),
        ("any", ["api:send", "api:recv", "api:WSASend", "api:WSARecv"])])),
    ("anti-debug checks", "defense-evasion", "T1622", ("any", [
        ("all", [_api("IsDebuggerPresent", "CheckRemoteDebuggerPresent",
                      "NtQueryInformationProcess"),
                 ("any", ["pattern:T1622", "api:OutputDebugString",
                          "api:GetTickCount"])]),
        ("all", ["api:ptrace", "string:PTRACE_TRACEME|TracerPid"])])),
    ("sandbox timing evasion", "defense-evasion", "T1497.003", ("all", [
        ("any", ["api:Sleep", "api:GetTickCount", "api:QueryPerformanceCounter"]),
        ("any", ["pattern:T1497.003", "pattern:T1497.001",
                 "string:vmware|virtualbox|sandbox|qemu"])])),
    ("dynamic API resolution", "defense-evasion", "T1129", ("all", [
        _api("LoadLibrary", "LdrLoadDll", "dlopen"),
        _api("GetProcAddress", "dlsym")])),
    ("unpacking / deobfuscation surface", "defense-evasion", "T1140",
     ("all", [
         ("any", ["api:VirtualAlloc", "api:VirtualProtect", "api:mprotect"]),
         ("any", ["trait:wx-section", "trait:high-entropy-section",
                  "trait:xor-strings", "trait:packer"])])),
    ("impact: recovery inhibition", "impact", "T1490", ("any", [
        "string:vssadmin.*delete\\s+shadows",
        "string:bcdedit.*recoveryenabled\\s+no",
        "string:wbadmin\\s+delete\\s+catalog"])),
    ("encryption with impact indicators", "impact", "T1486", ("all", [
        ("any", ["api:CryptEncrypt", "api:CryptGenKey", "api:BCryptEncrypt"]),
        ("any", ["string:vssadmin|ransom|decrypt|\\.locked|your files",
                 "api:FindFirstFile"])])),
    ("system discovery", "discovery", "T1082", ("all", [
        ("any", ["api:GetComputerName", "api:GetSystemInfo",
                 "api:GlobalMemoryStatus", "api:GetVersionEx"]),
        ("any", ["api:GetUserName", "api:GetAdaptersInfo",
                 "api:GetCurrentProcessId", "string:whoami|systeminfo"])])),
    ("encoded PowerShell execution", "execution", "T1059.001", ("any", [
        "string:powershell(\\.exe)?\\s+.*-(enc|encodedcommand|e)\\b",
        ("all", ["string:powershell", "api:CreateProcess"])])),
    ("macOS launch agent persistence", "persistence", "T1543.001",
     ("all", [
         "string:Library/(LaunchAgents|LaunchDaemons)/",
         ("any", ["string:launchctl\\s+(load|bootstrap)",
                  "api:system", "api:posix_spawn"])])),
    ("macOS shell / AppleScript execution", "execution", "T1059.002",
     ("all", [
         ("any", ["api:system", "api:popen", "api:posix_spawn"]),
         "string:osascript|/bin/(sh|bash)|launchctl"])),
    ("macOS keychain access", "credential-access", "T1555.001",
     ("all", [
         _api("SecItemCopyMatching", "SecKeychainFindGenericPassword"),
         ("any", ["string:keychain|password|credential",
                  "trait:macho"])])),
    (".NET download and execute", "execution", "T1105", ("all", [
        "trait:dotnet",
        ("any", ["string:DownloadString|DownloadFile|DownloadData",
                 "string:System\\.Net\\.WebClient|HttpClient"]),
        ("any", ["string:Process\\.Start|powershell|cmd\\.exe",
                 "string:Assembly\\.(Load|LoadFrom)"])])),
    (".NET reflective assembly loading", "defense-evasion", "T1620",
     ("all", [
         "trait:dotnet",
         "string:Assembly\\.(Load|LoadFrom|LoadFile)",
         ("any", ["string:FromBase64String|DownloadString|DownloadData",
                  "trait:constructed-strings", "trait:xor-strings"])])),
]


def _traits(report: dict) -> dict[str, str]:
    traits: dict[str, str] = {}
    obfuscation = report.get("obfuscation") or {}
    if obfuscation.get("packers"):
        traits["packer"] = "packer lead: " + ", ".join(
            p["name"] for p in obfuscation["packers"])
    if obfuscation.get("xor_strings"):
        traits["xor-strings"] = (f"{len(obfuscation['xor_strings'])} XOR "
                                 "string candidate(s)")
    if report.get("dotnet"):
        dotnet = report["dotnet"]
        assembly = (dotnet.get("assembly") or {}).get("name") or "?"
        traits["dotnet"] = f".NET assembly {assembly}"
    if report.get("format") == "Mach-O":
        traits["macho"] = "Mach-O binary"
    constructed = (report.get("constructed_strings") or {}).get("strings")
    if constructed:
        traits["constructed-strings"] = (
            f"{len(constructed)} constructed string candidate(s)")
    for sec in report.get("sections", []):
        if sec.get("executable") and sec.get("writable"):
            traits["wx-section"] = f"section {sec.get('name')} is W+X"
        if sec.get("entropy", 0) > 7.2 and sec.get("raw_size", 0) > 1024:
            traits["high-entropy-section"] = (
                f"section {sec.get('name')} entropy {sec['entropy']}")
    return traits


def _normalize_api(name: str) -> str:
    """RegSetValueExW / CreateProcessA -> regsetvalue / createprocess."""
    lowered = name.lstrip("_").split("@")[0].split("$")[0].lower()
    for suffix in ("exw", "exa", "ex", "w", "a"):
        if lowered.endswith(suffix) and len(lowered) > len(suffix) + 3:
            return lowered[:-len(suffix)]
    return lowered


def _features(report: dict) -> dict:
    apis: dict[str, str] = {}
    for imp in report.get("imports", []):
        label = f"{imp['library']}!{imp['function']}" if imp.get("library") \
            else imp["function"]
        apis[imp["function"].lstrip("_").lower()] = label
        apis[_normalize_api(imp["function"])] = label
    strings = [item["text"] for item in report.get("strings", [])]
    strings += [hit["text"] for hit in
                (report.get("obfuscation") or {}).get("xor_strings", [])]
    strings += [hit["text"] for hit in
                (report.get("constructed_strings") or {}).get("strings", [])]
    dotnet = report.get("dotnet") or {}
    strings += [item["text"] for item in dotnet.get("user_strings", [])]
    strings += dotnet.get("member_refs", []) + dotnet.get("type_refs", [])
    disassembly = report.get("disassembly") or {}
    return {
        "apis": apis, "strings": strings, "traits": _traits(report),
        "patterns": {p["technique"]: f"{p['pattern']} at {p['address']}"
                     for p in disassembly.get("patterns", [])},
        "calls": {c["function"].lower():
                  f"call to {c['function']} at {c['address']}"
                  for c in disassembly.get("api_calls", [])},
    }


def _match(feature: str, features: dict) -> str | None:
    kind, _, value = feature.partition(":")
    if kind == "api":
        return features["apis"].get(value.lower()) or \
            features["apis"].get(_normalize_api(value))
    if kind == "call":
        return features["calls"].get(value.lower())
    if kind == "pattern":
        return features["patterns"].get(value)
    if kind == "trait":
        return features["traits"].get(value)
    if kind == "string":
        pattern = re.compile(value, re.I)
        for text in features["strings"]:
            if pattern.search(text):
                return text[:200]
    return None


def _evaluate(node, features: dict) -> tuple[bool, list[str], int, int]:
    """Return (matched, evidence, matched_leaves, total_leaves)."""
    if isinstance(node, str):
        evidence = _match(node, features)
        return (evidence is not None,
                [evidence] if evidence else [], 1 if evidence else 0, 1)
    logic, children = node
    results = [_evaluate(child, features) for child in children]
    evidence = [item for _, items, _, _ in results for item in items]
    matched = sum(r[2] for r in results)
    total = sum(r[3] for r in results)
    if logic == "all":
        return all(r[0] for r in results), evidence, matched, total
    return any(r[0] for r in results), evidence, matched, total


def deep_capabilities(report: dict) -> list[dict]:
    """Evaluate every rule; return matched rules with evidence."""
    features = _features(report)
    found = []
    for name, namespace, technique, logic in RULES:
        matched, evidence, matched_leaves, total = _evaluate(logic, features)
        if matched:
            found.append({
                "rule": name, "namespace": namespace, "technique": technique,
                "evidence": sorted(set(evidence))[:20],
                "matched_features": matched_leaves, "total_features": total,
                "note": "Capability lead with evidence; not a verdict or "
                        "attribution."})
    return sorted(found, key=lambda r: (r["technique"], r["rule"]))
