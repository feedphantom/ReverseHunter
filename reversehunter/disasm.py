"""Lightweight disassembly of entry point and exported functions.

Uses Capstone when installed; degrades to ``available: False`` otherwise so
the rest of triage keeps working. Bytes are only decoded, never executed.
Call sites and string references are leads with addresses as evidence, not
proof that a path runs. This is not a decompiler: use Ghidra for deep work.
"""
from __future__ import annotations

import re

MAX_REGIONS = 17          # entry point + up to 16 exports
MAX_REGION_BYTES = 1024
MAX_INSTRUCTIONS = 400    # per region

SENSITIVE_APIS = {
    "virtualallocex", "writeprocessmemory", "createremotethread",
    "ntcreatethreadex", "queueuserapc", "setwindowshookex",
    "getasynckeystate", "urldownloadtofile", "internetopenurl",
    "httpsendrequest", "winhttpsendrequest", "shellexecute", "createprocess",
    "winexec", "regsetvalue", "createservice", "cryptencrypt",
    "isdebuggerpresent", "checkremotedebuggerpresent", "loadlibrary",
    "getprocaddress", "virtualprotect", "ntunmapviewofsection",
    "setthreadcontext", "resumethread", "minidumpwritedump", "openprocess",
    "ptrace", "execve", "mprotect", "socket", "connect",
}

# Instruction patterns worth surfacing wherever they appear in a region.
PATTERNS = [
    ({"rdtsc", "rdtscp"}, "timing instruction (rdtsc)", "T1497.003"),
    ({"int3"}, "breakpoint instruction (int3)", "T1622"),
    ({"cpuid"}, "CPU identification (cpuid)", "T1497.001"),
    ({"in", "out"}, "port I/O instruction", "T1497.001"),
    ({"syscall", "sysenter", "int"}, "direct system call", "T1106"),
]

_PE_MACHINES = {0x8664: ("x86_64", 64), 0x14C: ("x86", 32),
                0xAA64: ("aarch64", 64), 0x1C0: ("arm", 32),
                0x1C4: ("arm", 32)}
_ELF_MACHINES = {62: "x86_64", 3: "x86", 183: "aarch64", 40: "arm",
                 243: "riscv64", 8: "mips", 20: "ppc", 21: "ppc64"}


def _capstone(arch: str):
    try:
        import capstone
    except ImportError:
        return None
    modes = {
        "x86_64": (capstone.CS_ARCH_X86, capstone.CS_MODE_64),
        "x86": (capstone.CS_ARCH_X86, capstone.CS_MODE_32),
        "aarch64": (capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN),
        "arm": (capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM),
    }
    if arch not in modes:
        return None
    engine = capstone.Cs(*modes[arch])
    engine.detail = True
    return engine


def _arch_of(report: dict) -> str:
    header = report.get("header", {})
    if report["format"] == "PE":
        machine = header.get("machine", "")
        try:
            code = int(machine, 16) if isinstance(machine, str) else machine
        except ValueError:
            code = 0
        return _PE_MACHINES.get(code, ("x86_64" if header.get("pe32_plus")
                                       else "x86", 0))[0]
    if report["format"] == "ELF":
        return _ELF_MACHINES.get(header.get("machine", 0), "unknown")
    if report["format"] == "Mach-O":
        return {"x86_64": "x86_64", "i386": "x86", "arm64": "aarch64",
                "arm64e": "aarch64", "arm": "arm"}.get(
                    header.get("cpu", ""), "unknown")
    return "unknown"


def _rva_to_offset(sections: list[dict], rva: int) -> int:
    for sec in sections:
        base = sec.get("virtual_address") or 0
        span = max(sec.get("virtual_size") or 0, sec.get("raw_size") or 0)
        if base <= rva < base + span:
            return sec["raw_offset"] + (rva - base)
    return -1


def _regions(data: bytes, report: dict) -> list[dict]:
    """Entry point + exports as {label, va, offset} decode regions."""
    sections = report["sections"]
    header = report.get("header", {})
    image_base = header.get("image_base", 0) if report["format"] == "PE" else 0
    regions = []
    if report["format"] == "Mach-O" and header.get("entry_offset"):
        # LC_MAIN entryoff is already an absolute file offset here.
        regions.append({"label": "entry point",
                        "va": header.get("entry_va")
                        or header["entry_offset"],
                        "offset": header["entry_offset"]})
    entry_rva = header.get("entry_rva") if report["format"] == "PE" \
        else header.get("entry")
    if entry_rva:
        offset = _rva_to_offset(sections, entry_rva - image_base
                                if report["format"] == "ELF" and entry_rva > 0x100000
                                else entry_rva)
        if offset < 0 and entry_rva < len(data):
            offset = entry_rva
        if 0 <= offset < len(data):
            regions.append({"label": "entry point",
                            "va": image_base + entry_rva
                            if report["format"] == "PE" else entry_rva,
                            "offset": offset})
    for export in report.get("exports", [])[:MAX_REGIONS - 1]:
        rva = export.get("rva") or 0
        if not rva:
            continue
        offset = _rva_to_offset(sections, rva)
        if offset < 0 and rva < len(data):
            offset = rva
        if 0 <= offset < len(data):
            regions.append({"label": f"export {export['name']}",
                            "va": image_base + rva
                            if report["format"] == "PE" else rva,
                            "offset": offset})
    return regions[:MAX_REGIONS]


def _operand_target(insn) -> int | None:
    """Absolute target of a rip-relative or immediate memory operand."""
    for operand in insn.operands:
        if operand.type == 3:  # CS_OP_MEM
            mem = operand.mem
            # x86 rip-relative: base register name is 'rip'/'eip'
            try:
                base_name = insn.reg_name(mem.base) if mem.base else ""
            except Exception:
                base_name = ""
            if base_name in ("rip", "eip"):
                return insn.address + insn.size + mem.disp
            if not mem.base and not mem.index and mem.disp:
                return mem.disp
        elif operand.type == 2:  # CS_OP_IMM
            return operand.imm
    return None


def disassemble(data: bytes, report: dict) -> dict:
    """Decode entry/exports; resolve IAT calls and string references."""
    arch = _arch_of(report)
    engine = _capstone(arch)
    if engine is None:
        return {"available": False, "arch": arch, "regions": [],
                "api_calls": [], "string_refs": [], "patterns": [],
                "reason": "Capstone not installed or architecture unsupported"}
    header = report.get("header", {})
    image_base = header.get("image_base", 0) if report["format"] == "PE" else 0
    iat = {}
    for imp in report["imports"]:
        if imp.get("iat_rva") is not None:
            iat[image_base + imp["iat_rva"]] = imp
    # VA -> string text, for lea/mov reference resolution (PE and ELF alike:
    # section virtual addresses already carry the load address for ELF).
    string_by_va = {}
    for item in report["strings"]:
        for sec in report["sections"]:
            start = sec.get("raw_offset", 0)
            if start <= item["offset"] < start + (sec.get("raw_size") or 0):
                va = image_base + (sec.get("virtual_address") or 0) \
                    + (item["offset"] - start)
                string_by_va[va] = item["text"]
                break
    api_calls, string_refs, patterns, regions_out = [], [], [], []
    for region in _regions(data, report):
        blob = data[region["offset"]:region["offset"] + MAX_REGION_BYTES]
        instructions = []
        for insn in engine.disasm(blob, region["va"]):
            instructions.append({
                "address": hex(insn.address), "offset": region["offset"]
                + (insn.address - region["va"]),
                "mnemonic": insn.mnemonic, "operands": insn.op_str,
                "bytes": insn.bytes.hex()})
            if len(instructions) >= MAX_INSTRUCTIONS:
                break
            target = _operand_target(insn)
            if insn.mnemonic in ("call", "jmp") and target in iat:
                imp = iat[target]
                api_calls.append({
                    "address": hex(insn.address), "region": region["label"],
                    "library": imp["library"], "function": imp["function"],
                    "sensitive": imp["function"].lower().rstrip("aw")
                    in SENSITIVE_APIS or imp["function"].lower()
                    in SENSITIVE_APIS})
            if target in string_by_va and insn.mnemonic in (
                    "lea", "mov", "push", "adrp", "add"):
                string_refs.append({
                    "address": hex(insn.address), "region": region["label"],
                    "string": string_by_va[target][:200]})
            for mnemonics, label, technique in PATTERNS:
                if insn.mnemonic in mnemonics and not (
                        insn.mnemonic == "int" and "3" in insn.op_str):
                    patterns.append({"address": hex(insn.address),
                                     "region": region["label"],
                                     "pattern": label, "technique": technique,
                                     "instruction": f"{insn.mnemonic} "
                                                    f"{insn.op_str}".strip()})
                    break
        regions_out.append({"label": region["label"], "va": hex(region["va"]),
                            "offset": region["offset"],
                            "instructions": instructions})
    return {"available": True, "arch": arch, "regions": regions_out,
            "api_calls": api_calls[:500], "string_refs": string_refs[:500],
            "patterns": patterns[:500],
            "note": "Decoded bytes only; nothing was executed. Call sites "
                    "and references are leads, not proof a path runs."}
