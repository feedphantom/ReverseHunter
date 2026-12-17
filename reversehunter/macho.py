"""Bounds-checked Mach-O parser (thin and fat, 32- and 64-bit).

The sample is never executed, loaded or mapped; this only reads header,
load-command, segment/section and symbol-table bytes. Imported symbols come
from LC_SYMTAB undefined externals (with the two-level-namespace library
ordinal when present). Dyld bind-opcode imports (LC_DYLD_INFO) are reported
as present but not decoded -- a stated limit, not a silent gap.
"""
from __future__ import annotations

import math
import struct
from collections import Counter

MAX_SLICES = 32
MAX_COMMANDS = 512
MAX_SECTIONS = 512
MAX_SYMBOLS = 2000
MAX_EXPORTS = 1024
MAX_LIBRARIES = 256

# magic bytes as stored in the file -> (kind, endian, bits)
_MAGICS = {
    b"\xfe\xed\xfa\xce": ("thin", ">", 32),   # MH_MAGIC
    b"\xce\xfa\xed\xfe": ("thin", "<", 32),   # MH_CIGAM
    b"\xfe\xed\xfa\xcf": ("thin", ">", 64),   # MH_MAGIC_64
    b"\xcf\xfa\xed\xfe": ("thin", "<", 64),   # MH_CIGAM_64
    b"\xca\xfe\xba\xbe": ("fat", ">", 32),    # FAT_MAGIC
    b"\xbe\xba\xfe\xca": ("fat", "<", 32),    # FAT_CIGAM
    b"\xca\xfe\xba\xbf": ("fat", ">", 64),    # FAT_MAGIC_64
    b"\xbf\xba\xfe\xca": ("fat", "<", 64),    # FAT_CIGAM_64
}

CPU_NAMES = {
    7: "i386", 0x01000007: "x86_64", 12: "arm", 0x0100000C: "arm64",
    0x0200000C: "arm64_32", 18: "ppc", 0x01000012: "ppc64",
    9: "armv7", 0x0100000D: "arm64e",
}
FILETYPES = {
    1: "object", 2: "execute", 3: "fvmlib", 4: "core", 5: "preload",
    6: "dylib", 7: "dylinker", 8: "bundle", 9: "dylib-stub",
    10: "dsym", 11: "kext",
}
PLATFORMS = {1: "macos", 2: "ios", 3: "tvos", 4: "watchos",
             6: "maccatalyst", 7: "ios-simulator", 8: "tvos-simulator",
             9: "watchos-simulator", 10: "driverkit", 11: "visionos"}

LC_SEGMENT = 0x1
LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xB
LC_LOAD_DYLIB = 0xC
LC_ID_DYLIB = 0xD
LC_LOAD_DYLINKER = 0xE
LC_UUID = 0x1B
LC_RPATH = 0x8000001C
LC_CODE_SIGNATURE = 0x1D
LC_SEGMENT_64 = 0x19
LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x1F
LC_LAZY_LOAD_DYLIB = 0x20
LC_LOAD_UPWARD_DYLIB = 0x80000023
LC_MAIN = 0x80000028
LC_VERSION_MIN_MACOSX = 0x24
LC_SOURCE_VERSION = 0x2A
LC_BUILD_VERSION = 0x32
LC_DYLD_INFO = 0x22
LC_DYLD_INFO_ONLY = 0x80000022
LC_FUNCTION_STARTS = 0x26
_DYLIB_COMMANDS = {LC_LOAD_DYLIB: "load", LC_ID_DYLIB: "id",
                   LC_LOAD_WEAK_DYLIB: "weak", LC_REEXPORT_DYLIB: "reexport",
                   LC_LAZY_LOAD_DYLIB: "lazy",
                   LC_LOAD_UPWARD_DYLIB: "upward"}

# section flags
_S_ATTR_PURE_INSTRUCTIONS = 0x80000000
_S_ATTR_SOME_INSTRUCTIONS = 0x00000400


def is_macho(data: bytes) -> bool:
    return data[:4] in _MAGICS


def _entropy(blob: bytes) -> float:
    if not blob:
        return 0.0
    counts = Counter(blob)
    total = len(blob)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


def _fixed_name(raw: bytes) -> str:
    return raw.split(b"\x00")[0].decode("utf-8", "replace")


def _cstring(data: bytes, offset: int, end: int, limit: int = 512) -> str:
    if offset < 0 or offset >= end or offset >= len(data):
        return ""
    stop = data.find(b"\x00", offset, min(end, len(data), offset + limit))
    if stop < 0:
        stop = min(end, len(data), offset + limit)
    return data[offset:stop].decode("utf-8", "replace")


def _version(value: int) -> str:
    return f"{value >> 16}.{(value >> 8) & 0xFF}.{value & 0xFF}"


def _parse_thin(data: bytes, base: int, limit: int) -> dict:
    """Parse one thin slice at ``base``; ``limit`` is its exclusive end."""
    kind, en, bits = _MAGICS[data[base:base + 4]]
    assert kind == "thin"
    result: dict = {"sections": [], "imports": [], "exports": [],
                    "warnings": [], "segments": [], "libraries": [],
                    "bits": bits, "endian": "little" if en == "<" else "big",
                    "slice_offset": base, "slice_size": limit - base}
    header_size = 32 if bits == 64 else 28
    if base + header_size > limit or base + header_size > len(data):
        result["warnings"].append("Truncated Mach-O header")
        return result
    (_magic, cputype, cpusub, filetype, ncmds, sizeofcmds,
     flags) = struct.unpack_from(en + "IiiIIII", data, base)
    cputype &= 0xFFFFFFFF
    result.update(cpu=CPU_NAMES.get(cputype, hex(cputype)),
                  cpu_type=cputype, cpu_subtype=cpusub & 0xFF,
                  filetype=FILETYPES.get(filetype, str(filetype)),
                  flags=hex(flags), num_commands=ncmds)
    if ncmds > MAX_COMMANDS:
        result["warnings"].append(
            f"Load-command count {ncmds} exceeds cap {MAX_COMMANDS}; "
            "only the first commands were read")
    commands_end = base + header_size + sizeofcmds
    if commands_end > limit:
        result["warnings"].append(
            "Load commands run past the end of the slice (truncated?)")
        commands_end = limit
    symtab = None
    offset = base + header_size
    for _ in range(min(ncmds, MAX_COMMANDS)):
        if offset + 8 > commands_end or offset + 8 > len(data):
            result["warnings"].append("Truncated load-command table")
            break
        cmd, cmdsize = struct.unpack_from(en + "II", data, offset)
        if cmdsize < 8 or offset + cmdsize > limit:
            result["warnings"].append(
                f"Load command {hex(cmd)} has invalid size {cmdsize}")
            break
        body = offset
        try:
            if cmd in (LC_SEGMENT, LC_SEGMENT_64):
                _segment(data, result, body, cmd, cmdsize, en, bits,
                         base, limit)
            elif cmd == LC_SYMTAB and cmdsize >= 24:
                symtab = struct.unpack_from(en + "IIII", data, body + 8)
            elif cmd == LC_DYSYMTAB and cmdsize >= 80:
                vals = struct.unpack_from(en + "18I", data, body + 8)
                result["indirect_symbols"] = vals[14]  # nindirectsyms
            elif cmd in _DYLIB_COMMANDS and cmdsize >= 24:
                name_off, _ts, cur, compat = struct.unpack_from(
                    en + "IIII", data, body + 8)
                name = _cstring(data, body + name_off, body + cmdsize)
                if name and len(result["libraries"]) < MAX_LIBRARIES:
                    result["libraries"].append({
                        "name": name, "kind": _DYLIB_COMMANDS[cmd],
                        "current_version": _version(cur),
                        "compatibility_version": _version(compat)})
            elif cmd in (LC_RPATH, LC_LOAD_DYLINKER) and cmdsize >= 12:
                name_off = struct.unpack_from(en + "I", data, body + 8)[0]
                value = _cstring(data, body + name_off, body + cmdsize)
                key = "rpaths" if cmd == LC_RPATH else "dylinker"
                if key == "rpaths":
                    result.setdefault("rpaths", []).append(value)
                else:
                    result["dylinker"] = value
            elif cmd == LC_UUID and cmdsize >= 24:
                raw = data[body + 8:body + 24]
                result["uuid"] = "-".join(
                    [raw[:4].hex(), raw[4:6].hex(), raw[6:8].hex(),
                     raw[8:10].hex(), raw[10:16].hex()]).upper()
            elif cmd == LC_MAIN and cmdsize >= 24:
                entryoff, stacksize = struct.unpack_from(
                    en + "QQ", data, body + 8)
                result["entry_offset"] = base + entryoff
                result["entry_file_offset"] = entryoff
                result["stack_size"] = stacksize
            elif cmd == LC_CODE_SIGNATURE and cmdsize >= 16:
                dataoff, datasize = struct.unpack_from(
                    en + "II", data, body + 8)
                result["code_signature"] = {
                    "offset": base + dataoff, "size": datasize,
                    "within_slice": base + dataoff + datasize <= limit}
            elif cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64) \
                    and cmdsize >= 20:
                cryptoff, cryptsize, cryptid = struct.unpack_from(
                    en + "III", data, body + 8)
                result["encryption"] = {"offset": base + cryptoff,
                                        "size": cryptsize,
                                        "cryptid": cryptid,
                                        "encrypted": bool(cryptid)}
            elif cmd == LC_BUILD_VERSION and cmdsize >= 24:
                platform, minos, sdk = struct.unpack_from(
                    en + "III", data, body + 8)
                result["build_version"] = {
                    "platform": PLATFORMS.get(platform, str(platform)),
                    "min_os": _version(minos), "sdk": _version(sdk)}
            elif cmd == LC_VERSION_MIN_MACOSX and cmdsize >= 16:
                version, sdk = struct.unpack_from(en + "II", data, body + 8)
                result["build_version"] = {"platform": "macos",
                                           "min_os": _version(version),
                                           "sdk": _version(sdk)}
            elif cmd in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
                result["dyld_bind_opcodes"] = True
            elif cmd == LC_FUNCTION_STARTS and cmdsize >= 16:
                dataoff, datasize = struct.unpack_from(
                    en + "II", data, body + 8)
                result["function_starts"] = {"offset": base + dataoff,
                                             "size": datasize}
        except struct.error:
            result["warnings"].append(
                f"Truncated load command {hex(cmd)}")
            break
        offset += cmdsize
    if symtab is not None:
        _symbols(data, result, symtab, en, bits, base, limit)
    if result.get("dyld_bind_opcodes") and not result["imports"]:
        result["warnings"].append(
            "Imports may be bound via dyld bind opcodes, which this "
            "parser reports but does not decode")
    # Entry VA: __TEXT vmaddr + LC_MAIN file offset (entryoff is relative
    # to the start of the __TEXT segment / file for executables).
    if "entry_offset" in result:
        text_seg = next((s for s in result["segments"]
                         if s["name"] == "__TEXT"), None)
        if text_seg is not None:
            result["entry_va"] = (text_seg["vmaddr"]
                                  + result["entry_file_offset"]
                                  - text_seg["file_offset"])
    return result


def _segment(data, result, body, cmd, cmdsize, en, bits, base, limit):
    if bits == 64:
        if cmdsize < 72:
            result["warnings"].append("Truncated LC_SEGMENT_64")
            return
        segname = _fixed_name(data[body + 8:body + 24])
        vmaddr, vmsize, fileoff, filesize = struct.unpack_from(
            en + "QQQQ", data, body + 24)
        maxprot, initprot, nsects, segflags = struct.unpack_from(
            en + "IIII", data, body + 56)
        sect_off, sect_size = body + 72, 80
    else:
        if cmdsize < 56:
            result["warnings"].append("Truncated LC_SEGMENT")
            return
        segname = _fixed_name(data[body + 8:body + 24])
        vmaddr, vmsize, fileoff, filesize = struct.unpack_from(
            en + "IIII", data, body + 24)
        maxprot, initprot, nsects, segflags = struct.unpack_from(
            en + "IIII", data, body + 40)
        sect_off, sect_size = body + 56, 68
    result["segments"].append({
        "name": segname, "vmaddr": vmaddr, "vmsize": vmsize,
        "file_offset": fileoff, "file_size": filesize,
        "max_prot": maxprot, "init_prot": initprot,
        "readable": bool(initprot & 1), "writable": bool(initprot & 2),
        "executable": bool(initprot & 4), "flags": hex(segflags),
        "num_sections": nsects})
    for i in range(min(nsects, MAX_SECTIONS)):
        off = sect_off + i * sect_size
        if off + sect_size > body + cmdsize or off + sect_size > len(data):
            result["warnings"].append(
                f"Truncated section table in segment {segname}")
            break
        sectname = _fixed_name(data[off:off + 16])
        sect_seg = _fixed_name(data[off + 16:off + 32])
        if bits == 64:
            addr, size = struct.unpack_from(en + "QQ", data, off + 32)
            soffset, _align, _reloff, _nreloc, sflags = \
                struct.unpack_from(en + "IIIII", data, off + 48)
        else:
            addr, size, soffset, _align, _reloff, _nreloc, sflags = \
                struct.unpack_from(en + "IIIIIII", data, off + 32)
        raw_off = base + soffset if size and soffset else base + soffset
        blob = b""
        if size and 0 <= raw_off < len(data):
            if raw_off + size > limit:
                result["warnings"].append(
                    f"Section {sect_seg},{sectname} runs past the end "
                    "of the slice (truncated?)")
            blob = data[raw_off:min(raw_off + size, limit, len(data))]
        result["sections"].append({
            "name": f"{sect_seg},{sectname}" if sect_seg else sectname,
            "segment": sect_seg, "section": sectname,
            "virtual_address": addr, "virtual_size": size,
            "raw_size": size, "raw_offset": raw_off,
            "entropy": round(_entropy(blob), 3),
            "executable": bool(sflags & (_S_ATTR_PURE_INSTRUCTIONS
                                         | _S_ATTR_SOME_INSTRUCTIONS))
            or bool(initprot & 4) and sectname == "__text",
            "writable": bool(initprot & 2),
            "flags": hex(sflags)})


def _symbols(data, result, symtab, en, bits, base, limit):
    symoff, nsyms, stroff, strsize = symtab
    entry_size = 16 if bits == 64 else 12
    strtab_start, strtab_end = base + stroff, base + stroff + strsize
    if base + symoff > limit or strtab_start > limit:
        result["warnings"].append("Symbol/string table outside the slice")
        return
    if base + symoff + nsyms * entry_size > limit or strtab_end > limit:
        result["warnings"].append(
            "Symbol/string table truncated; reading what fits")
    # Two-level namespace: n_desc high byte is the library ordinal
    # (1-based into the load-dylib commands, excluding LC_ID_DYLIB).
    load_libs = [lib["name"] for lib in result["libraries"]
                 if lib["kind"] != "id"]
    readable = max(0, (min(limit, len(data)) - (base + symoff))
                   // entry_size)
    for i in range(min(nsyms, readable, MAX_SYMBOLS + MAX_EXPORTS)):
        off = base + symoff + i * entry_size
        try:
            if bits == 64:
                n_strx, n_type, n_sect, n_desc, n_value = \
                    struct.unpack_from(en + "IBBhQ", data, off)
            else:
                n_strx, n_type, n_sect, n_desc, n_value = \
                    struct.unpack_from(en + "IBBhI", data, off)
        except struct.error:
            result["warnings"].append("Truncated symbol table entry")
            break
        if not n_strx:
            continue
        name = _cstring(data, strtab_start + n_strx, strtab_end)
        if not name:
            continue
        n_desc &= 0xFFFF
        is_undef = (n_type & 0x0E) == 0x00
        is_ext = bool(n_type & 0x01)
        if is_undef and is_ext:
            ordinal = (n_desc >> 8) & 0xFF
            library = ""
            if 1 <= ordinal <= len(load_libs):
                library = load_libs[ordinal - 1]
            if len(result["imports"]) < MAX_SYMBOLS:
                result["imports"].append(
                    {"library": library, "function": name,
                     "library_ordinal": ordinal or None})
        elif is_ext and n_value:
            if len(result["exports"]) < MAX_EXPORTS:
                result["exports"].append(
                    {"name": name, "rva": n_value, "section": n_sect})
    if nsyms > MAX_SYMBOLS + MAX_EXPORTS:
        result["warnings"].append(
            f"Symbol count {nsyms} exceeds cap; list truncated")


def parse_macho(data: bytes) -> dict:
    """Parse a thin or fat Mach-O into the common report shape."""
    kind, en, fat_bits = _MAGICS[data[:4]]
    if kind == "thin":
        thin = _parse_thin(data, 0, len(data))
        detail = {k: thin[k] for k in
                  ("cpu", "bits", "endian", "filetype", "libraries",
                   "segments", "slice_offset", "slice_size")
                  if k in thin}
        for key in ("uuid", "code_signature", "encryption", "rpaths",
                    "dylinker", "build_version", "dyld_bind_opcodes",
                    "indirect_symbols", "function_starts"):
            if key in thin:
                detail[key] = thin[key]
        detail["fat"] = False
        return {"format": "Mach-O", "sections": thin["sections"],
                "imports": thin["imports"], "exports": thin["exports"],
                "warnings": thin["warnings"], "detail": detail,
                "header": {k: thin[k] for k in
                           ("cpu", "cpu_type", "bits", "endian",
                            "filetype", "flags", "num_commands",
                            "entry_offset", "entry_va", "stack_size")
                           if k in thin}}
    # Fat: header + per-slice fat_arch / fat_arch_64 records.
    warnings: list[str] = []
    if len(data) < 8:
        return {"format": "Mach-O", "sections": [], "imports": [],
                "exports": [], "warnings": ["Truncated fat header"],
                "detail": {"fat": True, "slices": []}, "header": {}}
    nfat = struct.unpack_from(en + "I", data, 4)[0]
    if nfat > MAX_SLICES:
        warnings.append(f"Fat slice count {nfat} exceeds cap "
                        f"{MAX_SLICES}; extra slices ignored")
    arch_size = 32 if fat_bits == 64 else 20
    slices, sections, imports, exports = [], [], [], []
    seen_imports: set[tuple[str, str]] = set()
    for i in range(min(nfat, MAX_SLICES)):
        off = 8 + i * arch_size
        if off + arch_size > len(data):
            warnings.append("Truncated fat architecture table")
            break
        if fat_bits == 64:
            cputype, cpusub, slice_off, slice_size, align, _res = \
                struct.unpack_from(en + "iiQQII", data, off)
        else:
            cputype, cpusub, slice_off, slice_size, align = \
                struct.unpack_from(en + "iiIII", data, off)
        cputype &= 0xFFFFFFFF
        arch = CPU_NAMES.get(cputype, hex(cputype))
        if slice_off >= len(data) or slice_off + 4 > len(data):
            warnings.append(f"Fat slice {arch} offset outside the file")
            continue
        slice_end = min(slice_off + slice_size, len(data))
        if slice_off + slice_size > len(data):
            warnings.append(f"Fat slice {arch} truncated")
        if data[slice_off:slice_off + 4] not in _MAGICS or \
                _MAGICS[data[slice_off:slice_off + 4]][0] != "thin":
            warnings.append(f"Fat slice {arch} is not a thin Mach-O")
            continue
        thin = _parse_thin(data, slice_off, slice_end)
        warnings.extend(f"[{arch}] {w}" for w in thin["warnings"])
        slices.append({
            "arch": arch, "cpu_subtype": cpusub & 0xFF,
            "offset": slice_off, "size": slice_size, "align": align,
            "bits": thin.get("bits"), "filetype": thin.get("filetype"),
            "uuid": thin.get("uuid"),
            "libraries": [lib["name"] for lib in thin["libraries"]],
            "segments": thin["segments"],
            "code_signature": thin.get("code_signature"),
            "encryption": thin.get("encryption")})
        for sec in thin["sections"]:
            sections.append({**sec, "arch": arch})
        for imp in thin["imports"]:
            key = (imp["library"], imp["function"])
            if key not in seen_imports:
                seen_imports.add(key)
                imports.append({**imp, "arch": arch})
        for exp in thin["exports"]:
            exports.append({**exp, "arch": arch})
    detail = {"fat": True, "slices": slices,
              "architectures": [s["arch"] for s in slices],
              "libraries": sorted({name for s in slices
                                   for name in s["libraries"]})}
    header = {"fat": True,
              "architectures": detail["architectures"],
              "cpu": slices[0]["arch"] if slices else "unknown",
              "bits": slices[0]["bits"] if slices else fat_bits}
    return {"format": "Mach-O", "sections": sections[:MAX_SECTIONS],
            "imports": imports[:MAX_SYMBOLS],
            "exports": exports[:MAX_EXPORTS], "warnings": warnings,
            "detail": detail, "header": header}
