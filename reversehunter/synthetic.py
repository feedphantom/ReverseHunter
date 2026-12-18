"""Inert synthetic PE/ELF/Mach-O/.NET builders for the demo and tests.

The bytes are structurally valid enough for the static parser but contain
no executable code: sections hold text and zero padding only.
"""
from __future__ import annotations

import struct

DEMO_STRINGS = [
    b"ReverseHunter synthetic demo - inert, never executed",
    b"https://gateway.example.test/beacon",
    b"192.0.2.42",
    b"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Demo",
    b"Global\\ReverseHunterDemoMutex",
    b"C:\\Users\\Demo\\AppData\\Local\\demo.dat",
    b"demo@example.test",
]


def synthetic_pe() -> bytes:
    """Minimal PE32+ with one .text and one .rdata section and imports."""
    e_lfanew = 0x80
    num_sections = 2
    opt_size = 240
    header_size = e_lfanew + 4 + 20 + opt_size + num_sections * 40
    text_rva, rdata_rva = 0x1000, 0x2000
    text_off = 0x200
    rdata_off = 0x400

    # .rdata layout: import descriptors, DLL name, ILT/IAT, hint/name entries, strings
    dll_name = b"KERNEL32.dll\x00"
    functions = [b"VirtualAllocEx", b"WriteProcessMemory", b"CreateRemoteThread",
                 b"IsDebuggerPresent", b"Sleep"]
    desc_off = 0
    dll_off = desc_off + 40
    ilt_off = dll_off + len(dll_name)
    ilt_off += ilt_off % 8
    iat_off = ilt_off + (len(functions) + 1) * 8
    names_off = iat_off + (len(functions) + 1) * 8
    name_rvas = []
    blob = bytearray()
    cursor = names_off
    for func in functions:
        entry = struct.pack("<H", 0) + func + b"\x00"
        if len(entry) % 2:
            entry += b"\x00"
        name_rvas.append(rdata_rva + cursor)
        blob += entry
        cursor += len(entry)
    strings_off = cursor
    strings_blob = b"\x00".join(DEMO_STRINGS) + b"\x00"
    rdata_size = strings_off + len(strings_blob)

    rdata = bytearray(rdata_size)
    struct.pack_into("<IIIII", rdata, desc_off, rdata_rva + ilt_off, 0, 0,
                     rdata_rva + dll_off, rdata_rva + iat_off)
    rdata[dll_off:dll_off + len(dll_name)] = dll_name
    for i, rva in enumerate(name_rvas):
        struct.pack_into("<Q", rdata, ilt_off + i * 8, rva)
        struct.pack_into("<Q", rdata, iat_off + i * 8, rva)
    rdata[names_off:names_off + len(blob)] = blob
    rdata[strings_off:strings_off + len(strings_blob)] = strings_blob

    text = b"\x90" * 64 + b"INERT DEMO TEXT SECTION\x00" + b"\x00" * 32
    data = bytearray(rdata_off + len(rdata))
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, e_lfanew)
    data[e_lfanew:e_lfanew + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", data, e_lfanew + 4, 0x8664, num_sections,
                     0, 0, 0, opt_size, 0x0022)
    opt = e_lfanew + 24
    struct.pack_into("<H", data, opt, 0x20B)
    struct.pack_into("<I", data, opt + 16, text_rva)  # AddressOfEntryPoint
    struct.pack_into("<Q", data, opt + 24, 0x140000000)  # ImageBase
    struct.pack_into("<I", data, opt + 108, 16)  # NumberOfRvaAndSizes
    struct.pack_into("<II", data, opt + 112 + 8, rdata_rva + desc_off, 40)
    sec = opt + opt_size
    for i, (name, vsize, vaddr, raw_size, raw_ptr, chars) in enumerate([
            (b".text", len(text), text_rva, 0x200, text_off, 0x60000020),
            (b".rdata", len(rdata), rdata_rva, 0x200, rdata_off, 0x40000040)]):
        off = sec + i * 40
        data[off:off + len(name)] = name
        struct.pack_into("<IIII", data, off + 8, vsize, vaddr, raw_size, raw_ptr)
        struct.pack_into("<I", data, off + 36, chars)
    data[text_off:text_off + len(text)] = text
    data[rdata_off:rdata_off + len(rdata)] = rdata
    assert header_size <= text_off
    return bytes(data)


def synthetic_elf() -> bytes:
    """Minimal ELF64 with .text, .rodata, .dynsym/.dynstr and .shstrtab."""
    strings_blob = b"\x00".join(DEMO_STRINGS) + b"\x00"
    dynstr = b"\x00socket\x00connect\x00ptrace\x00"
    sym_offsets = [1, 8, 16]
    shstr = b"\x00.text\x00.rodata\x00.dynsym\x00.dynstr\x00.shstrtab\x00"
    name_idx = {"text": 1, "rodata": 7, "dynsym": 15, "dynstr": 23, "shstrtab": 31}

    ehsize = 64
    text = b"\x90" * 32 + b"INERT DEMO\x00"
    dynsym = bytearray(24)  # null symbol
    for off in sym_offsets:
        dynsym += struct.pack("<IBBHQQ", off, 0x12, 0, 0, 0, 0)
    blobs = [b"", text, strings_blob, bytes(dynsym), dynstr, shstr]
    offsets, cursor = [], ehsize
    for blob in blobs:
        offsets.append(cursor)
        cursor += len(blob)
    shoff = cursor
    sections = [
        (0, 0, 0, 0, 0, 0, 0),
        (name_idx["text"], 1, 0x6, offsets[1], len(text), 0, 0),
        (name_idx["rodata"], 1, 0x2, offsets[2], len(strings_blob), 0, 0),
        (name_idx["dynsym"], 11, 0x2, offsets[3], len(dynsym), 4, 24),
        (name_idx["dynstr"], 3, 0x2, offsets[4], len(dynstr), 0, 0),
        (name_idx["shstrtab"], 3, 0, offsets[5], len(shstr), 0, 0),
    ]
    data = bytearray(shoff + len(sections) * 64)
    data[0:4] = b"\x7fELF"
    data[4], data[5], data[6] = 2, 1, 1
    struct.pack_into("<HHIQQQIHHHHHH", data, 16, 2, 0x3E, 1, 0, 0, shoff, 0,
                     ehsize, 0, 0, 64, len(sections), 5)
    for blob, off in zip(blobs, offsets, strict=False):
        data[off:off + len(blob)] = blob
    for i, (name_i, s_type, flags, offset, size, link, entsize) in enumerate(sections):
        struct.pack_into("<IIQQQQIIQQ", data, shoff + i * 64, name_i, s_type, flags,
                         0, offset, size, link, 0, 1, entsize)
    return bytes(data)


def _stack_string_bytes(text: bytes) -> bytes:
    """mov dword [rbp+disp8], imm32 chunks building ``text`` (inert bytes)."""
    out = bytearray()
    padded = text + b"\x00" * (-len(text) % 4)
    for i in range(0, len(padded), 4):
        out += b"\xc7\x45" + bytes([i]) + padded[i:i + 4]
    return bytes(out)


def _push_string_bytes(text: bytes) -> bytes:
    """push imm8 per byte, reverse order, as a compiler would emit."""
    return b"".join(b"\x6a" + bytes([b]) for b in reversed(text))


MACHO_DEMO_STRINGS = DEMO_STRINGS + [
    b"/Users/demo/Library/LaunchAgents/com.example.demo.plist",
    b"osascript -e 'display dialog demo'",
    b"launchctl bootstrap gui/501 demo.plist",
]


def synthetic_macho(cpu_type: int = 0x01000007) -> bytes:
    """Minimal Mach-O 64 executable: segments, dylibs, symtab, inert text.

    The __text bytes are NOPs plus stack/push string construction shapes
    for the constructed-string layer; nothing here is runnable code.
    """
    vmaddr = 0x100000000
    text = (b"\x90" * 16
            + _stack_string_bytes(b"https://stack.example.test/x")
            + _push_string_bytes(b"launchctl load demo")
            + b"\x90" * 16 + b"INERT DEMO TEXT\x00")
    cstring = b"\x00".join(MACHO_DEMO_STRINGS) + b"\x00"
    data_blob = b"INERT DEMO DATA\x00" + b"\x00" * 16
    imports = [("_socket", 1), ("_connect", 1), ("_ptrace", 1),
               ("_system", 1), ("_dlopen", 1), ("_dlsym", 1),
               ("_curl_easy_perform", 2)]
    strtab = b"\x00"
    name_offsets = {}
    for name, _ord in imports + [("_main", 0)]:
        name_offsets[name] = len(strtab)
        strtab += name.encode() + b"\x00"

    def dylib_cmd(cmd: int, name: bytes) -> bytes:
        size = (24 + len(name) + 1 + 7) & ~7
        blob = bytearray(size)
        struct.pack_into("<IIIIII", blob, 0, cmd, size, 24, 0,
                         0x10000, 0x10000)
        blob[24:24 + len(name)] = name
        return bytes(blob)

    def path_cmd(cmd: int, value: bytes) -> bytes:
        size = (12 + len(value) + 1 + 7) & ~7
        blob = bytearray(size)
        struct.pack_into("<III", blob, 0, cmd, size, 12)
        blob[12:12 + len(value)] = value
        return bytes(blob)

    # Layout placeholders first; offsets fixed once command size is known.
    header_size = 32
    text_off = 0x400
    cstring_off = text_off + len(text)
    data_off = (cstring_off + len(cstring) + 0xFFF) & ~0xFFF
    symoff = data_off + len(data_blob)
    nsyms = len(imports) + 1
    stroff = symoff + nsyms * 16
    sig_off = stroff + len(strtab)
    sig_size = 16

    def segment(name: bytes, addr: int, fileoff: int, filesize: int,
                initprot: int, sections: list) -> bytes:
        size = 72 + len(sections) * 80
        blob = bytearray(size)
        struct.pack_into("<II", blob, 0, 0x19, size)
        blob[8:8 + len(name)] = name
        struct.pack_into("<QQQQIIII", blob, 24, addr, 0x4000, fileoff,
                         filesize, 7, initprot, len(sections), 0)
        for i, (sect, seg, saddr, ssize, soff, sflags) in enumerate(sections):
            off = 72 + i * 80
            blob[off:off + len(sect)] = sect
            blob[off + 16:off + 16 + len(seg)] = seg
            struct.pack_into("<QQIIIIIIII", blob, off + 32, saddr, ssize,
                             soff, 0, 0, 0, sflags, 0, 0, 0)
        return bytes(blob)

    commands = [
        segment(b"__TEXT", vmaddr, 0, data_off, 5, [
            (b"__text", b"__TEXT", vmaddr + text_off, len(text),
             text_off, 0x80000400),
            (b"__cstring", b"__TEXT", vmaddr + cstring_off, len(cstring),
             cstring_off, 0x2)]),
        segment(b"__DATA", vmaddr + 0x4000, data_off, len(data_blob), 3, [
            (b"__data", b"__DATA", vmaddr + 0x4000, len(data_blob),
             data_off, 0)]),
        path_cmd(0xE, b"/usr/lib/dyld"),
        struct.pack("<II", 0x1B, 24) + bytes(range(16)),          # LC_UUID
        struct.pack("<IIIIII", 0x32, 24, 1, 0xD0000, 0xE0000, 0),  # build
        struct.pack("<IIQQ", 0x80000028, 24, text_off, 0),         # LC_MAIN
        dylib_cmd(0xC, b"/usr/lib/libSystem.B.dylib"),
        dylib_cmd(0xC, b"/usr/lib/libcurl.4.dylib"),
        path_cmd(0x8000001C, b"@executable_path/../Frameworks"),
        struct.pack("<IIIIII", 0x2, 24, symoff, nsyms, stroff,
                    len(strtab)),                                  # LC_SYMTAB
        struct.pack("<IIII", 0x1D, 16, sig_off, sig_size),         # signature
        struct.pack("<IIIIII", 0x2C, 24, text_off, len(text), 0, 0),
    ]
    sizeofcmds = sum(len(c) for c in commands)
    assert header_size + sizeofcmds <= text_off
    subtype = 3 if cpu_type == 0x01000007 else 0
    data = bytearray(sig_off + sig_size)
    data[0:4] = b"\xcf\xfa\xed\xfe"
    struct.pack_into("<iiIIIII", data, 4, cpu_type, subtype, 2,
                     len(commands), sizeofcmds, 0x200085, 0)
    cursor = header_size
    for command in commands:
        data[cursor:cursor + len(command)] = command
        cursor += len(command)
    data[text_off:text_off + len(text)] = text
    data[cstring_off:cstring_off + len(cstring)] = cstring
    data[data_off:data_off + len(data_blob)] = data_blob
    for i, (name, ordinal) in enumerate(imports):
        struct.pack_into("<IBBhQ", data, symoff + i * 16,
                         name_offsets[name], 0x01, 0, ordinal << 8, 0)
    struct.pack_into("<IBBhQ", data, symoff + len(imports) * 16,
                     name_offsets["_main"], 0x0F, 1, 0, vmaddr + text_off)
    data[stroff:stroff + len(strtab)] = strtab
    data[sig_off:sig_off + sig_size] = b"INERT-SIGNATURE!"
    return bytes(data)


def synthetic_macho_fat() -> bytes:
    """Fat Mach-O wrapping x86_64 and arm64 synthetic slices."""
    slices = [(0x01000007, 3, synthetic_macho(0x01000007)),
              (0x0100000C, 0, synthetic_macho(0x0100000C))]
    offsets, cursor = [], 0x1000
    for _cpu, _sub, blob in slices:
        offsets.append(cursor)
        cursor += (len(blob) + 0xFFF) & ~0xFFF
    data = bytearray(cursor)
    data[0:4] = b"\xca\xfe\xba\xbe"
    struct.pack_into(">I", data, 4, len(slices))
    for i, ((cpu, sub, blob), off) in enumerate(zip(slices, offsets, strict=False)):
        struct.pack_into(">iiIII", data, 8 + i * 20, cpu, sub, off,
                         len(blob), 12)
        data[off:off + len(blob)] = blob
    return bytes(data)


def _dotnet_metadata() -> bytes:
    """Minimal ECMA-335 metadata: streams, tables, #US user strings."""
    names = ["Demo.exe", "WebClient", "System.Net", "Process",
             "System.Diagnostics", "Program", "Demo", "beaconUrl", "Main",
             "VirtualAllocEx", "DownloadString", "Start", "kernel32",
             "mscorlib", "System"]
    strings_heap = bytearray(b"\x00")
    index = {}
    for name in names:
        index[name] = len(strings_heap)
        strings_heap += name.encode() + b"\x00"
    user_texts = ["https://dotnet.example.test/beacon",
                  "powershell -enc AAAA",
                  "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion"
                  "\\Run\\Demo"]
    us_heap = bytearray(b"\x00")
    for text in user_texts:
        raw = text.encode("utf-16-le") + b"\x00"
        if len(raw) < 128:
            us_heap.append(len(raw))
        else:
            us_heap += bytes([0x80 | (len(raw) >> 8), len(raw) & 0xFF])
        us_heap += raw
    guid_heap = bytes(16)
    blob_heap = b"\x00\x02\x00\x01"
    s = index.__getitem__
    # (table id, [packed rows]) -- all indexes are 2 bytes (small heaps).
    tables = [
        (0x00, [struct.pack("<HHHHH", 0, s("Demo.exe"), 1, 0, 0)]),
        (0x01, [struct.pack("<HHH", (1 << 2) | 2, s("WebClient"),
                            s("System.Net")),
                struct.pack("<HHH", (2 << 2) | 2, s("Process"),
                            s("System.Diagnostics"))]),
        (0x02, [struct.pack("<IHHHHH", 0, s("Program"), s("Demo"), 0, 1, 1)]),
        (0x04, [struct.pack("<HHH", 0, s("beaconUrl"), 1)]),
        (0x06, [struct.pack("<IHHHHH", 0x1000, 0, 0x96, s("Main"), 1, 1),
                struct.pack("<IHHHHH", 0, 0x2000, 0x91,
                            s("VirtualAllocEx"), 1, 1)]),
        (0x0A, [struct.pack("<HHH", (1 << 3) | 1, s("DownloadString"), 1),
                struct.pack("<HHH", (2 << 3) | 1, s("Start"), 1)]),
        (0x1A, [struct.pack("<H", s("kernel32"))]),
        (0x1C, [struct.pack("<HHHH", 1, (2 << 1) | 1,
                            s("VirtualAllocEx"), 1)]),
        (0x20, [struct.pack("<IHHHHIHHH", 0x8004, 1, 0, 0, 0, 0,
                            0, s("Demo"), 0)]),
        (0x23, [struct.pack("<HHHHIHHHH", 4, 0, 0, 0, 0, 0,
                            s("mscorlib"), 0, 0),
                struct.pack("<HHHHIHHHH", 4, 0, 0, 0, 0, 0,
                            s("System"), 0, 0)]),
    ]
    valid = 0
    for table_id, _rows in tables:
        valid |= 1 << table_id
    tables_stream = bytearray(struct.pack("<IBBBBQQ", 0, 2, 0, 0, 1,
                                          valid, 0))
    for _table_id, rows in tables:
        tables_stream += struct.pack("<I", len(rows))
    for _table_id, rows in tables:
        for row in rows:
            tables_stream += row
    streams = [("#~", bytes(tables_stream)),
               ("#Strings", bytes(strings_heap)),
               ("#US", bytes(us_heap)), ("#GUID", guid_heap),
               ("#Blob", blob_heap)]
    version = b"v4.0.30319\x00"
    version += b"\x00" * (-len(version) % 4)
    header_size = 16 + len(version) + 4
    for name, _blob in streams:
        header_size += 8 + ((len(name) + 1 + 3) & ~3)
    offsets, cursor = [], header_size
    for _name, blob in streams:
        offsets.append(cursor)
        cursor += (len(blob) + 3) & ~3
    root = bytearray(cursor)
    root[0:4] = b"BSJB"
    struct.pack_into("<HHII", root, 4, 1, 1, 0, len(version))
    root[16:16 + len(version)] = version
    pos = 16 + len(version)
    struct.pack_into("<HH", root, pos, 0, len(streams))
    pos += 4
    for (name, blob), off in zip(streams, offsets, strict=False):
        struct.pack_into("<II", root, pos, off, len(blob))
        pos += 8
        encoded = name.encode() + b"\x00"
        root[pos:pos + len(encoded)] = encoded
        pos += (len(encoded) + 3) & ~3
        root[off:off + len(blob)] = blob
    return bytes(root)


def synthetic_dotnet() -> bytes:
    """Minimal PE32+ .NET assembly: mscoree import, CLR header, metadata.

    Contains no IL worth the name and is never executed; the metadata
    names and #US strings are inert example indicators.
    """
    e_lfanew, opt_size, num_sections = 0x80, 240, 2
    text_rva, rdata_rva = 0x1000, 0x2000
    text_off, rdata_off = 0x200, 0x400
    metadata = _dotnet_metadata()
    dll_name = b"mscoree.dll\x00"
    func = b"_CorExeMain"
    desc_off, dll_off = 0, 40
    ilt_off = (dll_off + len(dll_name) + 7) & ~7
    iat_off = ilt_off + 16
    name_off = iat_off + 16
    cli_off = (name_off + 2 + len(func) + 1 + 3) & ~3
    meta_off = cli_off + 72
    rdata = bytearray(meta_off + len(metadata))
    struct.pack_into("<IIIII", rdata, desc_off, rdata_rva + ilt_off, 0, 0,
                     rdata_rva + dll_off, rdata_rva + iat_off)
    rdata[dll_off:dll_off + len(dll_name)] = dll_name
    struct.pack_into("<Q", rdata, ilt_off, rdata_rva + name_off)
    struct.pack_into("<Q", rdata, iat_off, rdata_rva + name_off)
    rdata[name_off + 2:name_off + 2 + len(func)] = func
    struct.pack_into("<IHHIIII", rdata, cli_off, 72, 2, 5,
                     rdata_rva + meta_off, len(metadata), 0x1, 0x06000001)
    rdata[meta_off:meta_off + len(metadata)] = metadata
    text = b"\x00" * 32 + b"INERT DEMO IL\x00" + b"\x00" * 16
    data = bytearray(rdata_off + len(rdata))
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, e_lfanew)
    data[e_lfanew:e_lfanew + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", data, e_lfanew + 4, 0x8664, num_sections,
                     0, 0, 0, opt_size, 0x0022)
    opt = e_lfanew + 24
    struct.pack_into("<H", data, opt, 0x20B)
    struct.pack_into("<I", data, opt + 16, text_rva)
    struct.pack_into("<Q", data, opt + 24, 0x140000000)
    struct.pack_into("<I", data, opt + 108, 16)
    struct.pack_into("<II", data, opt + 112 + 8, rdata_rva + desc_off, 40)
    struct.pack_into("<II", data, opt + 112 + 14 * 8, rdata_rva + cli_off, 72)
    sec = opt + opt_size
    for i, (name, vsize, vaddr, raw_size, raw_ptr, chars) in enumerate([
            (b".text", len(text), text_rva, 0x200, text_off, 0x60000020),
            (b".rdata", len(rdata), rdata_rva, 0x400, rdata_off,
             0x40000040)]):
        off = sec + i * 40
        data[off:off + len(name)] = name
        struct.pack_into("<IIII", data, off + 8, vsize, vaddr, raw_size,
                         raw_ptr)
        struct.pack_into("<I", data, off + 36, chars)
    data[text_off:text_off + len(text)] = text
    data[rdata_off:rdata_off + len(rdata)] = rdata
    return bytes(data)
