"""Inert synthetic PE/ELF builders for the demo and tests.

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
    for blob, off in zip(blobs, offsets):
        data[off:off + len(blob)] = blob
    for i, (name_i, s_type, flags, offset, size, link, entsize) in enumerate(sections):
        struct.pack_into("<IIQQQQIIQQ", data, shoff + i * 64, name_i, s_type, flags,
                         0, offset, size, link, 0, 1, entsize)
    return bytes(data)
