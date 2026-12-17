"""Bounded .NET (CLR) metadata reader for PE files, stdlib only.

Reads the CLI header, the metadata root and its streams (#~, #Strings,
#US, #GUID, #Blob), then the ECMA-335 tables needed for triage: module,
assembly and assembly references, type references/definitions, method and
member references, fields and P/Invoke imports (ImplMap). #US user strings
are a first-class IoC source. Nothing is executed or loaded; malformed or
truncated metadata produces warnings, not a crash. Signatures/blobs are
not decoded -- names and structure only, a stated limit.
"""
from __future__ import annotations

import struct

MAX_ROWS = 2000          # per extracted table
MAX_USER_STRINGS = 2000
MAX_STREAMS = 16
MAX_NAME = 512

_CLI_FLAGS = {0x1: "IL-only", 0x2: "32-bit-required",
              0x8: "strong-name-signed", 0x10: "native-entry-point",
              0x10000: "track-debug-data"}

# Coded indexes: name -> (tag bits, [table ids in tag order])
_CODED = {
    "TypeDefOrRef": (2, [0x02, 0x01, 0x1B]),
    "HasConstant": (2, [0x04, 0x08, 0x17]),
    "HasCustomAttribute": (5, [0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A,
                               0x00, 0x0E, 0x17, 0x14, 0x11, 0x1A, 0x1B,
                               0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C,
                               0x2B]),
    "HasFieldMarshal": (1, [0x04, 0x08]),
    "HasDeclSecurity": (2, [0x02, 0x06, 0x20]),
    "MemberRefParent": (3, [0x02, 0x01, 0x1A, 0x06, 0x1B]),
    "HasSemantics": (1, [0x14, 0x17]),
    "MethodDefOrRef": (1, [0x06, 0x0A]),
    "MemberForwarded": (1, [0x04, 0x06]),
    "Implementation": (2, [0x26, 0x23, 0x27]),
    "CustomAttributeType": (3, [None, None, 0x06, 0x0A, None]),
    "ResolutionScope": (2, [0x00, 0x1A, 0x23, 0x01]),
    "TypeOrMethodDef": (1, [0x02, 0x06]),
}

# Table schemas, column kinds: 2/4 = u16/u32, S/G/B = heap index,
# iXX = simple index into table XX, c<Name> = coded index.
_TABLES: dict[int, list[str]] = {
    0x00: ["2", "S", "G", "G", "G"],                                  # Module
    0x01: ["cResolutionScope", "S", "S"],                              # TypeRef
    0x02: ["4", "S", "S", "cTypeDefOrRef", "i04", "i06"],             # TypeDef
    0x03: ["i04"],                                                     # FieldPtr
    0x04: ["2", "S", "B"],                                             # Field
    0x05: ["i06"],                                                     # MethodPtr
    0x06: ["4", "2", "2", "S", "B", "i08"],                            # MethodDef
    0x07: ["i08"],                                                     # ParamPtr
    0x08: ["2", "2", "S"],                                             # Param
    0x09: ["i02", "cTypeDefOrRef"],                                    # InterfaceImpl
    0x0A: ["cMemberRefParent", "S", "B"],                              # MemberRef
    0x0B: ["2", "cHasConstant", "B"],                                  # Constant
    0x0C: ["cHasCustomAttribute", "cCustomAttributeType", "B"],        # CustomAttribute
    0x0D: ["cHasFieldMarshal", "B"],                                   # FieldMarshal
    0x0E: ["2", "cHasDeclSecurity", "B"],                              # DeclSecurity
    0x0F: ["2", "4", "i02"],                                           # ClassLayout
    0x10: ["4", "i04"],                                                # FieldLayout
    0x11: ["B"],                                                       # StandAloneSig
    0x12: ["i02", "i14"],                                              # EventMap
    0x13: ["i14"],                                                     # EventPtr
    0x14: ["2", "S", "cTypeDefOrRef"],                                 # Event
    0x15: ["i02", "i17"],                                              # PropertyMap
    0x16: ["i17"],                                                     # PropertyPtr
    0x17: ["2", "S", "B"],                                             # Property
    0x18: ["2", "i06", "cHasSemantics"],                               # MethodSemantics
    0x19: ["i02", "cMethodDefOrRef", "cMethodDefOrRef"],               # MethodImpl
    0x1A: ["S"],                                                       # ModuleRef
    0x1B: ["B"],                                                       # TypeSpec
    0x1C: ["2", "cMemberForwarded", "S", "i1A"],                       # ImplMap
    0x1D: ["4", "i04"],                                                # FieldRVA
    0x1E: ["4", "4"],                                                  # ENCLog
    0x1F: ["4"],                                                       # ENCMap
    0x20: ["4", "2", "2", "2", "2", "4", "B", "S", "S"],               # Assembly
    0x21: ["4"],                                                       # AssemblyProcessor
    0x22: ["4", "4", "4"],                                             # AssemblyOS
    0x23: ["2", "2", "2", "2", "4", "B", "S", "S", "B"],               # AssemblyRef
    0x24: ["4", "i23"],                                                # AssemblyRefProcessor
    0x25: ["4", "4", "4", "i23"],                                      # AssemblyRefOS
    0x26: ["4", "S", "B"],                                             # File
    0x27: ["4", "4", "S", "S", "cImplementation"],                      # ExportedType
    0x28: ["4", "4", "S", "cImplementation"],                           # ManifestResource
    0x29: ["i02", "i02"],                                              # NestedClass
    0x2A: ["2", "2", "cTypeOrMethodDef", "S"],                         # GenericParam
    0x2B: ["cMethodDefOrRef", "B"],                                    # MethodSpec
    0x2C: ["i2A", "cTypeDefOrRef"],                                    # GenericParamConstraint
}
_TABLE_NAMES = {
    0x00: "Module", 0x01: "TypeRef", 0x02: "TypeDef", 0x04: "Field",
    0x06: "MethodDef", 0x08: "Param", 0x0A: "MemberRef",
    0x1A: "ModuleRef", 0x1C: "ImplMap", 0x20: "Assembly",
    0x23: "AssemblyRef", 0x26: "File", 0x27: "ExportedType",
    0x28: "ManifestResource",
}


def _rva_to_off(sections: list[dict], rva: int, size: int) -> int:
    for sec in sections:
        span = max(sec.get("virtual_size", 0), sec.get("raw_size", 0))
        base = sec.get("virtual_address", 0)
        if base <= rva < base + span:
            return sec["raw_offset"] + (rva - base)
    return rva if 0 <= rva < size else -1


def _compressed_uint(data: bytes, offset: int, end: int) -> tuple[int, int]:
    """ECMA-335 compressed unsigned integer -> (value, next offset)."""
    if offset >= end or offset >= len(data):
        return 0, offset
    first = data[offset]
    if first & 0x80 == 0:
        return first, offset + 1
    if first & 0xC0 == 0x80 and offset + 2 <= end:
        return ((first & 0x3F) << 8) | data[offset + 1], offset + 2
    if first & 0xE0 == 0xC0 and offset + 4 <= end:
        return (struct.unpack_from(">I", data, offset)[0] & 0x1FFFFFFF,
                offset + 4)
    return 0, offset + 1


class _Tables:
    def __init__(self, data, stream_off, stream_end, strings, heap_sizes,
                 row_counts, warnings):
        self.data = data
        self.end = stream_end
        self.strings = strings          # (offset, end) of #Strings heap
        self.heap_sizes = heap_sizes
        self.rows = row_counts          # table id -> row count
        self.warnings = warnings
        self.offsets: dict[int, int] = {}
        cursor = stream_off
        for table_id in sorted(row_counts):
            self.offsets[table_id] = cursor
            cursor += self.row_size(table_id) * row_counts[table_id]
        if cursor > stream_end:
            warnings.append("Metadata tables run past the #~ stream "
                            "(truncated?); reading what fits")

    def _index_size(self, kind: str) -> int:
        if kind == "S":
            return 4 if self.heap_sizes & 0x01 else 2
        if kind == "G":
            return 4 if self.heap_sizes & 0x02 else 2
        if kind == "B":
            return 4 if self.heap_sizes & 0x04 else 2
        if kind.startswith("i"):
            return 2 if self.rows.get(int(kind[1:], 16), 0) < 65536 else 4
        if kind.startswith("c"):
            tag_bits, tables = _CODED[kind[1:]]
            biggest = max((self.rows.get(t, 0) for t in tables if t is not None),
                          default=0)
            return 2 if biggest < (1 << (16 - tag_bits)) else 4
        return int(kind)

    def row_size(self, table_id: int) -> int:
        return sum(self._index_size(kind)
                   for kind in _TABLES.get(table_id, []))

    def read_row(self, table_id: int, index: int) -> list[int] | None:
        """0-based row as raw integer column values, or None if outside."""
        if table_id not in self.offsets or index >= self.rows.get(table_id, 0):
            return None
        cursor = self.offsets[table_id] + index * self.row_size(table_id)
        values = []
        for kind in _TABLES[table_id]:
            size = self._index_size(kind)
            if cursor + size > self.end or cursor + size > len(self.data):
                return None
            values.append(int.from_bytes(
                self.data[cursor:cursor + size], "little"))
            cursor += size
        return values

    def string_at(self, index: int) -> str:
        start, end = self.strings
        offset = start + index
        if index == 0 or offset >= end or offset >= len(self.data):
            return ""
        stop = self.data.find(b"\x00", offset, min(end, offset + MAX_NAME))
        if stop < 0:
            stop = min(end, offset + MAX_NAME)
        return self.data[offset:stop].decode("utf-8", "replace")

    def rows_named(self, table_id: int) -> list[list[int]]:
        count = self.rows.get(table_id, 0)
        if count > MAX_ROWS:
            self.warnings.append(
                f"{_TABLE_NAMES.get(table_id, hex(table_id))} has {count} "
                f"rows; only the first {MAX_ROWS} were read")
        out = []
        for i in range(min(count, MAX_ROWS)):
            row = self.read_row(table_id, i)
            if row is None:
                self.warnings.append(
                    f"{_TABLE_NAMES.get(table_id, hex(table_id))} table "
                    "truncated")
                break
            out.append(row)
        return out


def _user_strings(data: bytes, start: int, end: int,
                  warnings: list[str]) -> list[dict]:
    """#US heap: compressed length + UTF-16LE text + terminal byte."""
    found: list[dict] = []
    cursor = start + 1  # first byte is reserved (0)
    while cursor < end and cursor < len(data) and \
            len(found) < MAX_USER_STRINGS:
        length, after = _compressed_uint(data, cursor, end)
        if length == 0:
            break
        blob_end = after + length
        if blob_end > end or blob_end > len(data):
            warnings.append("#US heap entry runs past the stream "
                            "(truncated?)")
            break
        raw = data[after:max(after, blob_end - 1)]  # drop terminal byte
        if len(raw) % 2:
            raw = raw[:-1]
        text = raw.decode("utf-16-le", "replace").strip()
        printable = sum(1 for c in text if c.isprintable())
        if len(text) >= 4 and printable >= 0.9 * len(text):
            found.append({"offset": cursor, "encoding": "dotnet-user-string",
                          "text": text[:500]})
        cursor = blob_end
    if cursor < end and len(found) >= MAX_USER_STRINGS:
        warnings.append(f"#US heap has more than {MAX_USER_STRINGS} "
                        "strings; list truncated")
    return found


def parse_dotnet(data: bytes, sections: list[dict], clr_rva: int,
                 clr_size: int) -> dict:
    """Parse CLR metadata. Caller has seen a non-zero CLR directory."""
    result: dict = {"is_dotnet": True, "warnings": [], "streams": [],
                    "user_strings": [], "type_refs": [], "type_defs": [],
                    "method_defs": [], "member_refs": [], "fields": [],
                    "assembly_refs": [], "pinvoke_imports": [],
                    "clr_directory": {"rva": clr_rva, "size": clr_size}}
    warnings = result["warnings"]
    cli_off = _rva_to_off(sections, clr_rva, len(data))
    if cli_off < 0 or cli_off + 72 > len(data):
        warnings.append("CLR header outside the file (truncated?)")
        return result
    (cb, runtime_major, runtime_minor, meta_rva, meta_size, flags,
     entry_token) = struct.unpack_from("<IHHII II".replace(" ", ""),
                                       data, cli_off)
    result.update(cli_header_size=cb,
                  runtime_version=f"{runtime_major}.{runtime_minor}",
                  flags=hex(flags),
                  flag_names=[name for bit, name in _CLI_FLAGS.items()
                              if flags & bit],
                  entry_point_token=hex(entry_token) if entry_token else None)
    meta_off = _rva_to_off(sections, meta_rva, len(data))
    if meta_off < 0 or meta_off + 16 > len(data):
        warnings.append("Metadata root outside the file (truncated?)")
        return result
    meta_end = min(len(data), meta_off + meta_size) if meta_size else len(data)
    if data[meta_off:meta_off + 4] != b"BSJB":
        warnings.append("Metadata root signature BSJB not found")
        return result
    _sig, meta_major, meta_minor, _reserved, version_len = \
        struct.unpack_from("<IHHII", data, meta_off)
    version_off = meta_off + 16
    if version_off + version_len > meta_end:
        warnings.append("Truncated metadata version string")
        return result
    result["metadata_version"] = data[
        version_off:version_off + version_len].split(b"\x00")[0].decode(
            "utf-8", "replace")
    result["metadata_format"] = f"{meta_major}.{meta_minor}"
    cursor = version_off + ((version_len + 3) & ~3)
    if cursor + 4 > meta_end:
        warnings.append("Truncated metadata stream table")
        return result
    _flags, num_streams = struct.unpack_from("<HH", data, cursor)
    cursor += 4
    streams: dict[str, tuple[int, int]] = {}
    for _ in range(min(num_streams, MAX_STREAMS)):
        if cursor + 8 > meta_end:
            warnings.append("Truncated metadata stream header")
            break
        stream_off, stream_size = struct.unpack_from("<II", data, cursor)
        cursor += 8
        name_end = data.find(b"\x00", cursor, min(meta_end, cursor + 32))
        if name_end < 0:
            warnings.append("Unterminated metadata stream name")
            break
        name = data[cursor:name_end].decode("ascii", "replace")
        cursor += ((name_end - cursor + 1 + 3) & ~3)
        start = meta_off + stream_off
        end = start + stream_size
        if end > meta_end:
            warnings.append(f"Stream {name} runs past the metadata "
                            "(truncated?)")
            end = meta_end
        streams[name] = (start, max(start, end))
        result["streams"].append({"name": name, "offset": start,
                                  "size": stream_size})
    if "#US" in streams:
        result["user_strings"] = _user_strings(
            data, *streams["#US"], warnings)
    tables_stream = streams.get("#~") or streams.get("#-")
    if tables_stream is None:
        warnings.append("No #~ metadata tables stream")
        return result
    tstart, tend = tables_stream
    if tstart + 24 > tend:
        warnings.append("Truncated #~ tables header")
        return result
    _res, tbl_major, tbl_minor, heap_sizes, _res2, valid, _sorted = \
        struct.unpack_from("<IBBBBQQ", data, tstart)
    result["tables_version"] = f"{tbl_major}.{tbl_minor}"
    cursor = tstart + 24
    row_counts: dict[int, int] = {}
    for table_id in range(64):
        if valid & (1 << table_id):
            if cursor + 4 > tend:
                warnings.append("Truncated table row-count list")
                break
            row_counts[table_id] = struct.unpack_from(
                "<I", data, cursor)[0]
            cursor += 4
    unknown = [t for t in row_counts if t not in _TABLES]
    if unknown:
        warnings.append("Unknown metadata table(s) "
                        + ", ".join(hex(t) for t in unknown)
                        + "; table walk may be incomplete")
        return result
    strings_heap = streams.get("#Strings", (0, 0))
    tables = _Tables(data, cursor, tend, strings_heap, heap_sizes,
                     row_counts, warnings)
    result["table_row_counts"] = {
        _TABLE_NAMES.get(t, hex(t)): n for t, n in sorted(row_counts.items())}

    def full_name(row, name_col, ns_col):
        name = tables.string_at(row[name_col])
        namespace = tables.string_at(row[ns_col])
        return f"{namespace}.{name}" if namespace else name

    module = tables.rows_named(0x00)
    if module:
        result["module"] = tables.string_at(module[0][1])
    assembly = tables.rows_named(0x20)
    if assembly:
        row = assembly[0]
        result["assembly"] = {
            "name": tables.string_at(row[7]),
            "version": ".".join(str(row[i]) for i in (1, 2, 3, 4)),
            "culture": tables.string_at(row[8])}
    for row in tables.rows_named(0x23):
        result["assembly_refs"].append({
            "name": tables.string_at(row[6]),
            "version": ".".join(str(row[i]) for i in (0, 1, 2, 3))})
    type_refs = [full_name(r, 1, 2) for r in tables.rows_named(0x01)]
    type_defs = [full_name(r, 1, 2) for r in tables.rows_named(0x02)]
    method_defs = [tables.string_at(r[3])
                   for r in tables.rows_named(0x06)]
    module_refs = [tables.string_at(r[0])
                   for r in tables.rows_named(0x1A)]
    result["type_refs"] = [t for t in type_refs if t]
    result["type_defs"] = [t for t in type_defs if t]
    result["method_defs"] = [m for m in method_defs if m]
    result["fields"] = [tables.string_at(r[1])
                        for r in tables.rows_named(0x04)]
    result["fields"] = [f for f in result["fields"] if f]

    def coded_name(value: int, coded: str, names: dict[int, list]) -> str:
        tag_bits, table_ids = _CODED[coded]
        tag = value & ((1 << tag_bits) - 1)
        rid = value >> tag_bits
        if tag >= len(table_ids) or table_ids[tag] is None or rid == 0:
            return ""
        pool = names.get(table_ids[tag], [])
        return pool[rid - 1] if 1 <= rid <= len(pool) else ""

    for row in tables.rows_named(0x0A):
        parent = coded_name(row[0], "MemberRefParent",
                            {0x02: type_defs, 0x01: type_refs,
                             0x1A: module_refs, 0x06: method_defs})
        name = tables.string_at(row[1])
        if name:
            result["member_refs"].append(
                f"{parent}.{name}" if parent else name)
    for row in tables.rows_named(0x1C):
        # ImplMap: MappingFlags, MemberForwarded, ImportName, ImportScope
        import_name = tables.string_at(row[2])
        scope = module_refs[row[3] - 1] \
            if 1 <= row[3] <= len(module_refs) else ""
        member = coded_name(row[1], "MemberForwarded",
                            {0x04: result["fields"], 0x06: method_defs})
        if import_name:
            result["pinvoke_imports"].append(
                {"library": scope, "function": import_name,
                 "managed_name": member})
    result["note"] = ("Metadata names only; signatures and IL are not "
                      "decoded and nothing was executed. A referenced "
                      "type/member is a lead, not proof it is called.")
    return result
