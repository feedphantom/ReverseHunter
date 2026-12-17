import struct
import unittest

from reversehunter.static import analyze_bytes
from reversehunter.synthetic import synthetic_elf, synthetic_pe

TEXT_OFF, TEXT_RVA, IMAGE_BASE = 0x200, 0x1000, 0x140000000


def pe_with_code() -> bytes:
    """Synthetic PE whose .text holds inert instructions to decode."""
    base = analyze_bytes(synthetic_pe(), "demo.exe")
    sleep = next(i for i in base["imports"] if i["function"] == "Sleep")
    iat_va = IMAGE_BASE + sleep["iat_rva"]
    string = next(s for s in base["strings"] if "gateway.example.test" in s["text"])
    # .rdata raw offset 0x400 maps to RVA 0x2000
    string_va = IMAGE_BASE + 0x2000 + (string["offset"] - 0x400)
    code = bytearray()
    va = IMAGE_BASE + TEXT_RVA
    code += b"\x31\xc0"                                   # xor eax, eax
    lea_va = va + len(code)
    code += b"\x48\x8d\x0d" + struct.pack(
        "<i", string_va - (lea_va + 7))                   # lea rcx, [rip+..]
    call_va = va + len(code)
    code += b"\xff\x15" + struct.pack(
        "<i", iat_va - (call_va + 6))                     # call [rip+..] Sleep
    code += b"\x0f\x31"                                   # rdtsc
    code += b"\xc3"                                       # ret
    data = bytearray(synthetic_pe())
    data[TEXT_OFF:TEXT_OFF + len(code)] = code
    return bytes(data)


class DisasmTest(unittest.TestCase):
    def test_entry_point_decoded_with_api_call_and_string_ref(self):
        report = analyze_bytes(pe_with_code(), "demo.exe")
        dis = report["disassembly"]
        self.assertTrue(dis["available"], dis.get("reason"))
        self.assertEqual(dis["arch"], "x86_64")
        self.assertEqual(dis["regions"][0]["label"], "entry point")
        mnemonics = [i["mnemonic"] for i in dis["regions"][0]["instructions"][:5]]
        self.assertEqual(mnemonics, ["xor", "lea", "call", "rdtsc", "ret"])
        calls = [c for c in dis["api_calls"] if c["function"] == "Sleep"]
        self.assertTrue(calls)
        self.assertTrue(any("gateway.example.test" in r["string"]
                            for r in dis["string_refs"]))
        self.assertTrue(any(p["technique"] == "T1497.003"
                            for p in dis["patterns"]))
        self.assertFalse(report["executed"])

    def test_elf_without_entry_still_reports_arch(self):
        report = analyze_bytes(synthetic_elf(), "demo.elf")
        self.assertEqual(report["disassembly"]["arch"], "x86_64")
        self.assertEqual(report["disassembly"]["regions"], [])

    def test_unknown_format_degrades_gracefully(self):
        report = analyze_bytes(b"plain text, not a binary at all", "x.bin")
        self.assertFalse(report["disassembly"]["available"])


if __name__ == "__main__":
    unittest.main()
