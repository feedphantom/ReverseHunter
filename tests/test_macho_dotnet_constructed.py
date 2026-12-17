import random
import struct
import unittest

from reversehunter.bundle import static_bundle
from reversehunter.constructed import constructed_strings
from reversehunter.macho import is_macho, parse_macho
from reversehunter.static import analyze_bytes
from reversehunter.synthetic import (synthetic_dotnet, synthetic_macho,
                                     synthetic_macho_fat)


class MachOTests(unittest.TestCase):
    def test_thin_macho(self):
        report = analyze_bytes(synthetic_macho(), "demo.macho")
        self.assertEqual(report["format"], "Mach-O")
        self.assertFalse(report["executed"])
        self.assertEqual(report["header"]["cpu"], "x86_64")
        self.assertEqual(report["header"]["bits"], 64)
        names = {s["name"] for s in report["sections"]}
        self.assertIn("__TEXT,__text", names)
        funcs = {i["function"] for i in report["imports"]}
        self.assertIn("_socket", funcs)
        self.assertIn("_curl_easy_perform", funcs)
        curl = next(i for i in report["imports"]
                    if i["function"] == "_curl_easy_perform")
        self.assertEqual(curl["library"], "/usr/lib/libcurl.4.dylib")
        self.assertEqual({e["name"] for e in report["exports"]}, {"_main"})
        macho = report["macho"]
        self.assertFalse(macho["fat"])
        self.assertTrue(macho["uuid"])
        self.assertIn("code_signature", macho)
        self.assertEqual(macho["build_version"]["platform"], "macos")
        techniques = {c["technique"] for c in report["capabilities"]}
        self.assertIn("T1543.001", techniques)   # LaunchAgents + launchctl
        self.assertIn("T1059.002", techniques)   # osascript
        self.assertIn("T1095", techniques)       # socket/connect
        deep = {r["rule"] for r in report["deep_capabilities"]}
        self.assertIn("macOS launch agent persistence", deep)
        # Stack-string URL reaches IoC extraction.
        self.assertIn("stack.example.test", report["iocs"]["domains"])

    def test_fat_macho(self):
        report = analyze_bytes(synthetic_macho_fat(), "demo-fat")
        self.assertEqual(report["format"], "Mach-O")
        self.assertTrue(report["macho"]["fat"])
        self.assertEqual(report["macho"]["architectures"],
                         ["x86_64", "arm64"])
        archs = {s["arch"] for s in report["sections"]}
        self.assertEqual(archs, {"x86_64", "arm64"})
        funcs = {i["function"] for i in report["imports"]}
        self.assertIn("_system", funcs)
        self.assertTrue(any("Fat Mach-O" in n for n in report["notes"]))

    def test_32bit_big_endian_macho(self):
        # Hand-built MH_MAGIC (big-endian, 32-bit) with one LC_SEGMENT.
        seg = bytearray(56 + 68)
        struct.pack_into(">II", seg, 0, 0x1, len(seg))
        seg[8:14] = b"__TEXT"
        struct.pack_into(">IIIIIIII", seg, 24, 0x1000, 0x1000, 0, 0x200,
                         7, 5, 1, 0)
        sect = 56
        seg[sect:sect + 6] = b"__text"
        seg[sect + 16:sect + 22] = b"__TEXT"
        struct.pack_into(">IIIIIII", seg, sect + 32, 0x1000, 16, 0x100,
                         0, 0, 0, 0x80000400)
        header = struct.pack(">IiiIIII", 0xFEEDFACE, 18, 0, 2, 1,
                             len(seg), 0)
        data = bytearray(0x200)
        data[:len(header)] = header
        data[len(header):len(header) + len(seg)] = seg
        parsed = parse_macho(bytes(data))
        self.assertEqual(parsed["header"]["cpu"], "ppc")
        self.assertEqual(parsed["header"]["bits"], 32)
        self.assertEqual(parsed["header"]["endian"], "big")
        self.assertEqual(parsed["sections"][0]["name"], "__TEXT,__text")
        self.assertTrue(parsed["sections"][0]["executable"])

    def test_truncated_macho_does_not_crash(self):
        for blob in (b"\xcf\xfa\xed\xfe" + b"\x00" * 8,
                     synthetic_macho()[:200],
                     synthetic_macho_fat()[:64],
                     b"\xca\xfe\xba\xbe" + struct.pack(">I", 99)):
            self.assertTrue(is_macho(blob))
            report = analyze_bytes(blob, "broken")
            self.assertEqual(report["format"], "Mach-O")
            self.assertTrue(report["warnings"])


class DotNetTests(unittest.TestCase):
    def test_synthetic_dotnet(self):
        report = analyze_bytes(synthetic_dotnet(), "demo-dotnet.exe")
        self.assertEqual(report["format"], "PE")
        dotnet = report["dotnet"]
        self.assertIsNotNone(dotnet)
        self.assertEqual(dotnet["metadata_version"], "v4.0.30319")
        self.assertIn("IL-only", dotnet["flag_names"])
        self.assertEqual(dotnet["assembly"]["name"], "Demo")
        self.assertEqual({r["name"] for r in dotnet["assembly_refs"]},
                         {"mscorlib", "System"})
        self.assertIn("System.Net.WebClient", dotnet["type_refs"])
        self.assertIn("Demo.Program", dotnet["type_defs"])
        self.assertIn("Main", dotnet["method_defs"])
        self.assertIn("System.Net.WebClient.DownloadString",
                      dotnet["member_refs"])
        self.assertIn("System.Diagnostics.Process.Start",
                      dotnet["member_refs"])
        streams = {s["name"] for s in dotnet["streams"]}
        self.assertEqual(streams,
                         {"#~", "#Strings", "#US", "#GUID", "#Blob"})
        # #US user strings feed IoC extraction.
        self.assertIn("dotnet.example.test", report["iocs"]["domains"])
        self.assertTrue(any("CurrentVersion\\Run" in k
                            for k in report["iocs"]["registry_keys"]))
        # (The #Strings heap also yields plain strings like System.Net;
        # member/type names themselves are kept out of IoC extraction.)
        # P/Invoke import joins the import table and capabilities.
        pinvoke = [i for i in report["imports"] if i.get("pinvoke")]
        self.assertEqual([(i["library"], i["function"]) for i in pinvoke],
                         [("kernel32", "VirtualAllocEx")])
        techniques = {c["technique"] for c in report["capabilities"]}
        self.assertIn("T1105", techniques)       # DownloadString
        self.assertIn("T1059.001", techniques)   # powershell -enc in #US
        deep = {r["rule"] for r in report["deep_capabilities"]}
        self.assertIn(".NET download and execute", deep)

    def test_plain_pe_has_no_dotnet(self):
        from reversehunter.synthetic import synthetic_pe
        report = analyze_bytes(synthetic_pe(), "demo.exe")
        self.assertIsNone(report["dotnet"])
        self.assertIsNone(report["macho"])

    def test_truncated_dotnet_does_not_crash(self):
        blob = bytearray(synthetic_dotnet())
        # Corrupt the metadata signature and truncate mid-metadata.
        at = blob.find(b"BSJB")
        self.assertGreater(at, 0)
        blob[at:at + 4] = b"XXXX"
        report = analyze_bytes(bytes(blob), "broken.exe")
        self.assertIsNotNone(report["dotnet"])
        self.assertTrue(any("BSJB" in w for w in report["warnings"]))
        report = analyze_bytes(synthetic_dotnet()[:1200], "cut.exe")
        self.assertEqual(report["format"], "PE")


class ConstructedStringTests(unittest.TestCase):
    def test_stack_and_push_strings(self):
        report = analyze_bytes(synthetic_macho(), "demo.macho")
        texts = {c["text"] for c in report["constructed_strings"]["strings"]}
        self.assertIn("https://stack.example.test/x", texts)
        self.assertIn("launchctl load demo", texts)
        for hit in report["constructed_strings"]["strings"]:
            self.assertGreaterEqual(hit["offset"], 0)
            self.assertGreaterEqual(hit["chunks"], 2)
            self.assertIn("constructed-", hit["encoding"])

    def test_byte_stack_string(self):
        text = b"kernel32.dll"
        blob = b"".join(b"\xc6\x45" + bytes([i, b])
                        for i, b in enumerate(text))
        result = constructed_strings(blob + b"\x90" * 8, [])
        self.assertIn("kernel32.dll",
                      {c["text"] for c in result["strings"]})

    def test_random_bytes_do_not_flood(self):
        rng = random.Random(20261217)
        blob = bytes(rng.randrange(256) for _ in range(256 * 1024))
        result = constructed_strings(blob, [])
        self.assertLessEqual(len(result["strings"]), 5)

    def test_plain_strings_not_duplicated(self):
        report = analyze_bytes(synthetic_macho(), "demo.macho")
        plain = {s["text"] for s in report["strings"]}
        for hit in report["constructed_strings"]["strings"]:
            self.assertNotIn(hit["text"], plain)


class BundleTests(unittest.TestCase):
    def test_bundle_carries_new_layers(self):
        for blob, name in ((synthetic_macho(), "demo.macho"),
                           (synthetic_dotnet(), "demo-dotnet.exe")):
            bundle = static_bundle(analyze_bytes(blob, name))
            evidence = bundle["findings"][0]["evidence"]
            self.assertIn("constructed_strings", evidence)
            self.assertTrue(evidence["macho"] or evidence["dotnet"])


if __name__ == "__main__":
    unittest.main()
