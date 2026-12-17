# ReverseHunter

[![Tests](https://github.com/feedphantom/ReverseHunter/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/feedphantom/ReverseHunter/actions/workflows/tests.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A local Hunter Suite application for static triage of suspicious files and for ingesting external sandbox reports. Spanish and English UI. **The analysed sample is never executed, loaded or mapped** — it is only read as bytes by bounds-checked parsers. No network connection is required.

A capability observed statically is an investigative lead; it does not prove the code path runs, and it does not establish that the file is malicious. No findings do not prove a file is clean.

![ReverseHunter static triage view with the synthetic PE demo analyzed](assets/reversehunter-overview.png)

## Part of the Hunter suite

ReverseHunter is one of seven local-first CTI tools that exchange findings as `hunter.bundle/v1` bundles. The rest of the suite:

- [WatchHunter](https://github.com/feedphantom/WatchHunter) — public-source monitoring and alerts
- [APTHunter](https://github.com/feedphantom/APTHunter) — MITRE ATT&CK group and technique context
- [InfoHunter](https://github.com/feedphantom/InfoHunter) — on-demand OSINT for domains, emails and usernames
- [DetectionHunter](https://github.com/feedphantom/DetectionHunter) — Windows/Sysmon log review and Sigma drafts
- [CaseHunter](https://github.com/feedphantom/CaseHunter) — local investigation cases and evidence
- [HunterSuite](https://github.com/feedphantom/HunterSuite) — launcher, shared search and backups for the suite

Typical flow: WatchHunter surfaces a campaign, ReverseHunter triages the binary, DetectionHunter searches its IoCs in logs, and CaseHunter joins everything with provenance. Each capability lead links into APTHunter's reverse technique view (`APTHUNTER_URL`, default `http://127.0.0.1:8501`) to see which known groups use those techniques — context only, never automatic attribution; only technique IDs travel in the link.

## Start

Python 3.11 or later and the dependencies in `requirements.txt` are required. From this folder in PowerShell:

```powershell
.\run.ps1
```

The launcher prepares `.venv` and installs dependencies on first start. To start manually:

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py --server.address 127.0.0.1 --server.port 8513
```

Keep the server bound to localhost. Handle real samples only in an isolated analysis environment; ReverseHunter reads bytes, but the file on disk is still a live sample.

## Static triage

Load the synthetic PE or ELF demo, or upload a file (read-only, up to 32 MiB). The demo binaries are generated in code, contain no executable code, and use inert indicators (`gateway.example.test`, `192.0.2.42`).

The report includes:

- MD5, SHA-1 and SHA-256 hashes, size and overall entropy.
- PE sections and imports (DLL + function, ordinals included) or ELF sections and imported dynamic symbols, each section with entropy and writable/executable flags.
- ASCII and UTF-16LE strings, with IoC extraction: URLs, domains, IPs, emails, registry keys, mutexes and Windows paths. Defanged or invalid values are not guessed.
- Capability leads mapped to MITRE ATT&CK from imported APIs and known string patterns (for example `VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread` → T1055, Run-key strings → T1547.001). Evidence is listed per technique; there is no automatic attribution and no malware verdict.
- Notes for high-entropy or writable+executable sections.
- Packer/protector/installer leads from section names and marker strings
  (UPX, VMProtect, Themida, NSIS, PyInstaller...), structural indicators
  (high-entropy or writable+executable sections, virtual/raw size gaps,
  overlay bytes after the last section) and a packed-shape import-table
  heuristic. A packer can be a legitimate installer or protector.
- Single-byte XOR string recovery: decoded indicator/prose strings with
  their key and offset, fed into IoC and capability extraction. A recovered
  string does not prove it is used at runtime.

Lightweight disassembly (Capstone) decodes the entry point and up to 16
exported functions, resolves call sites into the import table (flagging
sensitive APIs), string references from `lea`/`mov`/`push`, and instruction
patterns such as `rdtsc`, `int3` or `cpuid`. Without Capstone installed the
report says so and the rest of triage still works.

Deep capability rules in the spirit of Mandiant capa combine imports,
strings (plain and XOR-recovered), disassembly call sites/patterns and
structural traits with all/any logic — classic injection, process
hollowing, keylogging, LSASS access, persistence, download-and-execute,
C2 surfaces, anti-debug/sandbox evasion, unpacking, impact and discovery —
each mapped to ATT&CK with its matched evidence and exported to CaseHunter.
The same APIs appear in debuggers, installers and admin tools.

Parsers are hand-written, bounds-checked and tolerant: a truncated or malformed PE/ELF produces warnings, not a crash. This is triage, not a disassembler — use Ghidra or similar for deep reversing.

## Sample comparison

The **Compare samples** workspace scores a second file against the analysed
one (0-100, weighted): imphash-style import hash and import overlap,
interesting-string overlap, byte 4-gram shingles, chunk hashes, section
shape, ATT&CK technique overlap and size ratio, with a per-signal breakdown
and the shared imports/strings/techniques. It groups variants for review;
it is not family identification or attribution, and packed/rebuilt variants
can score low.

## Sandbox report ingest

ReverseHunter does not run samples and does not maintain a sandbox. Under **Sandbox report** it imports JSON reports produced elsewhere and normalizes them into one timeline of processes, files, registry keys, mutexes, DNS, network and HTTP events, plus signatures and ATT&CK techniques:

- **CAPE** (`behavior`, `signatures`, `network`)
- **ANY.RUN** (`analysis.content`)
- **Hybrid Analysis** (`processes`, `mitre_attcks`, `domains`, `hosts`)
- **VirusTotal Behaviour** (`data.attributes`)

Volatility memory-forensics JSON is ingested the same way: a
`{plugin: rows}` mapping or Volatility 3 `--renderer json` output for
pslist/pstree, cmdline, netscan, malfind, dlllist/ldrmodules, svcscan,
bash and friends is normalized into the same timeline, with malfind and
unlinked-module regions surfaced as T1055 leads. ReverseHunter never reads
a memory image and never runs Volatility.

Synthetic examples of all five live in `examples/`. Unknown shapes fall back to a minimal generic read and are labelled as such; no verdict is invented.

## Exchange, YARA drafts and CaseHunter

Under **Exchange** you can download:

- A `hunter.bundle/v1` bundle for the static report and/or the sandbox report, with hashes and IoCs as entities, capability findings with ATT&CK references, and `verification: unverified` provenance. **Add to case** delivers it to an open CaseHunter case through the local queue.
- An experimental YARA rule anchored to strings actually observed in the file (interesting strings first, PE/ELF magic condition, deterministic ID). Review and broaden it before any production use; it is a draft, not a detection guarantee.

## Validation

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Tests cover the synthetic PE/ELF parsers, imports, IoC boundaries, truncated files, all four sandbox formats, YARA draft determinism and bundle validation against the suite schema. They use only synthetic, inert data and never execute a sample.

## License

MIT License. See [LICENSE](LICENSE).
