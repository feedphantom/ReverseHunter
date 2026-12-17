# ReverseHunter

[![Tests](https://github.com/feedphantom/ReverseHunter/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/feedphantom/ReverseHunter/actions/workflows/tests.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A local Hunter Suite application for static triage of suspicious PE/ELF
files, sample comparison, and ingesting external sandbox and Volatility
reports. Spanish and English UI. **The analysed sample is never executed,
loaded or mapped** — it is only read as bytes by bounds-checked parsers, and
disassembly only decodes bytes. No network connection is required.

A capability observed statically is an investigative lead; it does not prove
the code path runs, and it does not establish that the file is malicious.
ReverseHunter produces no malware verdict and no automatic attribution. No
findings do not prove a file is clean.

![ReverseHunter static triage view with the synthetic PE demo analyzed](assets/reversehunter-overview.png)

## Part of the Hunter suite

ReverseHunter is one of seven local-first CTI tools that exchange findings as
`hunter.bundle/v1` bundles. The rest of the suite:

- [WatchHunter](https://github.com/feedphantom/WatchHunter) — public-source monitoring and alerts
- [APTHunter](https://github.com/feedphantom/APTHunter) — MITRE ATT&CK group and technique context
- [InfoHunter](https://github.com/feedphantom/InfoHunter) — on-demand OSINT for domains, emails and usernames
- [DetectionHunter](https://github.com/feedphantom/DetectionHunter) — Windows/Sysmon log review and Sigma drafts
- [CaseHunter](https://github.com/feedphantom/CaseHunter) — local investigation cases and evidence
- [HunterSuite](https://github.com/feedphantom/HunterSuite) — launcher, shared search and backups for the suite

Typical flow: WatchHunter surfaces a campaign, ReverseHunter triages the
binary, DetectionHunter searches its IoCs in logs, and CaseHunter joins
everything with provenance.

### APTHunter integration

Each capability lead and each deep capability rule (below) carries a
per-technique **View in APTHunter** link, and the report also offers a
combined "Groups using these techniques" link; sandbox/Volatility reports
get the same combined link for their techniques. The links open APTHunter's
reverse technique view (`?view=techniques&techniques=T1055,...`, base URL
from `APTHUNTER_URL`, default `http://127.0.0.1:8501`) to see which known
groups use those techniques. Only validated ATT&CK technique IDs travel in
the link — no sample data, hashes or IoCs — and it is context only, never
automatic attribution. APTHunter must be running locally for the link to
resolve.

## Start

Python 3.11 or later and the dependencies in `requirements.txt` are required
(including Capstone for the disassembly layer). From this folder in
PowerShell:

```powershell
.\run.ps1
```

The launcher prepares `.venv` and installs dependencies on first start. To
start manually:

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py --server.address 127.0.0.1 --server.port 8513
```

Keep the server bound to localhost. Handle real samples only in an isolated
analysis environment; ReverseHunter reads bytes, but the file on disk is
still a live sample.

## Static triage

Load the synthetic PE or ELF demo, or upload a file (read-only, up to
32 MiB). The demo binaries are generated in code, contain no executable
code, and use inert indicators (`gateway.example.test`, `192.0.2.42`).

The base report includes:

- MD5, SHA-1 and SHA-256 hashes, size and overall entropy.
- PE sections and imports (DLL + function, ordinals included) or ELF
  sections and imported dynamic symbols, each section with entropy and
  writable/executable flags.
- ASCII and UTF-16LE strings, with IoC extraction: URLs, domains, IPs,
  emails, registry keys, mutexes and Windows paths. Defanged or invalid
  values are not guessed.
- Capability leads mapped to MITRE ATT&CK from imported APIs and known
  string patterns (for example `VirtualAllocEx` + `WriteProcessMemory` +
  `CreateRemoteThread` → T1055, Run-key strings → T1547.001). Evidence is
  listed per technique; there is no automatic attribution and no malware
  verdict.

Parsers are hand-written, bounds-checked and tolerant: a truncated or
malformed PE/ELF produces warnings, not a crash. This is triage, not a
disassembler — use Ghidra or similar for deep reversing. On top of the base
report sit three further static layers:

### Packers, obfuscation and XOR strings

- Packer/protector/installer leads with named evidence and confidence, from
  section names and marker strings (UPX, VMProtect, Themida, ASPack,
  PECompact, NSIS, Inno Setup, PyInstaller, .NET obfuscators and more),
  structural indicators (high-entropy or writable+executable sections,
  virtual/raw size gaps, overlay bytes after the last section) and a
  packed-shape import-table heuristic (very few imports, including dynamic
  API resolution). A packer lead can equally be a legitimate installer or
  protector; it is a lead, not proof of packing or malice.
- Single-byte XOR string recovery: the first 2 MiB are scanned under every
  key (1–255) and only decoded runs that look like indicators (URL, path,
  API, registry key…) or like prose are kept, up to 200 candidates, each
  with its key and offset as evidence. Recovered strings feed IoC and
  capability extraction, so a hidden URL still surfaces. A recovered string
  does not prove it is used at runtime.

### Lightweight disassembly (Capstone)

Capstone decodes the entry point and up to 16 exported functions (at most
1 KiB / 400 instructions per region; x86, x86-64, ARM and AArch64). From
those regions the report resolves:

- Call/jump sites into the import address table, flagging sensitive APIs
  (injection, download, execution, anti-debug and similar).
- String references from `lea`/`mov`/`push` (and ARM `adrp`/`add`) operands.
- Instruction patterns worth a second look: `rdtsc`/`rdtscp` timing
  (T1497.003), `int3` breakpoints (T1622), `cpuid` and port I/O
  (T1497.001), and direct system calls (T1106).

Bytes are only decoded, never executed, and call sites/references are leads
with addresses as evidence, not proof that a path runs. Without Capstone
installed (or on an unsupported architecture) the report says so and the
rest of triage still works.

### Deep capability rules (capa-style)

Twenty rules in the spirit of Mandiant capa combine features — imported
APIs, plain and XOR-recovered strings, disassembly call sites and
instruction patterns, and structural traits (packer lead, XOR strings,
writable+executable or high-entropy section) — with nested all/any logic.
They cover classic/APC process injection and process hollowing, keylogging
and screen capture, LSASS credential access, Run-key/service/scheduled-task
persistence, download-and-execute, HTTP and socket C2 surfaces, anti-debug
checks, sandbox timing evasion, dynamic API resolution,
unpacking/deobfuscation, recovery inhibition and encryption-with-impact,
system discovery, and encoded PowerShell execution. Each matched rule is
mapped to one ATT&CK technique with its matched evidence listed, links into
APTHunter like the base leads, and is exported to CaseHunter in the bundle.
The same APIs appear in debuggers, installers, updaters and admin tools, so
a match is an investigative lead, not a verdict.

## Sample comparison

The **Compare samples** workspace scores a second file against the analysed
one (0–100, weighted): import overlap (25) and a Mandiant-style imphash of
the `dll.function` list (match reported separately), interesting-string
overlap (25), byte 4-gram shingles (20), 64 chunk hashes (10), section
shape (10), ATT&CK technique overlap across base and deep capabilities (5)
and size ratio (5). The result shows the score and band (identical / very
similar / similar / some overlap / little overlap), a per-signal breakdown
with weights, and the shared imports, strings and techniques. It groups
variants for review; it is not family identification or attribution, and
packed or rebuilt variants of the same code can score low.

## Sandbox and Volatility report ingest

ReverseHunter does not run samples and does not maintain a sandbox. Under
**Sandbox report** it imports JSON reports produced elsewhere and normalizes
them into one timeline of processes, files, registry keys, mutexes, DNS,
network and HTTP events, plus signatures, IoCs and ATT&CK techniques:

- **CAPE** (`behavior`, `signatures`, `network`)
- **ANY.RUN** (`analysis.content`)
- **Hybrid Analysis** (`processes`, `mitre_attcks`, `domains`, `hosts`)
- **VirusTotal Behaviour** (`data.attributes`)

**Volatility** memory-forensics JSON is ingested the same way, in the same
workspace: a `{plugin: rows}` mapping, a list of `{plugin, rows}` entries,
or Volatility 3 `--renderer json` output (including TreeGrid `__children`)
for plugins such as pslist/pstree/psscan, cmdline, netscan/netstat,
malfind, dlllist/ldrmodules, svcscan, handles, filescan, bash, envars,
userassist, shimcachemem and amcache (Windows, Linux and macOS plugin
names) is normalized into the same timeline, with IoCs extracted from the
events. Malfind regions and unlinked modules surface as T1055 leads,
svcscan as T1543.003, bash as T1059.004 and userassist/shimcache/amcache
as T1204.002. **ReverseHunter never reads a memory image and never runs
Volatility** — it only parses JSON output produced elsewhere (up to
10 MiB), and a malfind hit is a lead, not proof of injection.

Synthetic examples of all five report types live in `examples/`. Unknown
shapes fall back to a minimal generic read and are labelled as such; no
verdict is invented.

## Exchange, YARA drafts and CaseHunter

Under **Exchange** you can download:

- A `hunter.bundle/v1` bundle for the static report and/or the
  sandbox/Volatility report, with hashes and IoCs as entities, capability
  and deep-rule findings with ATT&CK references and evidence, the
  obfuscation report and disassembly call sites/string
  references/patterns (without the raw instruction regions), and
  `verification: unverified` provenance. **Add to case** delivers it to an
  open CaseHunter case through the local queue.
- An experimental YARA rule anchored to strings actually observed in the
  file (interesting strings first, PE/ELF magic condition, deterministic
  ID). Review and broaden it before any production use; it is a draft, not
  a detection guarantee.

## Validation

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Tests cover the synthetic PE/ELF parsers, imports, IoC boundaries and
truncated files; packer/XOR recovery; Capstone disassembly of the entry
point, IAT call sites, string references and patterns; the deep capability
rules; sample similarity and imphash; all four sandbox formats plus
Volatility ingest; APTHunter link building; YARA draft determinism; and
bundle validation against the suite schema. They use only synthetic, inert
data and never execute a sample. CI runs the suite on Ubuntu and Windows
across Python 3.11–3.14.

## License

MIT License. See [LICENSE](LICENSE).
