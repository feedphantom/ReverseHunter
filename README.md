# ReverseHunter

<img src="assets/reversehunter-icon.svg" width="72" alt="ReverseHunter icon">

[![Tests](https://github.com/feedphantom/ReverseHunter/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/feedphantom/ReverseHunter/actions/workflows/tests.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A local Hunter Suite application for static triage of suspicious PE/ELF
files, sample comparison, running your own YARA rules over the sample
bytes, and ingesting external sandbox and Volatility reports. Spanish and
English UI. **The analysed sample is never executed, loaded or mapped** —
it is only read as bytes by bounds-checked parsers, disassembly only
decodes bytes, and YARA matching only scans the in-memory bytes. No
network connection is required.

A capability observed statically is an investigative lead; it does not prove
the code path runs, and it does not establish that the file is malicious.
ReverseHunter produces no malware verdict and no automatic attribution. No
findings do not prove a file is clean. Mach-O files (including .NET
assemblies) are parsed the same way, as bytes only.

![ReverseHunter static triage view with the synthetic PE demo analyzed](assets/reversehunter-overview.png)![ReverseHunter second view](assets/reversehunter-second-view.png)

## Part of the Hunter suite

ReverseHunter is one of seven local-first CTI tools that exchange findings as `hunter.bundle/v1` bundles. The rest of the suite:

- [HunterSuite](https://github.com/feedphantom/HunterSuite) — launcher, shared search and backups for the suite
- [APTHunter](https://github.com/feedphantom/APTHunter) — MITRE ATT&CK group and technique context
- [InfoHunter](https://github.com/feedphantom/InfoHunter) — on-demand OSINT for domains, emails and usernames
- [WatchHunter](https://github.com/feedphantom/WatchHunter) — public-source monitoring and alerts
- [DetectionHunter](https://github.com/feedphantom/DetectionHunter) — Windows/Sysmon log review and indicator matching
- [CaseHunter](https://github.com/feedphantom/CaseHunter) — local investigation cases and evidence

See the [end-to-end demo](https://github.com/feedphantom/HunterSuite/tree/main/examples/demo) for a synthetic case that walks through all seven tools. Releases: [ReverseHunter releases](https://github.com/feedphantom/ReverseHunter/releases) · [HunterSuite releases](https://github.com/feedphantom/HunterSuite/releases).

On macOS/Linux, start it with `bash run.sh` (equivalent of `run.ps1` on Windows; `bash run.sh --install-only` only prepares `.venv`). It serves on `http://127.0.0.1:8513`. For a reproducible install of the pinned stack, `requirements-lock.txt` freezes the full dependency set (see the header of that file for the Python versions it covers); `requirements.txt` remains the direct-dependency list.

## Start

Python 3.11 or later and the dependencies in `requirements.txt` are required
(including Capstone for the disassembly layer). `yara-python` is pinned
with a `python_version < "3.14"` marker because 4.5.4 publishes wheels only
up to CPython 3.13; on Python 3.14 the YARA layer reports itself
unavailable and the rest of triage still works. From this folder in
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

Load the synthetic PE, ELF, Mach-O or .NET demo, or upload a file (read-only, up to
32 MiB). The demo binaries are generated in code, contain no executable
code, and use inert indicators (`gateway.example.test`, `192.0.2.42`).

The base report includes:

- MD5, SHA-1 and SHA-256 hashes, size and overall entropy.
- PE sections and imports (DLL + function, ordinals included), ELF
  sections and imported dynamic symbols, or Mach-O segments/sections and
  imported symbols, each section with entropy and writable/executable
  flags.
- ASCII and UTF-16LE strings, with IoC extraction: URLs, domains, IPs,
  emails, registry keys, mutexes and Windows paths. Defanged or invalid
  values are not guessed.
- Capability leads mapped to MITRE ATT&CK from imported APIs and known
  string patterns (for example `VirtualAllocEx` + `WriteProcessMemory` +
  `CreateRemoteThread` → T1055, Run-key strings → T1547.001). Evidence is
  listed per technique; there is no automatic attribution and no malware
  verdict.

Parsers are hand-written, bounds-checked and tolerant: a truncated or
malformed PE/ELF/Mach-O/.NET file produces warnings, not a crash. This is triage, not a
disassembler — use Ghidra or similar for deep reversing. On top of the base
report sit further static layers:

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

### Embedded configuration and IoC candidates

On top of plain IoC extraction, the report lists configuration-shaped
candidates recovered from the strings already extracted (plain, XOR-recovered
and constructed): C2-style URLs with a path/query, host:port endpoints, onion
services, chat/webhook endpoints, user-agent strings and `key=value` config
pairs (campaign, sleep, mutex, …). Base64/hex blobs found in strings are
decoded locally and kept only when the decoded text contains an indicator
shape; XOR keys already detected in this sample are also applied to those
blobs, so a blob that only becomes an indicator after XOR still surfaces,
labelled with the key. Every candidate carries evidence (source string, file
offset, encoding, XOR key/blob where relevant), is shown defanged in the UI,
and travels in the static bundle as an `embedded_config` finding plus
entities. Nothing is executed, resolved or visited, and a candidate does not
prove runtime use or attribution; legitimate software also embeds URLs,
endpoints and config pairs.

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

### Mach-O (macOS)

Thin and fat (universal) Mach-O, 32- and 64-bit, either endianness:
segments and sections with entropy and protections, linked dylibs (with
versions), RPATHs, UUID, build/platform version, LC_MAIN entry point,
code-signature presence (not verified) and encryption-info cryptid.
Imported/exported symbols come from LC_SYMTAB, with the
two-level-namespace library ordinal resolved to the linked dylib, and
macOS capability leads (LaunchAgents/launchctl persistence T1543.001,
osascript T1059.002, keychain T1555.001, dyld dynamic loading T1129…)
carry the same evidence as PE/ELF leads. Honest limits: dyld
bind-opcode imports (LC_DYLD_INFO) are flagged but not decoded, so a
stripped binary that binds everything through opcodes shows few imports;
Objective-C/Swift metadata and the code signature itself are not parsed.

### .NET (CLR) metadata

When a PE carries a CLR directory (data directory 14), the CLI header
and ECMA-335 metadata are read with a bounded stdlib parser: runtime and
metadata versions, streams (#~, #Strings, #US, #GUID, #Blob), assembly
and assembly references, type references/definitions, method/member
references (resolved to `Namespace.Type.Method`), fields, and P/Invoke
imports (ImplMap), which join the normal import table. #US user strings
are a first-class IoC source, and member references feed capability
leads (DownloadString → T1105, reflective `Assembly.Load` → T1620,
encoded PowerShell in a user string → T1059.001). Limits: signatures
and IL are not decoded, so this is names-and-structure triage, not a
decompiler; a referenced member is a lead, not proof it is called.

### Constructed strings (FLOSS-style, no emulation)

Real FLOSS emulates the sample; ReverseHunter never executes or
emulates code. This layer pattern-matches the x86/x86-64 byte shapes
compilers use to build strings at runtime — immediate stores to stack
slots, byte pushes and immediate-register chunks — and reassembles the
text (ASCII and UTF-16LE chunks), each hit with file offset, chunk count
and kind as evidence. Recovered strings feed IoC and capability
extraction like XOR strings, behind an interesting/prose filter and
scan/output caps so random immediates do not flood the report. Limits:
strings built by loops, decoders or arithmetic are not recovered, and
ARM64 construction shapes are not matched yet.

### Deep capability rules (capa-style)

Twenty-five rules in the spirit of Mandiant capa combine features — imported
APIs, plain, XOR-recovered and constructed strings, disassembly call sites and
instruction patterns, and structural traits (packer lead, XOR strings,
writable+executable or high-entropy section) — with nested all/any logic.
They cover classic/APC process injection and process hollowing, keylogging
and screen capture, LSASS credential access, Run-key/service/scheduled-task
persistence, download-and-execute, HTTP and socket C2 surfaces, anti-debug
checks, sandbox timing evasion, dynamic API resolution,
unpacking/deobfuscation, recovery inhibition and encryption-with-impact,
system discovery, encoded PowerShell execution, macOS launch-agent
persistence, shell/AppleScript execution and keychain access, and .NET
download-and-execute and reflective assembly loading. Features include
Mach-O symbols, .NET #US/member-reference text, constructed strings and
structural traits (is-.NET, is-Mach-O, constructed strings). Each matched rule is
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
with weights and the points each signal contributed (table + bar chart), the
shared imports, strings and techniques, and a per-facet diff — imports,
strings, ATT&CK techniques, capabilities and section names that only sample
A or only sample B has (lists capped at 50, counts complete) — downloadable
as a JSON similarity report. It groups
variants for review; it is not family identification or attribution, and
packed or rebuilt variants of the same code can score low.

## Your YARA rules

The **Your YARA rules** workspace runs rules you supply — pasted or
uploaded as a single `.yar`/`.yara` file (up to 1 MiB) — against the
analysed sample with libyara (`yara-python`). The sample is handed to
libyara as an in-memory byte string only (`rules.match(data=...)`): it is
never executed, loaded, mapped or written to disk, and the analysed bytes
are kept only in the local Streamlit session. `include` directives are
rejected so a rule file cannot pull other files from disk into the
compilation; bring one self-contained file (YARA modules such as `pe`,
`elf`, `math` and `hash` still work, as they only parse the bytes). The
scan has a configurable timeout (30 s by default), and the report caps
what it returns: at most 200 matching rules, 20 instances per string
identifier, and a 32-byte hex/ASCII preview per instance.

Each match lists the rule name, namespace, tags and meta exactly as the
rule author wrote them, plus every matched string identifier with its
offsets and matched lengths as evidence, and the SHA-256 of the rule
source for provenance. Matches also travel in the static bundle as
`yara_match` findings (a scan of a different sample is dropped, never
misattributed). A match means the rule's condition held over the bytes —
it is a lead, not a malware verdict and not attribution, whatever the rule
is named; rules can match benign files, and packed or rebuilt variants
can evade them. No match does not prove the file is clean. The workspace
is prefilled with `examples/demo.yar`, a synthetic rule that matches only
the inert demo binaries. Without `yara-python` installed (for example on
Python 3.14, which has no 4.5.4 wheel yet) the workspace says so and the
rest of triage keeps working.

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

Under **Exchange** you first pick a TLP classification
(TLP:CLEAR/GREEN/AMBER/RED, default TLP:AMBER) and can download:

- A **triage report** (PDF and standalone HTML, Spanish/English) on the
  shared Hunter template: executive summary with hashes, capabilities
  and ATT&CK techniques with evidence, IoC candidates, structure and a
  bounded strings sample, all marked unverified. TLP is printed in the
  report banner/watermark and metadata, in bundle metadata and in the
  YARA draft `classification` meta. It is a sharing instruction, not
  encryption.

- A `hunter.bundle/v1` bundle for the static report and/or the
  sandbox/Volatility report, with hashes and IoCs as entities, capability
  and deep-rule findings with ATT&CK references and evidence, your own
  YARA matches as `yara_match` findings with offsets and the rules
  SHA-256, the obfuscation report and disassembly call sites/string
  references/patterns (without the raw instruction regions), and
  `verification: unverified` provenance. **Add to case** delivers it to an
  open CaseHunter case through the local queue.
- **«Ya visto en la suite» / “Already seen in the suite”** panel in the static report: prior mentions of the sample hashes, embedded-config hosts/IPs and IoC domains/IPs (max 10) in the shared local index, via hunter-shared `find_prior_mentions`. Read-only and offline, never automatic attribution; the sample is neither executed nor stored, this analysis' own indexed rows are excluded, and a missing index stays an honest empty panel.
- **Index this analysis in the global search** (opt-in, next to Add
  to case): makes the analysis findable from HunterSuite without
  sending it to any case. Only bundle metadata, hashes, IoCs and
  already-extracted strings are indexed (`rh-index:` namespace);
  the sample is never stored, and **Remove this analysis from the
  index** retires exactly those rows. There is no automatic prune:
  ReverseHunter keeps no local source to enumerate from, so suite
  pruning skips this producer rather than guessing.
- An experimental YARA rule anchored to strings actually observed in the
  file (interesting strings first, PE/ELF magic condition, deterministic
  ID). Review and broaden it before any production use; it is a draft, not
  a detection guarantee. You can test it straight away by pasting it into
  **Your YARA rules**.

## Validation

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Tests cover the synthetic PE/ELF parsers, imports, IoC boundaries and
truncated files; packer/XOR recovery; Capstone disassembly of the entry
point, IAT call sites, string references and patterns; the deep capability
rules; sample similarity and imphash; running user YARA rules over the
synthetic demo bytes (match evidence and offsets, compile errors,
`include` rejection, size caps, missing-engine degradation and bundle
provenance); all four sandbox formats plus Volatility ingest; APTHunter
link building; YARA draft determinism; and bundle validation against the
suite schema. They use only synthetic, inert data and never execute a
sample. CI runs the suite on Ubuntu and Windows across Python 3.11–3.14
(the YARA engine tests run where `yara-python` has wheels, 3.11–3.13,
and skip cleanly on 3.14).

## Quality checks / Comprobaciones de calidad

Lint (ruff) and a coverage threshold (65%, a ratchet set
below the measured baseline) are configured in `pyproject.toml`; the
bundle contract tests (`tests/test_bundle_contract.py`, synthetic and
offline) check that this tool's `hunter.bundle/v1` output is accepted by
CaseHunter/HunterSuite. Dev tools: `python -m pip install -r
requirements-dev.txt`, then `python -m ruff check .` and
`python -m coverage run -m unittest discover -s tests &&
python -m coverage report`. Details, limits (E501/`ruff format` not yet
enforced) and the applied CI workflow: [docs/quality.md](docs/quality.md).

Lint (ruff) y umbral de cobertura (65%, trinquete por
debajo de la línea base medida) están en `pyproject.toml`; los tests de
contrato del bundle (`tests/test_bundle_contract.py`, sintéticos y sin
red) comprueban que la salida `hunter.bundle/v1` de esta herramienta la
aceptan CaseHunter/HunterSuite. Detalle y workflow exacto pendiente de
aplicar por la web de GitHub: [docs/quality.md](docs/quality.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, ground rules (local-first,
no automatic attribution, synthetic data only, ES/EN strings) and the PR
checklist. Security reports follow [SECURITY.md](SECURITY.md): private
first, synthetic reproducers only.

The suite's shared contract lives in the `hunter-shared` package (v0.3.0,
pinned by full commit SHA `4eccd9aa41dd5556f52fe4ef87e2fb65ab563c6e` in
`requirements.txt`, `requirements-lock.txt` and `pyproject.toml`);
`hunter_common.py` and `hunter_bridge.py` are thin local compatibility
shims re-exporting from `hunter_shared`, and new code imports
`hunter_shared` directly. `ui_states.py` is likewise a thin shim over `hunter_shared.ui_states`.

## License

MIT License. See [LICENSE](LICENSE).

Mach-O (thin, fat and 32-bit big-endian) and .NET parser tests and the
constructed-string false-positive guard run in the same suite.
