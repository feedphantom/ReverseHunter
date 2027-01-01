# Changelog

All notable changes to ReverseHunter are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
See `RELEASING.md` for how a release is cut; tags and GitHub Releases are published on GitHub.

## [Unreleased]

### Fixed

- Changelog check: corrected the grep pattern so added `Unreleased`
  entries are detected.

### Changed

- Release automation documented: a monthly workflow prepares the
  release PR from the `Unreleased` changelog entries (merge to
  publish; nothing is auto-merged), and a changelog check requires
  every PR to add its `Unreleased` entry (`no-changelog` label for
  docs/CI-only changes). `RELEASING.md` and the PR template updated
  to match; `release.yml` already creates the tag and GitHub
  Release on merge.

### Added

- «Ya visto en la suite» panel (tanda 4): the static report checks the
  shared local index for prior mentions of the sample hashes
  (SHA-256/SHA-1/MD5), embedded-config candidate hosts/IPs (webhook
  hosts skipped as generic) and static IoC domains/IPs, capped at 10
  entities with an on-screen note when the report carries more.
  Reuses hunter-shared `find_prior_mentions` / `render_prior_mentions`
  as InfoHunter does: read-only, no network, no automatic
  attribution; the sample is never executed or stored by the lookup,
  this analysis' own `rh-`/`rh-index:` rows are excluded, and a missing
  index renders an honest empty panel without creating anything.


- Opt-in "index this analysis" for the suite global search
  (tanda 3): the Exchange view can index the static/sandbox
  analysis in the shared Hunter index without sending it to a case
  (`reversehunter/indexing.py`, stable `rh-index:` namespace,
  distinct from case-delivery `rh-` ids). Only what the bundle
  already carries is stored — metadata, hashes, IoCs and
  already-extracted strings/config candidates; the sample is never
  stored and sample-shaped payloads are rejected. A matching
  "remove this analysis from the index" action retires exactly
  those rows. Limit: there is no automatic prune for `rh-index:`
  rows — ReverseHunter is stateless and keeps no local source to
  enumerate a keep-set from, so HunterSuite prune reports this
  producer as skipped instead of guessing; removal is the explicit
  action here or clearing the producer in HunterSuite.

### Changed

- `hunter-shared` pin bumped to v0.3.0 (full commit SHA): FTS5 search
  engine in the shared index (multi-term/phrase/prefix queries, accent
  folding, BM25 ranking, snippets, severity/kind/entity-type/case/date
  filters, facets and index pruning helpers). No behaviour change in
  this tool beyond the shared search index.

## [0.3.0] - 2026-12-19

### Changed

- `ui_states.py` moved into `hunter-shared` v0.2.0
  (`hunter_shared.ui_states`, pin bumped by full commit SHA); the
  local file is now a thin compatibility shim re-exporting it,
  like `hunter_common.py` / `hunter_bridge.py`. No behaviour
  change.

- Documentation cleanup after the `hunter-shared` migration:
  `RELEASING.md`, `CONTRIBUTING.md`, `README.md`, `docs/` and the pull
  request template no longer describe the retired
  `shared_code_manifest.json` / vendored `hunter_common.py` copies;
  they now document the thin local shims and the `hunter-shared`
  v0.1.1 pin by full commit SHA. `ui_states.py` is still vendored
  locally and is documented as such.
- Migration to the shared `hunter-shared` package (v0.1.1, pinned by
  full commit SHA in `requirements.txt`, `requirements-lock.txt` and
  `pyproject.toml`), following the DetectionHunter pilot and the
  WatchHunter migration: `hunter_common.py` and `hunter_bridge.py` are
  now thin compatibility shims re-exporting from
  `hunter_shared.common` / `hunter_shared.bridge` /
  `hunter_shared.ui`, including the suite branding helpers
  (`setup_page`, brand header/footer, icon/version resolution via this
  checkout as `base_dir`), so `shared_code_manifest.json` is retired in
  favour of a pin test. Bundle/index contract unchanged; the sample is
  still never executed; rollback is reverting this change.

- Suite visual polish: common dark theme, header/footer with version and suite link, and a per-tool SVG icon/favicon (shared crosshair system). README corrected to seven tools with release links; `run.sh` added for macOS/Linux and `requirements-lock.txt` added.

### Added

- Downloadable static-triage report (PDF and standalone HTML, ES/EN)
  on the shared Hunter template: hashes, capabilities and ATT&CK
  techniques with evidence, IoC candidates, structure, bounded strings
  sample and limitations, all marked unverified; the sample is never
  executed and no malware verdict or attribution is made.
- TLP classification selector (CLEAR/GREEN/AMBER/RED, default AMBER)
  in Exchange: report banner/watermark/metadata, bundle metadata and
  YARA draft `classification` meta. Sharing instruction only. Adds
  `reportlab==4.4.4`.
- Embedded configuration / IoC candidate extraction: C2-style URLs,
  host:port endpoints, onion/webhook endpoints, user-agent strings and
  `key=value` config pairs from plain/XOR/constructed strings, plus
  Base64/hex blobs decoded locally (with XOR keys already detected in the
  sample applied to blobs). Candidates carry evidence (offset, encoding,
  XOR key), are shown defanged, and travel in the static bundle as an
  `embedded_config` finding. Nothing is executed, resolved or visited.
- Sample-similarity report: per-signal point contributions (table + chart)
  and a per-facet diff (imports, strings, techniques, capabilities,
  sections only in A / only in B, capped lists with full counts),
  downloadable as JSON. Similarity still groups variants for review; it is
  not family identification or attribution.
- `CONTRIBUTING.md`, `SECURITY.md` (private reporting via GitHub's Security
  tab, synthetic reproducers only) and issue/PR templates.

## [0.2.0] - 2026-12-17

### Added

- "Your YARA rules" workspace: run a single self-contained `.yar`/`.yara`
  file you supply over the analysed sample bytes with libyara
  (`yara-python`, pinned for Python < 3.14 where wheels exist), in memory
  only — the sample is never executed, loaded or written to disk.
  Matches report rule/tags/meta and string offsets as evidence and
  travel in the static bundle as `yara_match` findings; a match is a
  lead, not a verdict or attribution.
- Versioned-release groundwork: `VERSION`, this changelog and
  `RELEASING.md`, so HunterSuite can pin known-good combinations of the
  suite once tags are published.
- Shared-code divergence check: `shared_code_manifest.json` pins the
  SHA-256 of `hunter_common.py` and `hunter_bridge.py` (copied across the
  suite) and `tests/test_shared_code_manifest.py` enforces it in the
  existing CI, with any pre-existing divergence recorded explicitly.

- Static-triage layers beyond the baseline: packer/XOR heuristics, light disassembly, deep capabilities, sample-similarity scoring (no attribution) and Volatility report ingest into the common timeline.
- ATT&CK capabilities link to APTHunter's reverse technique-to-groups view; only technique IDs travel between the tools.
- Shared code unified across the suite: every repository now carries
  the same `hunter_common.py` (suite sidebar includes ReverseHunter)
  and the same `hunter_bridge.py` (including the prior-mentions
  helpers), with `shared_code_manifest.json` back to `canonical`
  for both files. No behaviour change beyond the sidebar entry and
  the newly available bridge helpers.
- Three static layers: Mach-O parsing (thin/fat, 32/64-bit, segments,
  sections, dylibs, symtab imports with library ordinals, UUID,
  code-signature presence, macOS ATT&CK leads); .NET/CLR metadata
  (streams, assembly/type/method/member references, #US user strings as
  an IoC source, P/Invoke imports); and FLOSS-style constructed-string
  recovery (stack/push/immediate patterns, no emulation) feeding IoC
  and capability extraction. Inert synthetic Mach-O and .NET demos,
  five new deep capability rules (macOS persistence/execution/keychain,
  .NET download-and-execute and reflective loading), ES/EN UI panels,
  and the new layers in the exported bundle. The sample is still never
  executed; dyld bind opcodes, .NET signatures/IL and loop-built
  strings are stated limits.

## [0.1.0] - baseline (not yet tagged)

- Baseline recorded for the existing local-first application, before the
  first published release. Where the package already defined
  `__version__`, `VERSION` matches it.
