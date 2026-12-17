"""Run the analyst's own YARA rules against the sample bytes.

The sample is only ever passed to libyara as an in-memory byte string
(``rules.match(data=...)``): it is never executed, loaded, mapped or
written to disk by this module. Rules are compiled from source text the
analyst supplies; ``include`` directives are rejected so a rule file
cannot pull other files from the local disk into the compilation.

A match means the rule's condition held over the bytes. It is an
investigative lead with offsets as evidence, not a malware verdict and
not attribution: rule names, tags and meta are whatever the rule author
wrote, and a rule can match benign files or miss packed variants.
"""
from __future__ import annotations

import hashlib
import re

MAX_RULE_BYTES = 1 * 1024 * 1024        # 1 MiB of rule source
MAX_SAMPLE_BYTES = 32 * 1024 * 1024     # same cap as static triage
MAX_MATCHES = 200                       # rules reported per scan
MAX_INSTANCES = 20                      # string instances per identifier
PREVIEW_BYTES = 32                      # matched bytes previewed per instance
DEFAULT_TIMEOUT = 30                    # seconds, libyara scan timeout

_INCLUDE = re.compile(r"^\s*include\s+[\"']", re.M)


def _load_yara():
    try:
        import yara
    except ImportError:
        return None
    return yara


def yara_available() -> bool:
    return _load_yara() is not None


def _preview(raw: bytes) -> dict:
    chunk = raw[:PREVIEW_BYTES]
    return {
        "hex": chunk.hex(),
        "ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in chunk),
        "truncated": len(raw) > PREVIEW_BYTES,
    }


def _meta_value(value) -> object:
    if isinstance(value, (bool, int, float)):
        return value
    return str(value)[:500]


def scan_bytes(data: bytes, rules_source: str | bytes,
               timeout: int = DEFAULT_TIMEOUT) -> dict:
    """Compile ``rules_source`` and match it against ``data`` (bytes only).

    Returns a JSON-serialisable report. When yara-python is not installed
    the report has ``available: False`` and no matches, so the rest of
    triage keeps working (same degradation as the Capstone layer).
    Raises ``ValueError`` for empty/oversized input, ``include``
    directives and rule compile errors.
    """
    if isinstance(rules_source, bytes):
        try:
            rules_text = rules_source.decode("utf-8")
        except UnicodeDecodeError as error:
            raise ValueError("YARA rules are not valid UTF-8 text") from error
    else:
        rules_text = rules_source
    rules_bytes = rules_text.encode("utf-8")
    if not rules_text.strip():
        raise ValueError("No YARA rules supplied")
    if len(rules_bytes) > MAX_RULE_BYTES:
        raise ValueError(
            f"YARA rules too large (max {MAX_RULE_BYTES // 1024} KiB)")
    if len(data) > MAX_SAMPLE_BYTES:
        raise ValueError(
            f"Sample too large to scan (max {MAX_SAMPLE_BYTES // 1048576} MiB)")
    if _INCLUDE.search(rules_text):
        raise ValueError(
            "YARA 'include' directives are not allowed: paste or upload a "
            "single self-contained rule file so nothing else is read from disk")
    if timeout <= 0:
        raise ValueError("Timeout must be a positive number of seconds")

    report = {
        "available": False,
        "engine": "yara-python",
        "engine_version": None,
        "rules_sha256": hashlib.sha256(rules_bytes).hexdigest(),
        "sample_sha256": hashlib.sha256(data).hexdigest(),
        "sample_size": len(data),
        "timeout_seconds": timeout,
        "matches": [],
        "warnings": [],
        "executed": False,
        "note": ("Matches are leads over the sample bytes, not a malware "
                 "verdict or attribution. No match does not prove the "
                 "file is clean."),
    }
    yara = _load_yara()
    if yara is None:
        report["warnings"].append(
            "yara-python is not installed, so user YARA rules were not run. "
            "It ships wheels for Python 3.11-3.13; on Python 3.14 install "
            "it from source or use an older interpreter for this layer.")
        return report
    report["available"] = True
    report["engine_version"] = getattr(yara, "__version__", None)
    try:
        rules = yara.compile(source=rules_text)
    except yara.Error as error:
        raise ValueError(f"YARA compile error: {error}") from error
    try:
        found = rules.match(data=data, timeout=timeout)
    except yara.TimeoutError as error:
        raise ValueError(
            f"YARA scan timed out after {timeout}s; simplify the rules "
            "or raise the timeout") from error
    except yara.Error as error:
        raise ValueError(f"YARA scan error: {error}") from error

    matches = []
    for match in sorted(found, key=lambda m: (m.namespace, m.rule)):
        strings = []
        for string in match.strings:
            instances = [{
                "offset": instance.offset,
                "matched_length": instance.matched_length,
                "preview": _preview(instance.matched_data),
            } for instance in string.instances[:MAX_INSTANCES]]
            strings.append({
                "identifier": string.identifier,
                "instances": instances,
                "instances_truncated": len(string.instances) > MAX_INSTANCES,
            })
        matches.append({
            "rule": match.rule,
            "namespace": match.namespace,
            "tags": list(match.tags),
            "meta": {key: _meta_value(value)
                     for key, value in match.meta.items()},
            "strings": strings,
        })
    if len(matches) > MAX_MATCHES:
        report["warnings"].append(
            f"{len(matches)} rules matched; only the first {MAX_MATCHES} "
            "(by namespace and rule name) are reported.")
        matches = matches[:MAX_MATCHES]
    report["matches"] = matches
    return report
