"""Embedded configuration / IoC candidate extraction (static, read-only).

Scans the strings a static report already recovered -- plain ASCII/UTF-16,
single-byte XOR-recovered and constructed (stack/push) strings -- for
configuration-shaped leads: C2-style URLs and host:port endpoints, onion
services, chat/webhook endpoints, user-agent strings, ``key=value`` config
pairs and Base64/hex blobs that decode (optionally after applying an XOR key
already detected in this sample) to printable text containing an indicator.

Every candidate carries its evidence: source string, file offset, encoding
and, when relevant, the XOR key or blob it came from. Candidates are leads
for the analyst, never proof of runtime use, a malware verdict or
attribution. Nothing is executed, resolved, visited or sent anywhere; the
sample is only read as bytes/text already extracted from it.
"""
from __future__ import annotations

import base64
import binascii
import ipaddress
import re

MAX_CANDIDATES = 300
MAX_BLOBS = 200
MAX_BLOB_BYTES = 4096

_URL = re.compile(r"https?://[^\s\"'<>\\]{4,300}", re.I)
_HOST_PORT = re.compile(
    r"\b((?:[a-z0-9-]+\.)+[a-z]{2,24}|(?:\d{1,3}\.){3}\d{1,3}):(\d{2,5})\b", re.I)
_ONION = re.compile(r"\b[a-z2-7]{16,56}\.onion\b", re.I)
_WEBHOOK = re.compile(
    r"https?://(?:discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|"
    r"hooks\.slack\.com/services)/[^\s\"'<>\\]{4,200}", re.I)
_USER_AGENT = re.compile(
    r"\bMozilla/\d\.\d[^\s\"']*(?:\s*\([^)]{0,120}\))?(?:\s+[\w./-]{2,60}){0,4}")
_CONFIG_PAIR = re.compile(
    r"\b(campaign|bot[_-]?id|build[_-]?id|version|sleep|jitter|mutex|"
    r"install[_-]?path|persistence|key|password|token|channel|group|"
    r"server|host|port|url|domain|user[_-]?agent|interval|timeout)"
    r"\s*[:=]\s*\"?([^\s\"',;]{1,120})", re.I)
_BASE64 = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")
_HEX = re.compile(r"\b(?:[0-9a-fA-F]{2}){16,}\b")
_INDICATOR = re.compile(
    r"https?://|\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|info|xyz|top|site|"
    r"online|test|example|invalid|local)\b|\b(?:\d{1,3}\.){3}\d{1,3}\b|"
    r"CurrentVersion\\|Global\\|powershell", re.I)


def defang(value: str) -> str:
    """Defanged copy for safe display/sharing (raw value stays in `value`)."""
    return (value.replace("http://", "hxxp://").replace("https://", "hxxps://")
            .replace(".", "[.]"))


def _valid_host_port(host: str, port: str) -> bool:
    if not (1 <= int(port) <= 65535):
        return False
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host):
        try:
            ipaddress.ip_address(host)
        except ValueError:
            return False
    return True


def _printable(raw: bytes) -> str | None:
    if not raw or len(raw) > MAX_BLOB_BYTES:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(text) < 8:
        return None
    printable = sum(1 for char in text if char.isprintable() or char in "\t")
    if printable / len(text) < 0.95:
        return None
    return text.strip()


def _decode_blob(kind: str, blob: str) -> bytes | None:
    try:
        if kind == "base64":
            padded = blob + "=" * (-len(blob) % 4)
            return base64.b64decode(padded, validate=False)
        return binascii.unhexlify(blob)
    except (ValueError, binascii.Error):
        return None


def extract_embedded_config(strings: list[dict],
                            xor_strings: list[dict] | None = None) -> dict:
    """Extract config/IoC candidates from recovered strings, with evidence.

    ``strings`` items carry ``text``/``offset``/``encoding`` as produced by
    the static layer; ``xor_strings`` items also carry the detected ``key``.
    Detected XOR keys are applied to decoded Base64/hex blobs as a second
    pass, so a blob that only becomes an indicator after XOR still surfaces
    -- labelled with the key, never silently merged with plain findings.
    """
    xor_strings = xor_strings or []
    detected_keys = sorted({item["key"] for item in xor_strings
                            if isinstance(item.get("key"), int)
                            and 1 <= item["key"] <= 255})
    key_by_text = {item["text"]: item["key"] for item in xor_strings
                   if isinstance(item.get("key"), int)}
    candidates: dict[tuple[str, str], dict] = {}

    def add(kind: str, value: str, item: dict, source: str,
            xor_key: int | None = None, decoded_from: str = "") -> None:
        value = value.strip().rstrip(".,;)\"'")
        if not value or len(candidates) >= MAX_CANDIDATES:
            return
        key = (kind, value.casefold())
        if key in candidates:
            return
        candidates[key] = {
            "kind": kind, "value": value, "defanged": defang(value),
            "source": source,
            "offset": item.get("offset"),
            "encoding": item.get("encoding", ""),
            "xor_key": xor_key if xor_key is not None
                       else key_by_text.get(item.get("text", "")),
            "decoded_from": decoded_from,
            "evidence": str(item.get("text", ""))[:240],
            "verification": "unverified",
        }

    def scan_text(text: str, item: dict, source: str,
                  xor_key: int | None = None, decoded_from: str = "") -> None:
        for match in _WEBHOOK.finditer(text):
            add("webhook", match.group(), item, source, xor_key, decoded_from)
        for match in _URL.finditer(text):
            url = match.group()
            # A bare scheme+host is already a plain IoC; a path/query is
            # the config-shaped part (beacon/check-in endpoint lead).
            rest = re.sub(r"^https?://[^/]+", "", url, flags=re.I)
            add("c2_url" if rest.strip("/") else "url", url, item, source,
                xor_key, decoded_from)
        for match in _ONION.finditer(text):
            add("onion", match.group().lower(), item, source, xor_key,
                decoded_from)
        for match in _HOST_PORT.finditer(text):
            host, port = match.group(1), match.group(2)
            if _valid_host_port(host, port) and "://" not in text[max(0, match.start() - 8):match.start() + len(host)]:
                add("host_port", f"{host.lower()}:{port}", item, source,
                    xor_key, decoded_from)
        for match in _USER_AGENT.finditer(text):
            add("user_agent", match.group().strip(), item, source, xor_key,
                decoded_from)
        for match in _CONFIG_PAIR.finditer(text):
            name, value = match.group(1).lower(), match.group(2)
            # Skip pairs whose value is just the tail of a URL/path already
            # captured, and numeric noise for non-numeric keys.
            if value.startswith("//"):
                continue
            add(f"config:{name}", value, item, source, xor_key, decoded_from)

    blobs_seen = 0
    for item in strings:
        text = str(item.get("text", ""))
        if not text:
            continue
        encoding = str(item.get("encoding", ""))
        source = ("xor" if encoding.startswith("xor")
                  else "constructed" if "constructed" in encoding
                  or "stack" in encoding or "push" in encoding
                  else "plain")
        scan_text(text, item, source)
        # Second pass: encoded blobs inside the string. Bounded and only
        # kept when the decoded text contains an indicator shape.
        for kind, pattern in (("base64", _BASE64), ("hex", _HEX)):
            for match in pattern.finditer(text):
                if blobs_seen >= MAX_BLOBS:
                    break
                blob = match.group()
                if kind == "base64" and len(blob) % 4 == 1:
                    continue
                raw = _decode_blob(kind, blob)
                if raw is None or len(raw) > MAX_BLOB_BYTES:
                    continue
                blobs_seen += 1
                decoded = _printable(raw)
                if decoded and _INDICATOR.search(decoded):
                    scan_text(decoded, item, f"{kind}-decoded",
                              decoded_from=blob[:80])
                    add(f"{kind}_decoded", decoded[:300], item,
                        f"{kind}-decoded", decoded_from=blob[:80])
                for xor_key in detected_keys:
                    xored = _printable(bytes(b ^ xor_key for b in raw))
                    if xored and _INDICATOR.search(xored):
                        scan_text(xored, item, f"{kind}+xor-decoded",
                                  xor_key=xor_key, decoded_from=blob[:80])
                        add(f"{kind}_xor_decoded", xored[:300], item,
                            f"{kind}+xor-decoded", xor_key=xor_key,
                            decoded_from=blob[:80])

    ordered = sorted(candidates.values(),
                     key=lambda c: (c["kind"], c["value"].casefold()))
    by_kind: dict[str, int] = {}
    for candidate in ordered:
        by_kind[candidate["kind"]] = by_kind.get(candidate["kind"], 0) + 1
    return {
        "candidates": ordered,
        "counts": by_kind,
        "detected_xor_keys": detected_keys,
        "blobs_examined": blobs_seen,
        "note": ("Embedded config/IoC candidates from static strings only; "
                 "nothing was executed, resolved or visited. A candidate "
                 "does not prove runtime use or attribution."),
    }
