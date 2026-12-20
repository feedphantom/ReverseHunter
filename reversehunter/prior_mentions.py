"""«Ya visto en la suite» panel for the analysed sample (tanda 4).

Reuses hunter-shared ``find_prior_mentions`` / ``render_prior_mentions``
exactly as InfoHunter does for domains/IPs: read-only lookup in the
shared local index, no network, no automatic attribution — a prior
match is a lead to verify in its original context. The sample is never
executed, resolved, visited or stored by this lookup; only its hashes
and already-extracted config/IoC hosts are compared against what the
local index already holds. When the shared index does not exist yet
the lookup returns [] and the panel says so honestly instead of
creating anything or failing.

Checked entities, in order: sample hashes (SHA-256/SHA-1/MD5),
embedded-config candidate hosts/IPs (C2/url/onion/host:port; webhook
hosts are generic service domains and are skipped), then static IoC
domains/IPs. Capped at ``MAX_ENTITIES`` with an on-screen note when
the report carries more. This analysis' own indexed rows (case
delivery ``rh-`` ids and opt-in ``rh-index:`` ids) are excluded so it
never "warns about itself"; a previous analysis of the same sample
sent to a case still shows, which is exactly the point.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

MAX_ENTITIES = 10
MENTIONS_PER_ENTITY = 10
_HASH_RE = re.compile(r"(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})\Z")
_CONFIG_KINDS = ("c2_url", "url", "onion", "host_port")


def _host(value: object) -> str:
    """Host/IP from a config candidate value (URL, host:port, onion)."""
    text = str(value or "").strip()
    if "://" in text:
        return (urlsplit(text).hostname or "").rstrip(".")
    host, sep, port = text.rpartition(":")
    if sep and port.isdigit() and host:
        text = host.strip("[]")
    return text.rstrip(".")


def _valid(value: str) -> bool:
    if _HASH_RE.fullmatch(value):
        return True
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return "." in value and " " not in value and len(value) >= 4


def report_entities(report: dict) -> list[str]:
    """Deduped checkable entities: hashes, config hosts, IoC hosts."""
    from hunter_bridge import normalize_entity

    seen: set[str] = set()
    entities: list[str] = []

    def add(value: object) -> None:
        text = str(value or "").strip().casefold()
        normalized = normalize_entity(text)
        if text and _valid(text) and normalized not in seen:
            seen.add(normalized)
            entities.append(text)

    hashes = report.get("hashes") or {}
    for algo in ("sha256", "sha1", "md5"):
        add(hashes.get(algo))
    embedded = report.get("embedded_config") or {}
    for candidate in embedded.get("candidates", []) or []:
        if isinstance(candidate, dict) and candidate.get("kind") in _CONFIG_KINDS:
            add(_host(candidate.get("value")))
    iocs = report.get("iocs") or {}
    for value in iocs.get("domains", []) or []:
        add(value)
    for value in iocs.get("ips", []) or []:
        add(value)
    return entities


def report_exclude(report: dict) -> set[tuple[str, str]]:
    """This analysis' own indexed rows, both id namespaces."""
    try:
        from reversehunter.bundle import static_bundle

        bundle = static_bundle(report)
    except Exception:  # noqa: BLE001 - panel must never break the report
        return set()
    exclude = set()
    for finding in bundle.get("findings", []):
        finding_id = str(finding.get("id") or "")
        if finding_id:
            exclude.add(("ReverseHunter", finding_id))
            exclude.add(("ReverseHunter", "rh-index:" + finding_id))
    return exclude


def collect_prior_mentions(entities, exclude=None) -> list[tuple[str, list[dict]]]:
    """[(entity, mentions)] for the capped entity list; []-safe.

    ``find_prior_mentions`` already returns [] when the shared index is
    absent/corrupt and never creates it or touches the network.
    """
    from hunter_bridge import find_prior_mentions

    return [
        (entity, find_prior_mentions(entity, limit=MENTIONS_PER_ENTITY,
                                     exclude=exclude))
        for entity in list(entities)[:MAX_ENTITIES]
    ]


def render_prior_panel(report: dict, language: str = "es") -> int:
    """Render the «ya visto en la suite» expander; returns mention count."""
    import streamlit as st

    from hunter_bridge import render_prior_mentions
    from hunter_common import t

    entities = report_entities(report)
    if not entities:
        return 0
    collected = collect_prior_mentions(entities, exclude=report_exclude(report))
    total = sum(len(mentions) for _entity, mentions in collected)
    with st.expander(t("Ya visto en la suite", "Already seen in the suite")):
        if not total:
            st.caption(t(
                "Sin menciones previas de los hashes ni de los hosts de "
                "config/IoC de esta muestra ("
                + ", ".join(f"«{e}»" for e, _m in collected)
                + ") en el índice compartido local (consulta solo local, "
                "sin red; la muestra no se ejecuta ni se guarda; si el "
                "índice aún no existe, no se crea).",
                "No prior mentions of this sample's hashes or config/IoC "
                "hosts (" + ", ".join(f"“{e}”" for e, _m in collected)
                + ") in the local shared index (local-only lookup, no "
                "network; the sample is neither executed nor stored; a "
                "missing index is not created).",
            ))
        for entity, mentions in collected:
            if mentions:
                render_prior_mentions(entity, mentions, language=language)
        if len(entities) > MAX_ENTITIES:
            st.caption(t(
                f"El informe tiene {len(entities)} entidades "
                f"consultables; se comprueban las primeras {MAX_ENTITIES} "
                "(hashes primero, luego config e IoC).",
                f"The report has {len(entities)} checkable entities; the "
                f"first {MAX_ENTITIES} are checked (hashes first, then "
                "config and IoCs).",
            ))
    return total
