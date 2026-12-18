"""Downloadable static-triage report (PDF + standalone HTML), same
template as the rest of the suite.

Capabilities, IoC candidates and ATT&CK techniques with their static
evidence. The sample was never executed: a capability lead does not
prove the code runs, that the file is malicious, or any attribution.
Everything is marked unverified and lists are bounded with truncation
stated.
"""
from __future__ import annotations

import html

from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, Spacer

from hunter_common import utc_now

from .report_template import (build_report_pdf, bullets, data_table, esc,
                              styles, warning_box)
from .tlp import normalize_tlp, tlp_colors, tlp_guidance

_MAX_ROWS = 100
_MAX_STRINGS = 50


def _bounded(values, limit=_MAX_ROWS):
    values = list(values or [])
    return values[:limit], len(values)


def export_pdf(report: dict, *, sandbox: dict | None = None,
               language: str = "es", tlp: str | None = None,
               generated_at: str | None = None) -> bytes:
    lang = "es" if language == "es" else "en"
    level = normalize_tlp(tlp)
    generated = generated_at or utc_now()
    st = styles()

    def tr(es, en):
        return es if lang == "es" else en

    hashes = report.get("hashes") or {}
    iocs = report.get("iocs") or {}
    caps = report.get("capabilities") or []
    deep = report.get("deep_capabilities") or []

    summary = [
        warning_box(esc(tr(
            "(!) Sin verificar: triaje estático, la muestra no se ha "
            "ejecutado. Una capacidad observada no prueba que el código "
            "se ejecute ni que el archivo sea malicioso.",
            "(!) Unverified: static triage, the sample was not executed. "
            "An observed capability does not prove the code runs or "
            "that the file is malicious.")), st),
        Spacer(1, 3 * mm),
        data_table(
            [tr("Concepto", "Item"), tr("Valor", "Value")],
            [[esc(name), esc(value)] for name, value in (
                (tr("Archivo", "File"), report.get("name") or "—"),
                (tr("Formato", "Format"), report.get("format") or "—"),
                (tr("Tamaño (bytes)", "Size (bytes)"), report.get("size")),
                (tr("Entropía", "Entropy"), report.get("entropy")),
                ("MD5", hashes.get("md5") or "—"),
                ("SHA-1", hashes.get("sha1") or "—"),
                ("SHA-256", hashes.get("sha256") or "—"),
                (tr("Secciones", "Sections"),
                 len(report.get("sections") or [])),
                (tr("Imports", "Imports"),
                 len(report.get("imports") or [])),
                (tr("Strings", "Strings"),
                 len(report.get("strings") or [])),
                (tr("Capacidades", "Capabilities"), len(caps) + len(deep)),
                (tr("Ejecutada", "Executed"),
                 tr("No", "No") if not report.get("executed")
                 else tr("Sí", "Yes")),
                (tr("Clasificación", "Classification"), level),
            )], [45 * mm, 125 * mm], st),
    ]
    for note in (report.get("notes") or []) + (report.get("warnings") or []):
        summary.append(Paragraph(esc(note), st["muted"]))

    cap_rows = [[esc(cap.get("capability")), esc(cap.get("technique")),
                 esc("(!) " + tr("Sin verificar", "Unverified")),
                 esc(", ".join(str(x) for x in cap.get("evidence") or []))]
                for cap in caps[:_MAX_ROWS]]
    cap_rows += [[esc(rule.get("rule")), esc(rule.get("technique")),
                  esc("(!) " + tr("Sin verificar", "Unverified")),
                  esc(", ".join(str(x) for x in rule.get("evidence") or []))]
                 for rule in deep[:_MAX_ROWS]]
    capabilities = [data_table(
        [tr("Capacidad / regla", "Capability / rule"),
         tr("Técnica ATT&CK", "ATT&CK technique"),
         tr("Verificación", "Verification"), tr("Evidencia", "Evidence")],
        cap_rows, [45 * mm, 30 * mm, 30 * mm, 65 * mm], st,
        empty_text=esc(tr("Sin capacidades observadas.",
                          "No capabilities observed.")))]

    ioc_rows = []
    for kind in ("urls", "domains", "ips", "emails", "registry_keys",
                 "mutexes", "paths"):
        values, total = _bounded(iocs.get(kind))
        for value in values:
            ioc_rows.append([esc(kind), esc(value),
                             esc("(!) " + tr("Sin verificar",
                                             "Unverified"))])
        if total > len(values):
            ioc_rows.append([esc(kind), esc(tr(
                f"… y {total - len(values)} más (truncado)",
                f"… and {total - len(values)} more (truncated)")), esc("")])
    ioc_section = [
        Paragraph(esc(tr(
            "Candidatos extraídos de strings: pueden ser benignos, "
            "ejemplos o datos de prueba.",
            "Candidates extracted from strings: they may be benign, "
            "examples or test data.")), st["muted"]),
        data_table([tr("Tipo", "Type"), tr("Valor", "Value"),
                    tr("Verificación", "Verification")],
                   ioc_rows, [35 * mm, 100 * mm, 35 * mm], st,
                   empty_text=esc(tr("Sin IoC candidatos.",
                                     "No IoC candidates.")))]

    section_rows = [[esc(sec.get("name")), esc(sec.get("raw_size")),
                     esc(sec.get("virtual_size")), esc(sec.get("entropy")),
                     esc("X" if sec.get("executable") else "")
                     + esc("W" if sec.get("writable") else "")]
                    for sec in (report.get("sections") or [])[:_MAX_ROWS]]
    import_rows = [[esc(imp.get("library")), esc(imp.get("function"))]
                   for imp in (report.get("imports") or [])[:_MAX_ROWS]]
    structure = [
        Paragraph(tr("Secciones", "Sections"), st["subsection"]),
        data_table([tr("Nombre", "Name"), tr("Tamaño raw", "Raw size"),
                    tr("Tamaño virtual", "Virtual size"),
                    tr("Entropía", "Entropy"), "XW"],
                   section_rows,
                   [45 * mm, 35 * mm, 40 * mm, 30 * mm, 20 * mm], st,
                   empty_text=esc(tr("Sin secciones.", "No sections."))),
        Paragraph(tr("Imports", "Imports"), st["subsection"]),
        data_table([tr("Librería", "Library"), tr("Función", "Function")],
                   import_rows, [70 * mm, 100 * mm], st,
                   empty_text=esc(tr("Sin imports.", "No imports."))),
    ]
    if len(report.get("imports") or []) > _MAX_ROWS:
        structure.append(Paragraph(esc(tr(
            f"Imports truncados a {_MAX_ROWS} de "
            f"{len(report.get('imports') or [])}.",
            f"Imports truncated to {_MAX_ROWS} of "
            f"{len(report.get('imports') or [])}.")), st["muted"]))

    strings, total_strings = _bounded(report.get("strings"), _MAX_STRINGS)
    strings_section = [
        Paragraph(esc(tr(
            f"Muestra acotada: {len(strings)} de {total_strings} strings. "
            "Revisa antes de compartir: pueden contener rutas o datos "
            "sensibles.",
            f"Bounded sample: {len(strings)} of {total_strings} strings. "
            "Review before sharing: they may contain paths or sensitive "
            "data.")), st["muted"]),
        data_table([tr("Offset", "Offset"), tr("Codificación", "Encoding"),
                    tr("Texto", "Text")],
                   [[esc(hex(item.get("offset", 0))),
                     esc(item.get("encoding")),
                     esc(str(item.get("text") or "")[:300])]
                    for item in strings if isinstance(item, dict)],
                   [30 * mm, 35 * mm, 105 * mm], st,
                   empty_text=esc(tr("Sin strings.", "No strings."))),
    ]

    sections = [
        (tr("Resumen ejecutivo", "Executive summary"), summary),
        (tr("Capacidades y técnicas ATT&CK",
            "Capabilities and ATT&CK techniques"), capabilities),
        (tr("IoC candidatos", "IoC candidates"), ioc_section),
        (tr("Estructura", "Structure"), structure),
        (tr("Strings (muestra)", "Strings (sample)"), strings_section),
    ]
    if sandbox:
        sandbox_section = [
            Paragraph(esc(tr(
                "Informe externo ingerido; nada se ejecutó en local. "
                "(!) Sin verificar.",
                "External report ingested; nothing was executed locally. "
                "(!) Unverified.")), st["muted"]),
            data_table(
                [tr("Concepto", "Item"), tr("Valor", "Value")],
                [[esc(name), esc(value)] for name, value in (
                    (tr("Fuente", "Source"), sandbox.get("source") or "—"),
                    (tr("Eventos", "Events"),
                     len(sandbox.get("events") or [])),
                    (tr("Firmas", "Signatures"),
                     len(sandbox.get("signatures") or [])),
                    (tr("Técnicas", "Techniques"),
                     ", ".join(str(x) for x in
                               sandbox.get("techniques") or []) or "—"),
                )], [45 * mm, 125 * mm], st),
        ]
        sections.append((tr("Informe sandbox externo",
                            "External sandbox report"), sandbox_section))

    limitations = [bullets([esc(text) for text in (
        tr("La muestra nunca se ejecuta; el análisis es solo lectura de "
           "bytes, en local y sin red.",
           "The sample is never executed; analysis is byte reading only, "
           "local and offline."),
        tr("Sin veredicto de malware ni atribución automática: cada "
           "capacidad e IoC es una pista con su evidencia.",
           "No malware verdict or automatic attribution: each capability "
           "and IoC is a lead with its evidence."),
        tlp_guidance(level, lang),
    )], st["body"])]
    sections.append((tr("Limitaciones", "Limitations"), limitations))

    return build_report_pdf(
        tool="ReverseHunter",
        title=str(report.get("name") or
                  tr("Informe de triaje", "Triage report")),
        subtitle=tr("Informe de triaje estático", "Static triage report"),
        subject=tr("Informe ReverseHunter", "ReverseHunter report"),
        language=lang, tlp=level, generated_at=generated,
        meta_rows=(("SHA-256", hashes.get("sha256") or "—"),
                   (tr("Formato", "Format"), report.get("format") or "—")),
        sections=tuple(sections))


def export_html(report: dict, *, sandbox: dict | None = None,
                language: str = "es", tlp: str | None = None,
                generated_at: str | None = None) -> bytes:
    """Standalone, escaped HTML version of the same report."""
    lang = "es" if language == "es" else "en"
    level = normalize_tlp(tlp)
    bg, fg = tlp_colors(level)
    generated = generated_at or utc_now()

    def tr(es, en):
        return es if lang == "es" else en

    def e(value):
        return html.escape("" if value is None else str(value), quote=True)

    hashes = report.get("hashes") or {}
    iocs = report.get("iocs") or {}
    caps = (report.get("capabilities") or []) + \
        [{"capability": rule.get("rule"), "technique": rule.get("technique"),
          "evidence": rule.get("evidence")}
         for rule in report.get("deep_capabilities") or []]
    parts = [
        f'<p class="tlp" style="background:{bg};color:{fg}">{e(level)}</p>',
        f'<header><p class="eyebrow">ReverseHunter · '
        f'{e(tr("Informe de triaje estático", "Static triage report"))}</p>',
        f'<h1>{e(report.get("name"))}</h1>',
        f'<p class="muted">{e(tr("Generado", "Generated"))}: {e(generated)} · '
        f'{e(level)} · {e(tlp_guidance(level, lang))}</p></header>',
        f'<p class="alert">⚠ {e(tr("Sin verificar: la muestra no se ha ejecutado; una capacidad no prueba que el código se ejecute ni que el archivo sea malicioso.", "Unverified: the sample was not executed; a capability does not prove the code runs or that the file is malicious."))}</p>',
        f'<section><h2>{e(tr("Resumen ejecutivo", "Executive summary"))}</h2><ul>',
        f'<li>{e(tr("Formato", "Format"))}: {e(report.get("format"))} · '
        f'{e(report.get("size"))} bytes · '
        f'{e(tr("Entropía", "Entropy"))}: {e(report.get("entropy"))}</li>',
        f'<li>SHA-256: {e(hashes.get("sha256"))}</li>',
        f'<li>MD5: {e(hashes.get("md5"))} · SHA-1: {e(hashes.get("sha1"))}</li>',
        f'<li>{len(caps)} {e(tr("capacidades", "capabilities"))} · '
        f'{len(report.get("imports") or [])} imports · '
        f'{len(report.get("strings") or [])} strings</li>',
        '</ul></section>',
        f'<section><h2>{e(tr("Capacidades y técnicas ATT&CK", "Capabilities and ATT&CK techniques"))}</h2>',
    ]
    for cap in caps[:_MAX_ROWS]:
        parts.append(
            f'<article><h3>{e(cap.get("capability"))} · '
            f'{e(cap.get("technique"))} '
            f'<span class="badge">⚠ {e(tr("Sin verificar", "Unverified"))}</span></h3>'
            f'<div class="text">{e(", ".join(str(x) for x in cap.get("evidence") or []))}</div></article>')
    parts.append(f'</section><section><h2>{e(tr("IoC candidatos", "IoC candidates"))}</h2><ul>')
    for kind in ("urls", "domains", "ips", "emails", "registry_keys",
                 "mutexes", "paths"):
        values, total = _bounded(iocs.get(kind))
        for value in values:
            parts.append(f'<li>{e(kind)}: {e(value)} ⚠</li>')
        if total > len(values):
            parts.append(f'<li class="muted">{e(kind)}: … {total - len(values)} '
                         f'{e(tr("más (truncado)", "more (truncated)"))}</li>')
    parts.append(f'</ul></section><section><h2>{e(tr("Limitaciones", "Limitations"))}</h2>')
    parts.append(f'<p>{e(tr("La muestra nunca se ejecuta. Sin veredicto de malware ni atribución automática. La clasificación TLP es una instrucción de compartición, no un control técnico.", "The sample is never executed. No malware verdict or automatic attribution. The TLP classification is a sharing instruction, not a technical control."))}</p></section>')
    parts.append(f'<p class="tlp" style="background:{bg};color:{fg}">{e(level)}</p>')
    style = (
        "body{font:16px/1.6 system-ui,sans-serif;max-width:1000px;margin:40px auto;padding:0 24px;color:#192838}"
        "h2{border-bottom:2px solid #ccd5de;padding-bottom:6px;margin-top:36px}"
        ".eyebrow{font-weight:700;letter-spacing:.04em;text-transform:uppercase;color:#526071}"
        ".tlp{font-weight:800;text-align:center;border:1.5px solid #000;padding:6px;letter-spacing:.06em}"
        ".alert{border:1.5px solid #b7791f;background:#fdf0d5;border-radius:8px;padding:12px 16px;font-weight:600}"
        "article{border:1px solid #ccd5de;border-left:6px solid #b7791f;border-radius:8px;margin:20px 0;padding:20px}"
        ".badge{border:1.5px solid currentColor;border-radius:999px;padding:0 10px;font-size:.82em;font-weight:700;color:#8a5a00;background:#fdf0d5}"
        ".text{white-space:pre-wrap;overflow-wrap:anywhere}.muted{color:#526071}li{overflow-wrap:anywhere}"
        "@media print{@page{margin:18mm 15mm}body{margin:0;max-width:none;font-size:11pt}}"
    )
    document = (
        f'<!doctype html><html lang="{lang}"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<meta name="classification" content="{e(level)}">'
        '<meta http-equiv="Content-Security-Policy" content="default-src '
        '&#39;none&#39;; style-src &#39;unsafe-inline&#39;; base-uri '
        '&#39;none&#39;; form-action &#39;none&#39;">'
        f'<title>ReverseHunter · {e(level)}</title><style>{style}</style>'
        '</head><body>' + "".join(parts) + '</body></html>')
    return document.encode("utf-8")
