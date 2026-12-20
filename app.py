"""ReverseHunter Streamlit application. Local only; samples are never executed."""
from __future__ import annotations

import json
from pathlib import Path

import streamlit as st

from hunter_common import render_brand_footer, setup_page, t
from reversehunter.apthunter import apthunter_url
from reversehunter.bundle import sandbox_bundle, static_bundle
from reversehunter.prior_mentions import render_prior_panel
from reversehunter.report import export_html as export_report_html
from reversehunter.report import export_pdf as export_report_pdf
from reversehunter.sandbox import parse_sandbox_report
from reversehunter.similarity import compare, fingerprint
from reversehunter.static import MAX_BYTES, analyze_bytes
from reversehunter.synthetic import synthetic_dotnet, synthetic_elf, synthetic_macho, synthetic_pe
from reversehunter.tlp import DEFAULT_TLP, TLP_LEVELS
from reversehunter.yara import yara_rule
from reversehunter.yara_scan import scan_bytes, yara_available
from ui_states import not_started_state, render_state, render_ui_preferences

BASE = Path(__file__).resolve().parent
setup_page("ReverseHunter",
           t("Triaje estático y sandbox externo · la muestra nunca se ejecuta",
             "Static triage and external sandbox ingest · the sample is never executed"),
           "🧬")
render_ui_preferences()
lang = st.session_state.get("ui_language", "es")
st.session_state.setdefault("rh_report", None)
st.session_state.setdefault("rh_sandbox", None)
st.session_state.setdefault("rh_fingerprint", None)
st.session_state.setdefault("rh_compare", None)
st.session_state.setdefault("rh_data", None)
st.session_state.setdefault("rh_yara", None)

st.info(t("Un hallazgo es una pista para investigar. Una capacidad observada en estático "
          "no prueba que el código se ejecute ni que el archivo sea malicioso.",
          "A finding is an investigation lead. A statically observed capability does not "
          "prove the code runs or that the file is malicious."), icon="🧭")

page = st.sidebar.radio(t("Espacio de trabajo", "Workspace"),
                        ["static", "sandbox", "compare", "yara", "exchange"],
                        format_func=lambda v: {"static": t("Triaje estático", "Static triage"),
                                               "sandbox": t("Informe sandbox", "Sandbox report"),
                                               "compare": t("Comparar muestras", "Compare samples"),
                                               "yara": t("Tus reglas YARA", "Your YARA rules"),
                                               "exchange": t("Intercambio", "Exchange")}[v])
st.sidebar.caption(t("Análisis local sin red. La muestra solo se lee como bytes.",
                     "Local analysis, no network. The sample is only read as bytes."))


def remember_sample(data: bytes, name: str) -> None:
    """Analyse a sample and keep its bytes in session for the YARA layer.

    The bytes stay in memory only: never written to disk, never executed.
    A previous YARA scan belongs to the previous sample, so it is dropped.
    """
    st.session_state.rh_report = analyze_bytes(data, name)
    st.session_state.rh_fingerprint = fingerprint(data, st.session_state.rh_report)
    st.session_state.rh_data = data
    st.session_state.rh_yara = None


def show_report(report: dict) -> None:
    a, b, c, d = st.columns(4)
    a.metric(t("Formato", "Format"), report["format"])
    b.metric(t("Tamaño", "Size"), f"{report['size']} B")
    c.metric(t("Entropía", "Entropy"), report["entropy"])
    d.metric(t("Capacidades", "Capabilities"), len(report["capabilities"]))
    st.code(f"SHA-256  {report['hashes']['sha256']}\nSHA-1    {report['hashes']['sha1']}\n"
            f"MD5      {report['hashes']['md5']}")
    for note in report["notes"] + report["warnings"]:
        st.warning(note)
    if report["sections"]:
        st.subheader(t("Secciones", "Sections"))
        st.dataframe(report["sections"], hide_index=True, width="stretch")
    if report["imports"]:
        st.subheader(t("Imports", "Imports"))
        st.dataframe(report["imports"], hide_index=True, width="stretch")
    if report["capabilities"]:
        st.subheader(t("Capacidades (pistas ATT&CK)", "Capabilities (ATT&CK leads)"))
        for cap in report["capabilities"]:
            url = apthunter_url([cap["technique"]])
            link = f" · [{t('Ver en APTHunter', 'View in APTHunter')} ↗]({url})" if url else ""
            st.markdown(f"- **{cap['technique']}** {cap['capability']} — "
                        + ", ".join(f"`{e}`" for e in cap["evidence"][:5]) + link)
        all_url = apthunter_url([cap["technique"] for cap in report["capabilities"]])
        if all_url:
            st.link_button(
                t("Grupos que usan estas técnicas (APTHunter)",
                  "Groups using these techniques (APTHunter)"), all_url)
            st.caption(t("APTHunter debe estar iniciado. Solo viajan los IDs de técnica; "
                         "es contexto, no atribución.",
                         "APTHunter must be running. Only technique IDs travel; "
                         "this is context, not attribution."))
    if report.get("deep_capabilities"):
        st.subheader(t("Reglas de capacidad (estilo capa)",
                       "Capability rules (capa-style)"))
        for rule in report["deep_capabilities"]:
            url = apthunter_url([rule["technique"]])
            link = f" · [{t('Ver en APTHunter', 'View in APTHunter')} ↗]({url})" if url else ""
            st.markdown(f"- **{rule['technique']}** {rule['rule']} "
                        f"({rule['namespace']}) — "
                        + ", ".join(f"`{e}`" for e in rule["evidence"][:5])
                        + link)
    macho = report.get("macho") or {}
    if macho:
        st.subheader(t("Mach-O", "Mach-O"))
        if macho.get("fat"):
            st.write(t("Binario fat, slices:", "Fat binary, slices:"),
                     ", ".join(macho.get("architectures", [])))
            st.dataframe([{k: s.get(k) for k in
                           ("arch", "bits", "filetype", "offset", "size",
                            "uuid")} for s in macho.get("slices", [])],
                         hide_index=True, width="stretch")
        else:
            st.write(f"{macho.get('cpu')} · {macho.get('bits')} bits · "
                     f"{macho.get('filetype')} · UUID {macho.get('uuid')}")
            if macho.get("segments"):
                st.dataframe(macho["segments"], hide_index=True,
                             width="stretch")
        libraries = macho.get("libraries") or []
        if libraries and isinstance(libraries[0], dict):
            st.markdown(t("**Librerías enlazadas**", "**Linked libraries**"))
            st.dataframe(libraries, hide_index=True, width="stretch")
        elif libraries:
            st.write(t("Librerías:", "Libraries:"), ", ".join(libraries))
        if macho.get("rpaths"):
            st.write("RPATH:", ", ".join(macho["rpaths"]))
        st.caption(t("La presencia de firma de código no se verifica; "
                     "los imports por opcodes bind de dyld se señalan "
                     "pero no se decodifican.",
                     "Code-signature presence is not verified; dyld "
                     "bind-opcode imports are flagged, not decoded."))
    dotnet = report.get("dotnet") or {}
    if dotnet:
        st.subheader(t(".NET (CLR)", ".NET (CLR)"))
        assembly = dotnet.get("assembly") or {}
        st.write(f"{assembly.get('name', '?')} "
                 f"{assembly.get('version', '')} · "
                 f"{t('metadatos', 'metadata')} "
                 f"{dotnet.get('metadata_version', '?')} · "
                 f"{', '.join(dotnet.get('flag_names', []))}")
        if dotnet.get("assembly_refs"):
            st.markdown(t("**Referencias de ensamblado**",
                          "**Assembly references**"))
            st.dataframe(dotnet["assembly_refs"], hide_index=True,
                         width="stretch")
        with st.expander(t("Tipos, métodos y miembros (.NET)",
                           "Types, methods and members (.NET)")):
            st.json({k: dotnet.get(k, []) for k in
                     ("type_refs", "type_defs", "method_defs",
                      "member_refs", "fields") if dotnet.get(k)})
        if dotnet.get("user_strings"):
            with st.expander(t("Strings de usuario #US",
                               "#US user strings")):
                st.dataframe(dotnet["user_strings"], hide_index=True,
                             width="stretch")
        st.caption(t("Solo nombres de metadatos: no se decodifican firmas "
                     "ni IL y nada se ejecuta. Una referencia es una "
                     "pista, no prueba de que se llame.",
                     "Metadata names only: signatures and IL are not "
                     "decoded and nothing is executed. A reference is a "
                     "lead, not proof it is called."))
    constructed = (report.get("constructed_strings") or {}).get("strings")
    if constructed:
        with st.expander(t("Strings construidas (stack/push, sin emulación)",
                           "Constructed strings (stack/push, no emulation)")):
            st.dataframe(constructed, hide_index=True, width="stretch")
            st.caption(t("Recuperadas por patrones de inmediatos; las "
                         "construidas con bucles o decodificadores no se "
                         "recuperan y un hallazgo no prueba uso en "
                         "ejecución.",
                         "Recovered from immediate patterns; loop- or "
                         "decoder-built strings are not recovered and a "
                         "hit does not prove runtime use."))
    obfuscation = report.get("obfuscation") or {}
    if obfuscation.get("packers") or obfuscation.get("indicators"):
        st.subheader(t("Packers y ofuscación (pistas)",
                       "Packers and obfuscation (leads)"))
        for packer in obfuscation.get("packers", []):
            st.markdown(f"- **{packer['name']}** "
                        f"({packer['confidence']}) — "
                        + "; ".join(packer["evidence"][:3]))
        for indicator in obfuscation.get("indicators", []):
            st.markdown(f"- {indicator}")
        st.caption(t("Un packer también puede ser un instalador o protector "
                     "legítimo; es una pista, no un veredicto.",
                     "A packer can also be a legitimate installer or "
                     "protector; this is a lead, not a verdict."))
    if obfuscation.get("xor_strings"):
        with st.expander(t("Strings XOR recuperadas", "Recovered XOR strings")):
            st.dataframe(obfuscation["xor_strings"], hide_index=True,
                         width="stretch")
    disassembly = report.get("disassembly") or {}
    if disassembly.get("regions"):
        st.subheader(t("Desensamblado ligero", "Lightweight disassembly"))
        st.caption(t("Punto de entrada y exportaciones, decodificados con "
                     "Capstone. Nada se ejecuta.",
                     "Entry point and exports, decoded with Capstone. "
                     "Nothing is executed."))
        for region in disassembly["regions"]:
            with st.expander(f"{region['label']} @ {region['va']}"):
                st.dataframe(region["instructions"][:100], hide_index=True,
                             width="stretch")
        if disassembly.get("api_calls"):
            st.markdown(t("**Llamadas a APIs importadas**",
                          "**Calls to imported APIs**"))
            st.dataframe(disassembly["api_calls"], hide_index=True,
                         width="stretch")
        if disassembly.get("string_refs"):
            st.markdown(t("**Referencias a strings**", "**String references**"))
            st.dataframe(disassembly["string_refs"], hide_index=True,
                         width="stretch")
        if disassembly.get("patterns"):
            st.markdown(t("**Patrones de instrucciones**",
                          "**Instruction patterns**"))
            st.dataframe(disassembly["patterns"], hide_index=True,
                         width="stretch")
    st.subheader("IoC")
    st.json({k: v for k, v in report["iocs"].items() if v})
    render_prior_panel(report, language=lang)
    embedded = report.get("embedded_config") or {}
    if embedded.get("candidates"):
        st.subheader(t("Configuración e IoC embebidos (candidatos)",
                       "Embedded config and IoC candidates"))
        st.caption(t(
            "Pistas con forma de configuración recuperadas solo de strings "
            "estáticas (planas, XOR y construidas): URL tipo C2, endpoints "
            "host:puerto, pares clave=valor y blobs Base64/hex decodificados "
            "en local, aplicando a los blobs las claves XOR ya detectadas "
            "en esta muestra. Nada se ejecuta, resuelve ni visita; un "
            "candidato no prueba uso en ejecución ni atribución. Se "
            "muestran desactivados (defanged).",
            "Configuration-shaped leads recovered from static strings only "
            "(plain, XOR and constructed): C2-style URLs, host:port "
            "endpoints, key=value pairs and Base64/hex blobs decoded "
            "locally, with XOR keys already detected in this sample "
            "applied to blobs. Nothing is executed, resolved or visited; "
            "a candidate does not prove runtime use or attribution. "
            "Values are shown defanged."))
        st.dataframe(
            [{"kind": c["kind"], "value": c["defanged"],
              "source": c["source"], "offset": c["offset"],
              "xor_key": c["xor_key"], "evidence": c["evidence"]}
             for c in embedded["candidates"]],
            hide_index=True, width="stretch")
        st.caption(t("También viajan en el bundle estático como hallazgo "
                     "embedded_config con la evidencia completa.",
                     "They also travel in the static bundle as an "
                     "embedded_config finding with full evidence."))
    with st.expander(t("Strings", "Strings")):
        st.dataframe(report["strings"][:500], hide_index=True, width="stretch")


def _render_index_opt_in(bundle, key: str) -> None:
    """Opt-in: index this analysis without sending it to a case.

    Only bundle metadata/hashes/extracted strings are indexed; the
    sample is never stored. Removal is explicit here because
    ReverseHunter keeps no local source for an automatic prune.
    """
    st.caption(t(
        "Opcional: indexa este análisis en el buscador global de la "
        "suite sin enviarlo a ningún caso. Solo se guardan metadatos, "
        "hashes y cadenas ya extraídas del bundle; la muestra nunca "
        "se guarda. Puedes retirarlo del índice cuando quieras.",
        "Optional: index this analysis in the suite global search "
        "without sending it to any case. Only bundle metadata, "
        "hashes and already-extracted strings are stored; the sample "
        "is never stored. You can remove it from the index anytime."))
    col_index, col_remove = st.columns(2)
    if col_index.button(t("Indexar este análisis en el buscador global",
                          "Index this analysis in the global search"),
                        key=f"{key}_index"):
        try:
            from reversehunter.indexing import index_analysis
            count = index_analysis(bundle)
            st.success(t(
                f"Análisis indexado: {count} hallazgo(s) buscables en "
                f"HunterSuite, sin enviar a caso y sin guardar la muestra.",
                f"Analysis indexed: {count} finding(s) searchable in "
                f"HunterSuite, not sent to a case, sample not stored."))
        except Exception as error:  # noqa: BLE001 - keep export usable
            st.warning(t(
                f"No se pudo indexar ({type(error).__name__}); el "
                f"análisis sigue disponible.",
                f"Could not index ({type(error).__name__}); the "
                f"analysis remains available."))
    if col_remove.button(t("Retirar este análisis del índice",
                           "Remove this analysis from the index"),
                         key=f"{key}_index_remove"):
        try:
            from reversehunter.indexing import remove_indexed_analysis
            removed = remove_indexed_analysis(bundle)
            st.success(t(
                f"Retirados {removed} hallazgo(s) del índice global. "
                f"Las entregas a casos no se tocan.",
                f"Removed {removed} finding(s) from the global index. "
                f"Case deliveries are untouched."))
        except Exception as error:  # noqa: BLE001 - keep export usable
            st.warning(t(
                f"No se pudo retirar del índice ({type(error).__name__}).",
                f"Could not remove from the index "
                f"({type(error).__name__})."))



if page == "static":
    col1, col2, col3 = st.columns(3)
    if col1.button(t("Demo PE sintética", "Synthetic PE demo"), type="primary"):
        remember_sample(synthetic_pe(), "demo.exe")
    if col2.button(t("Demo ELF sintética", "Synthetic ELF demo")):
        remember_sample(synthetic_elf(), "demo.elf")
    upload = st.file_uploader(t("Archivo a analizar (solo lectura, máx. 32 MiB)",
                                "File to analyse (read-only, max 32 MiB)"))
    if upload is not None and col3.button(t("Analizar", "Analyse")):
        data = upload.getvalue()
        if len(data) > MAX_BYTES:
            st.error(t("Archivo demasiado grande", "File too large"))
        else:
            remember_sample(data, upload.name)
    if st.session_state.rh_report:
        show_report(st.session_state.rh_report)
    demo_col1, demo_col2 = st.columns(2)
    if demo_col1.button(t("Demo Mach-O sintética", "Synthetic Mach-O demo")):
        data = synthetic_macho()
        st.session_state.rh_report = analyze_bytes(data, "demo.macho")
        st.session_state.rh_fingerprint = fingerprint(
            data, st.session_state.rh_report)
        st.session_state.rh_data = data
        st.session_state.rh_yara = None
    if demo_col2.button(t("Demo .NET sintética", "Synthetic .NET demo")):
        data = synthetic_dotnet()
        st.session_state.rh_report = analyze_bytes(data, "demo-dotnet.exe")
        st.session_state.rh_fingerprint = fingerprint(
            data, st.session_state.rh_report)
        st.session_state.rh_data = data
        st.session_state.rh_yara = None

elif page == "sandbox":
    st.caption(t("Importa un informe JSON de CAPE, ANY.RUN, Hybrid Analysis, "
                 "VirusTotal Behaviour o Volatility (salida JSON de plugins). "
                 "ReverseHunter no ejecuta muestras ni lee imágenes de memoria.",
                 "Import a JSON report from CAPE, ANY.RUN, Hybrid Analysis, "
                 "VirusTotal Behaviour or Volatility (plugin JSON output). "
                 "ReverseHunter never runs samples or reads memory images."))
    examples = sorted((BASE / "examples").glob("*.json"))
    choice = st.selectbox(t("Ejemplo sintético", "Synthetic example"),
                          [p.name for p in examples])
    if st.button(t("Cargar ejemplo", "Load example"), type="primary"):
        st.session_state.rh_sandbox = parse_sandbox_report(
            (BASE / "examples" / choice).read_bytes())
    upload = st.file_uploader(t("Informe sandbox (JSON)", "Sandbox report (JSON)"),
                              type=["json"])
    if upload is not None and st.button(t("Importar informe", "Import report")):
        try:
            st.session_state.rh_sandbox = parse_sandbox_report(upload.getvalue())
        except ValueError as error:
            st.error(str(error))
    report = st.session_state.rh_sandbox
    if report:
        st.metric(t("Fuente", "Source"), report["source"])
        st.subheader(t("Línea temporal normalizada", "Normalized timeline"))
        st.dataframe(report["events"], hide_index=True, width="stretch")
        if report["signatures"]:
            st.subheader(t("Firmas", "Signatures"))
            st.dataframe(report["signatures"], hide_index=True, width="stretch")
        if report.get("techniques"):
            st.subheader(t("Técnicas ATT&CK", "ATT&CK techniques"))
            st.write(", ".join(report["techniques"]))
            url = apthunter_url(report["techniques"])
            if url:
                st.link_button(
                    t("Grupos que usan estas técnicas (APTHunter)",
                      "Groups using these techniques (APTHunter)"), url)
        st.subheader("IoC")
        st.json({k: v for k, v in report["iocs"].items() if v})

elif page == "compare":
    st.caption(t("Compara la muestra analizada con una segunda: imports "
                 "(imphash), strings, secciones, técnicas y bytes. Agrupa "
                 "variantes para revisar; no identifica familia ni autor.",
                 "Compare the analysed sample with a second one: imports "
                 "(imphash), strings, sections, techniques and bytes. It "
                 "groups variants for review; it does not identify a "
                 "family or author."))
    if not st.session_state.rh_fingerprint:
        not_started_state(t("Analiza primero un archivo en Triaje estático.",
                              "Analyse a file in Static triage first."))
    else:
        col1, col2 = st.columns(2)
        second = None
        if col1.button(t("Comparar con demo PE", "Compare with PE demo")):
            second = (synthetic_pe(), "demo.exe")
        if col2.button(t("Comparar con demo ELF", "Compare with ELF demo")):
            second = (synthetic_elf(), "demo.elf")
        upload = st.file_uploader(
            t("Segunda muestra (solo lectura)", "Second sample (read-only)"),
            key="compare_upload")
        if upload is not None and st.button(t("Comparar", "Compare")):
            second = (upload.getvalue(), upload.name)
        if second:
            data, name = second
            if len(data) > MAX_BYTES:
                st.error(t("Archivo demasiado grande", "File too large"))
            else:
                other = fingerprint(data, analyze_bytes(data, name))
                st.session_state.rh_compare = compare(
                    st.session_state.rh_fingerprint, other)
        result = st.session_state.rh_compare
        if result:
            st.metric(t("Similitud", "Similarity"),
                      f"{result['score']}/100 · {result['band']}")
            st.dataframe([{"signal": name, "overlap": value,
                           "weight": result["weights"][name],
                           "points": result.get("contributions", {})
                           .get(name)}
                          for name, value in result["signals"].items()],
                         hide_index=True, width="stretch")
            if result.get("contributions"):
                st.bar_chart(result["contributions"])
            st.write(t("Imphash coincide", "Imphash matches"),
                     result["imphash_match"])
            if result["shared_techniques"]:
                st.write(t("Técnicas compartidas", "Shared techniques"),
                         ", ".join(result["shared_techniques"]))
            with st.expander(t("Imports y strings compartidos",
                               "Shared imports and strings")):
                st.json({"imports": result["shared_imports"],
                         "strings": result["shared_strings"]})
            diff = result.get("diff") or {}
            if diff:
                st.subheader(t("Diferencias (diff)", "Diff"))
                st.caption(t(
                    "Qué tiene solo cada muestra, por faceta. Listas "
                    "limitadas a 50; los contadores son completos. Una "
                    "diferencia no identifica familia ni autor.",
                    "What only each sample has, per facet. Lists are "
                    "capped at 50; counts are complete. A difference "
                    "does not identify a family or author."))
                facet_labels = {
                    "imports": "Imports", "strings": "Strings",
                    "techniques": t("Técnicas ATT&CK", "ATT&CK techniques"),
                    "capabilities": t("Capacidades", "Capabilities"),
                    "sections": t("Secciones", "Sections")}
                for facet, facet_diff in diff.items():
                    counts = facet_diff["counts"]
                    with st.expander(
                            f"{facet_labels.get(facet, facet)} · "
                            f"A {counts['a']} / B {counts['b']} / "
                            + t("compartidos", "shared")
                            + f" {counts['shared']}"):
                        col_a, col_b = st.columns(2)
                        col_a.markdown(t("**Solo en A**", "**Only in A**"))
                        col_a.json(facet_diff["only_a"])
                        col_b.markdown(t("**Solo en B**", "**Only in B**"))
                        col_b.json(facet_diff["only_b"])
                st.download_button(
                    t("Informe de similitud (JSON)",
                      "Similarity report (JSON)"),
                    json.dumps(result, ensure_ascii=False, indent=2),
                    file_name="reversehunter-similarity.json",
                    mime="application/json",
                    key="similarity_download")

elif page == "yara":
    st.caption(t("Ejecuta tus propias reglas YARA sobre los bytes de la "
                 "muestra analizada, en local y sin red. La muestra solo se "
                 "pasa a libyara como bytes en memoria: nunca se ejecuta, "
                 "carga ni escribe a disco. Una coincidencia es una pista "
                 "con offsets como evidencia, no un veredicto ni atribución; "
                 "sin coincidencias no significa que el archivo esté limpio.",
                 "Run your own YARA rules over the analysed sample's bytes, "
                 "locally and with no network. The sample is only handed to "
                 "libyara as in-memory bytes: never executed, loaded or "
                 "written to disk. A match is a lead with offsets as "
                 "evidence, not a verdict or attribution; no match does "
                 "not mean the file is clean."))
    if st.session_state.rh_data is None:
        not_started_state(t("Analiza primero un archivo en Triaje estático.",
                              "Analyse a file in Static triage first."))
    else:
        if not yara_available():
            render_state("warning", t("yara-python no está instalado en este entorno "
                                        "(hay wheels hasta Python 3.13); el resto del "
                                        "triaje sigue funcionando.",
                                        "yara-python is not installed in this environment "
                                        "(wheels exist up to Python 3.13); the rest of "
                                        "triage keeps working."))
        demo_rules = BASE / "examples" / "demo.yar"
        default_rules = (demo_rules.read_text(encoding="utf-8")
                         if demo_rules.exists() else "")
        rules_text = st.text_area(
            t("Reglas YARA (un solo archivo, sin include, máx. 1 MiB)",
              "YARA rules (single file, no include, max 1 MiB)"),
            value=default_rules, height=260, key="rh_yara_rules")
        upload = st.file_uploader(
            t("O sube un archivo de reglas (.yar/.yara)",
              "Or upload a rules file (.yar/.yara)"),
            type=["yar", "yara", "txt"], key="rh_yara_upload")
        timeout = st.number_input(
            t("Timeout del escaneo (segundos)", "Scan timeout (seconds)"),
            min_value=1, max_value=300, value=30, step=1)
        if st.button(t("Escanear bytes", "Scan bytes"), type="primary"):
            source = upload.getvalue() if upload is not None else rules_text
            try:
                st.session_state.rh_yara = scan_bytes(
                    st.session_state.rh_data, source, timeout=int(timeout))
            except ValueError as error:
                st.session_state.rh_yara = None
                st.error(str(error))
        result = st.session_state.rh_yara
        if result:
            for warning in result["warnings"]:
                st.warning(warning)
            st.metric(t("Reglas con coincidencia", "Matching rules"),
                      len(result["matches"]))
            st.caption(t("SHA-256 de las reglas", "Rules SHA-256")
                       + f"  {result['rules_sha256']}")
            if result["matches"]:
                st.dataframe(
                    [{"rule": m["rule"], "tags": ", ".join(m["tags"]),
                      "description": m["meta"].get("description", "")}
                     for m in result["matches"]],
                    hide_index=True, width="stretch")
                for match in result["matches"]:
                    with st.expander(match["rule"]):
                        if match["meta"]:
                            st.json(match["meta"])
                        rows = [{"identifier": s["identifier"],
                                 "offset": hex(i["offset"]),
                                 "matched_length": i["matched_length"],
                                 "preview": i["preview"]["ascii"]}
                                for s in match["strings"]
                                for i in s["instances"]]
                        if rows:
                            st.dataframe(rows, hide_index=True,
                                         width="stretch")
            st.download_button(
                t("Resultado YARA (JSON)", "YARA result (JSON)"),
                json.dumps(result, ensure_ascii=False, indent=2),
                file_name="reversehunter-yara.json",
                mime="application/json")
            st.caption(t("Las coincidencias también viajan en el bundle "
                         "estático de Intercambio como hallazgos "
                         "yara_match con el SHA-256 de las reglas.",
                         "Matches also travel in the static bundle under "
                         "Exchange as yara_match findings with the rules "
                         "SHA-256."))

else:
    report = st.session_state.rh_report
    sandbox = st.session_state.rh_sandbox
    if not report and not sandbox:
        not_started_state(t("Analiza primero un archivo o importa un informe sandbox.",
                              "Analyse a file or import a sandbox report first."))
    tlp = st.selectbox(t("Clasificación TLP de la exportación", "Export TLP classification"), TLP_LEVELS, index=TLP_LEVELS.index(DEFAULT_TLP), key="rh_export_tlp", help=t("Se imprime en el informe PDF/HTML, en los metadatos del PDF y del bundle y en la regla YARA. Es una instrucción de compartición, no un control técnico: el fichero no va cifrado.", "Printed in the PDF/HTML report, in PDF and bundle metadata and in the YARA rule. It is a sharing instruction, not a technical control: the file is not encrypted."))
    if report:
        bundle = static_bundle(report, yara_scan=st.session_state.rh_yara, tlp=tlp)
        st.download_button(t("Informe de triaje PDF", "Triage report PDF"),
                           export_report_pdf(report, sandbox=sandbox, language=lang, tlp=tlp),
                           file_name="reversehunter-report.pdf",
                           mime="application/pdf")
        st.download_button(t("Informe de triaje HTML", "Triage report HTML"),
                           export_report_html(report, sandbox=sandbox, language=lang, tlp=tlp),
                           file_name="reversehunter-report.html",
                           mime="text/html")
        st.download_button(t("Bundle estático (hunter.bundle/v1)", "Static bundle (hunter.bundle/v1)"),
                           json.dumps(bundle, ensure_ascii=False, indent=2),
                           file_name="reversehunter-static.bundle.json",
                           mime="application/json")
        st.download_button(t("Regla YARA experimental", "Experimental YARA rule"),
                           yara_rule(report, tlp=tlp), file_name="reversehunter-draft.yar",
                           mime="text/plain")
        try:
            from hunter_bridge import render_case_handoff
            render_case_handoff(bundle, key="rh_static", language=lang)
        except ImportError:
            pass
        _render_index_opt_in(bundle, "rh_static")
    if sandbox:
        sha = report["hashes"]["sha256"] if report else ""
        bundle = sandbox_bundle(sandbox, sha, tlp=tlp)
        st.download_button(t("Bundle sandbox (hunter.bundle/v1)", "Sandbox bundle (hunter.bundle/v1)"),
                           json.dumps(bundle, ensure_ascii=False, indent=2),
                           file_name="reversehunter-sandbox.bundle.json",
                           mime="application/json")
        try:
            from hunter_bridge import render_case_handoff
            render_case_handoff(bundle, key="rh_sandbox", language=lang)
        except ImportError:
            pass
        _render_index_opt_in(bundle, "rh_sandbox")
render_brand_footer("ReverseHunter")
