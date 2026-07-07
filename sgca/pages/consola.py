"""Consola del Analista (reskin glass avanzado): "Agente de Respuesta a Incidentes".

Vista de dos columnas que reúne el flujo completo del agente para el analista:
- **Logs & Eventos** (izquierda): pegar un log/caso, generar el flujo y ver las
  líneas del log clasificadas por severidad (determinista, sin IA).
- **Flujo de Mitigación** (derecha): el triaje determinista (severidad +
  recomendación), la **traza ReAct** (herramientas de SOLO LECTURA que consultó
  el agente) y el plan con el lazo **Opción B humano en el lazo**: asignar una
  acción reversible del catálogo cerrado → aprobar → el SISTEMA la ejecuta.
- Barra inferior: exportar el informe (descarga local) y escalar el incidente.

Sin lógica de negocio aquí: solo presentación enlazada a ``ConsolaState``. Estilos
en ``assets/sgca.css`` (clases ``sgca-consola-*``/``sgca-paso-*``/``sgca-log-*``).
"""

import reflex as rx

from sgca.components.layout import layout
from sgca.services.analisis_logs import IocDetectado, TecnicaAttck
from sgca.state.analisis_logs import AnalisisLogsState
from sgca.state.consola import (
    ConsolaState,
    FuenteReputacionVista,
    LineaLogVista,
    PasoTrazaVista,
    PasoVista,
)

# ID del área de carga de logs (determinista) integrada en la Consola.
_UPLOAD_ID = "consola_logs_upload"


# --------------------------------------------------------------------------- #
# Barra superior: búsqueda manual de reputación de un indicador (IP/URL/hash).
# --------------------------------------------------------------------------- #
def _badge_veredicto(veredicto: str, extra: str = "") -> rx.Component:
    """Píldora coloreada del veredicto de reputación (vocabulario cerrado)."""
    return rx.el.span(
        veredicto,
        class_name=rx.match(
            veredicto,
            ("malicioso", f"sgca-rep-vd sgca-rep-vd-malicioso {extra}"),
            ("sospechoso", f"sgca-rep-vd sgca-rep-vd-sospechoso {extra}"),
            ("limpio", f"sgca-rep-vd sgca-rep-vd-limpio {extra}"),
            f"sgca-rep-vd sgca-rep-vd-desconocido {extra}",
        ),
    )


def _fila_fuente_rep(fuente: FuenteReputacionVista) -> rx.Component:
    """Una fuente consultada, con su veredicto y su origen (en vivo/caché/local)."""
    return rx.el.div(
        rx.el.span(fuente.nombre, class_name="sgca-rep-fuente-nombre"),
        _badge_veredicto(fuente.veredicto),
        rx.el.span(fuente.origen, class_name="sgca-rep-fuente-origen"),
        class_name="sgca-rep-fuente",
    )


def _barra_reputacion() -> rx.Component:
    """Barra estilo buscador: reputación rápida de un indicador suelto.

    Independiente del flujo de respuesta: no crea incidente, solo consulta intel
    (piso local offline + online con degradación). Muestra el veredicto combinado
    y el detalle por fuente; sin coincidencias, lo declara honestamente.
    """
    return rx.el.div(
        rx.form(
            rx.el.input(
                name="indicador",
                placeholder="Buscar reputación de IP, URL o Hash…",
                class_name="sgca-rep-input",
            ),
            rx.el.button(
                rx.cond(ConsolaState.rep_buscando, "Buscando…", "🔎 Buscar"),
                type="submit",
                disabled=ConsolaState.rep_buscando,
                class_name="sgca-rep-btn",
            ),
            on_submit=ConsolaState.buscar_reputacion,
            reset_on_submit=False,
            class_name="sgca-rep-form",
        ),
        rx.cond(
            ConsolaState.rep_hecho,
            rx.el.div(
                rx.el.div(
                    rx.el.span(ConsolaState.rep_indicador, class_name="sgca-rep-ind"),
                    rx.el.span(ConsolaState.rep_tipo, class_name="sgca-rep-tipo"),
                    _badge_veredicto(ConsolaState.rep_veredicto, "sgca-rep-vd-grande"),
                    class_name="sgca-rep-cab",
                ),
                rx.cond(
                    ConsolaState.rep_fuentes,
                    rx.el.div(
                        rx.foreach(ConsolaState.rep_fuentes, _fila_fuente_rep),
                        class_name="sgca-rep-fuentes",
                    ),
                    rx.el.div(
                        "Sin coincidencias en las fuentes disponibles; sin "
                        "inteligencia concluyente (una ausencia NO es «limpio»).",
                        class_name="sgca-rep-vacio",
                    ),
                ),
                class_name="sgca-rep-panel",
            ),
        ),
        class_name="sgca-rep-bar",
    )


# --------------------------------------------------------------------------- #
# Análisis de logs (determinista): carga/pegado -> IoCs + MITRE ATT&CK.
# Traído aquí desde la antigua pantalla "Análisis de Logs" para centralizar el
# trabajo del analista en una sola pantalla. Motor Sigma, sin IA (PROHIBIDO IA).
# --------------------------------------------------------------------------- #
def _entrada_analisis() -> rx.Component:
    """Caja de carga (drag & drop / clic) + pegado del log.

    Es la ÚNICA entrada de logs de la Consola. Subir un archivo lo vuelca en el
    área de texto; «Generar Flujo» (más abajo) es el único gatillo: analiza el log
    (IoCs + MITRE) y lanza el agente. Ya no hay un botón «Analizar» aparte.
    """
    return rx.el.div(
        rx.upload.root(
            rx.el.div(
                rx.el.div("⬆", class_name="sgca-al-drop-ico"),
                rx.el.div(
                    "Arrastra un archivo de logs o haz clic para subir",
                    class_name="sgca-al-drop-txt",
                ),
                rx.el.div(
                    "JSON-lines (Sysmon/EVE) · syslog · texto",
                    class_name="sgca-al-drop-sub",
                ),
                class_name="sgca-al-drop-inner",
            ),
            id=_UPLOAD_ID,
            on_drop=AnalisisLogsState.subir(  # type: ignore[operator]
                rx.upload_files(upload_id=_UPLOAD_ID)
            ),
            class_name="sgca-al-drop",
        ),
        rx.el.textarea(
            value=AnalisisLogsState.texto,
            on_change=AnalisisLogsState.set_texto,
            placeholder=(
                "…o pega aquí líneas JSON de log, p. ej.: "
                '{"Image":"certutil.exe","CommandLine":"certutil -urlcache '
                'http://host/x 203.0.113.7"}'
            ),
            rows="4",
            class_name="sgca-input sgca-textarea sgca-log-input",
        ),
        class_name="sgca-al-entrada",
    )


def _resumen_analisis() -> rx.Component:
    """Línea de resumen del análisis (líneas, analizadas, coincidencias Sigma)."""
    return rx.el.div(
        rx.el.b(AnalisisLogsState.lineas_totales),
        " líneas · ",
        rx.el.b(AnalisisLogsState.lineas_analizadas),
        " analizadas (JSON) · ",
        rx.el.b(AnalisisLogsState.coincidencias),
        " coincidencias Sigma",
        class_name="sgca-al-resumen",
    )


def _fila_ioc_det(ioc: IocDetectado) -> rx.Component:
    """Fila de IoC extraído: valor, tipo, VEREDICTO de intel y fuente.

    El veredicto (malicioso/sospechoso/limpio/desconocido) viene del cruce con la
    inteligencia (piso local + online): es lo que marca si el indicador es malo,
    aunque ninguna regla Sigma haya casado.
    """
    return rx.el.div(
        rx.el.span(ioc.valor, class_name="sgca-al-ioc-val"),
        rx.el.span(ioc.tipo, class_name="sgca-al-ioc-tipo"),
        rx.el.div(_badge_veredicto(ioc.veredicto), class_name="sgca-al-ioc-intel"),
        rx.el.span(ioc.fuente, class_name="sgca-al-ioc-fuente"),
        class_name="sgca-al-ioc-row",
    )


def _panel_iocs_det() -> rx.Component:
    """Panel de indicadores de compromiso extraídos (auto-llenado al analizar)."""
    return rx.el.div(
        rx.el.div("⚠️ Indicadores de Compromiso", class_name="sgca-sub-titulo"),
        rx.cond(
            AnalisisLogsState.iocs,
            rx.el.div(
                rx.el.div(
                    rx.el.span("IOC", class_name="sgca-al-ioc-val"),
                    rx.el.span("TIPO", class_name="sgca-al-ioc-tipo"),
                    rx.el.span("INTEL", class_name="sgca-al-ioc-intel"),
                    rx.el.span("FUENTE", class_name="sgca-al-ioc-fuente"),
                    class_name="sgca-al-ioc-row sgca-al-ioc-head",
                ),
                rx.foreach(AnalisisLogsState.iocs, _fila_ioc_det),
                class_name="sgca-al-ioc-tabla",
            ),
            rx.el.div(
                "Sin IoCs en el lote (ni IPs, URLs ni hashes reconocibles).",
                class_name="sgca-nota",
            ),
        ),
        class_name="sgca-al-sub",
    )


def _fila_ttp(tecnica: TecnicaAttck) -> rx.Component:
    """Una técnica MITRE ATT&CK correlacionada (de las reglas Sigma casadas)."""
    return rx.el.div(
        rx.el.span(tecnica.tid, class_name="sgca-al-ttp-id"),
        rx.el.span(" — ", tecnica.nombre, class_name="sgca-al-ttp-nombre"),
        class_name="sgca-al-ttp-row",
    )


def _panel_mitre_det() -> rx.Component:
    """Correlación MITRE ATT&CK (técnicas de las reglas Sigma que casaron)."""
    return rx.el.div(
        rx.el.div("</> Correlación MITRE ATT&CK", class_name="sgca-sub-titulo"),
        rx.cond(
            AnalisisLogsState.tecnicas,
            rx.el.div(
                rx.foreach(AnalisisLogsState.tecnicas, _fila_ttp),
                class_name="sgca-al-ttp-list",
            ),
            rx.el.div(
                "Ninguna técnica correlacionada: ninguna regla Sigma casó sobre el "
                "lote. Las técnicas provienen de reglas que casan sobre eventos JSON.",
                class_name="sgca-nota",
            ),
        ),
        class_name="sgca-al-sub",
    )


def _resultados_deterministas() -> rx.Component:
    """Resultados del análisis determinista: resumen + IoCs + MITRE (al analizar)."""
    return rx.cond(
        AnalisisLogsState.analizado,
        rx.el.div(
            _resumen_analisis(),
            _panel_iocs_det(),
            _panel_mitre_det(),
            class_name="sgca-al-stack",
        ),
    )


# --------------------------------------------------------------------------- #
# Cabecera: barra de severidad (derivada del triaje real).
# --------------------------------------------------------------------------- #
def _barra_severidad() -> rx.Component:
    """Barra de segmentos coloreada según la severidad calculada del triaje."""
    return rx.cond(
        ConsolaState.investigado,
        rx.el.div(
            *[rx.el.div(class_name="sgca-sevbar-seg") for _ in range(7)],
            class_name=rx.match(
                ConsolaState.severidad_calculada,
                ("critical", "sgca-sevbar sgca-sevbar-critical"),
                ("high", "sgca-sevbar sgca-sevbar-high"),
                ("medium", "sgca-sevbar sgca-sevbar-medium"),
                "sgca-sevbar sgca-sevbar-low",
            ),
        ),
    )


# --------------------------------------------------------------------------- #
# Columna izquierda: Logs & Eventos.
# --------------------------------------------------------------------------- #
def _acciones_agente() -> rx.Component:
    """Título + 'Generar Flujo': único gatillo (análisis determinista + agente).

    El log sale del área compartida de arriba (``_entrada_analisis``). La severidad
    NO se elige: la deriva el análisis (IoCs + reglas Sigma). Un solo botón analiza
    el log (IoCs + MITRE al instante) y lanza el agente sobre el mismo log.
    """
    return rx.form(
        rx.el.input(
            name="titulo",
            placeholder="Título del incidente (opcional)",
            class_name="sgca-input",
        ),
        rx.el.div(
            rx.el.span(
                "La severidad se calcula del análisis, no se elige.",
                class_name="sgca-nota",
            ),
            rx.el.button(
                rx.cond(ConsolaState.procesando, "Generando…", "⚡ Generar Flujo"),
                type="submit",
                disabled=ConsolaState.procesando,
                class_name="sgca-btn-primary",
            ),
            class_name="sgca-consola-form-fila",
        ),
        on_submit=ConsolaState.investigar,
        reset_on_submit=False,
        class_name="sgca-consola-form",
    )


def _linea_log(linea: LineaLogVista) -> rx.Component:
    """Una línea del log pegado, con su etiqueta de severidad."""
    return rx.el.div(
        rx.el.span(
            linea.nivel,
            class_name=rx.match(
                linea.nivel,
                ("crit", "sgca-log-tag sgca-log-crit"),
                ("warn", "sgca-log-tag sgca-log-warn"),
                ("ok", "sgca-log-tag sgca-log-ok"),
                "sgca-log-tag sgca-log-info",
            ),
        ),
        rx.el.span(linea.texto, class_name="sgca-log-txt"),
        class_name="sgca-log-linea",
    )


def _visor_logs() -> rx.Component:
    """Visor de las líneas del log clasificadas (aparece tras generar el flujo)."""
    return rx.cond(
        ConsolaState.lineas_log,
        rx.el.div(
            rx.el.div("Eventos clasificados", class_name="sgca-log-sub"),
            rx.el.div(
                rx.foreach(ConsolaState.lineas_log, _linea_log),
                class_name="sgca-log-lista",
            ),
            class_name="sgca-log-visor",
        ),
    )


def _panel_logs() -> rx.Component:
    """Tarjeta 'Logs & Eventos' unificada: una entrada de logs, dos flujos.

    Reúne lo que antes estaba disperso: la caja de carga + pegado (entrada única),
    el análisis determinista (IoCs con veredicto + MITRE) y el flujo del agente
    (Opción B). Subir un archivo o pulsar «Analizar logs» extrae IoCs y correlaciona
    MITRE al instante; «Generar Flujo» lanza el agente sobre el MISMO log.
    """
    return rx.el.div(
        rx.el.div(
            rx.el.div("📋 Logs & Eventos", class_name="sgca-card-title"),
            rx.el.button(
                "🧹 Limpiar",
                type="button",
                on_click=ConsolaState.limpiar,
                class_name="sgca-btn-soft sgca-btn-limpiar",
            ),
            class_name="sgca-card-head",
        ),
        _entrada_analisis(),
        rx.cond(
            AnalisisLogsState.error != "",
            rx.el.div(AnalisisLogsState.error, class_name="sgca-error-callout"),
        ),
        _acciones_agente(),
        _resultados_deterministas(),
        _visor_logs(),
        class_name="sgca-card sgca-col-logs",
    )


# --------------------------------------------------------------------------- #
# Columna derecha: Flujo de Mitigación (triaje + traza + plan Opción B).
# --------------------------------------------------------------------------- #
def _cierres_alerta() -> rx.Component:
    """Cierres del triaje nacido de una alerta (5.7): confirmar / falso positivo."""
    return rx.cond(
        ConsolaState.alerta_origen_id,
        rx.el.div(
            rx.el.button(
                "Confirmar incidente",
                on_click=ConsolaState.confirmar,
                class_name="sgca-btn-danger",
            ),
            rx.el.button(
                "Falso positivo",
                on_click=ConsolaState.falso_positivo,
                class_name="sgca-btn-soft",
            ),
            class_name="sgca-cierres",
        ),
    )


def _bloque_triaje() -> rx.Component:
    """Severidad calculada + recomendación + razonamiento del agente."""
    return rx.el.div(
        rx.el.div(
            rx.el.span(
                ConsolaState.severidad_calculada,
                class_name=rx.match(
                    ConsolaState.severidad_calculada,
                    ("critical", "sgca-sev-badge sgca-sev-critical"),
                    ("high", "sgca-sev-badge sgca-sev-high"),
                    ("medium", "sgca-sev-badge sgca-sev-medium"),
                    "sgca-sev-badge sgca-sev-low",
                ),
            ),
            rx.el.span(
                "Recomendación: ",
                rx.el.b(ConsolaState.recomendacion),
                class_name="sgca-triaje-rec",
            ),
            class_name="sgca-triaje-row",
        ),
        rx.el.div(ConsolaState.razonamiento, class_name="sgca-razonamiento"),
        _cierres_alerta(),
        class_name="sgca-triaje-bloque",
    )


def _fila_traza(paso: PasoTrazaVista) -> rx.Component:
    """Una llamada a herramienta de la traza ReAct del agente."""
    return rx.el.div(
        rx.el.div(
            rx.el.span(paso.nombre, class_name="sgca-traza-tool"),
            rx.cond(
                paso.argumentos != "",
                rx.el.span(paso.argumentos, class_name="sgca-traza-args"),
            ),
            class_name="sgca-traza-head",
        ),
        rx.el.div(paso.resultado, class_name="sgca-traza-res"),
        class_name="sgca-traza-item",
    )


def _panel_traza() -> rx.Component:
    """Traza ReAct: herramientas de solo lectura que el agente consultó."""
    return rx.cond(
        ConsolaState.traza,
        rx.el.div(
            rx.el.div(
                "🔍 Traza del agente · herramientas de solo lectura",
                class_name="sgca-sub-titulo",
            ),
            rx.el.div(
                "El agente solo CONSULTA para reunir contexto; nunca ejecuta ni "
                "decide ejecutar (Exclusión #1).",
                class_name="sgca-traza-nota",
            ),
            rx.el.div(
                rx.foreach(ConsolaState.traza, _fila_traza),
                class_name="sgca-traza-list",
            ),
            class_name="sgca-traza-bloque",
        ),
    )


def _banner_contrato() -> rx.Component:
    """Explica el lazo Opción B (humano en el lazo) sobre el plan."""
    return rx.el.div(
        rx.el.b("Opción B · humano en el lazo: "),
        "el agente SUGIERE pasos (solo lectura) → un analista ASIGNA una acción "
        "reversible del catálogo cerrado y la APRUEBA → el SISTEMA la ejecuta. "
        "El LLM nunca ejecuta ni inventa comandos de shell.",
        class_name="sgca-contrato",
    )


def _controles_suggested(paso: PasoVista) -> rx.Component:
    """Asignar una acción del catálogo + aprobar/rechazar (paso 'suggested')."""
    return rx.el.div(
        rx.form(
            rx.el.input(
                name="paso_id",
                default_value=paso.id.to_string(),  # type: ignore[attr-defined]
                type="hidden",
            ),
            rx.el.select(
                rx.el.option("— acción de Opción B —", value=""),
                rx.foreach(
                    ConsolaState.acciones_catalogo,
                    lambda n: rx.el.option(n, value=n),
                ),
                name="accion",
                # Pre-selecciona la acción que el agente mapeó (determinista); el
                # analista puede cambiarla o quitarla antes de aprobar.
                default_value=paso.accion,
                key=paso.accion,
                class_name="sgca-input-sm sgca-select",
            ),
            rx.el.input(
                name="valor",
                placeholder="valor (IP, usuario, host, ruta…)",
                # Pre-rellena el indicador extraído del análisis (editable).
                default_value=paso.param_valor,
                key=paso.param_valor,
                class_name="sgca-input-sm",
            ),
            rx.el.button("Asignar", type="submit", class_name="sgca-btn-mini"),
            on_submit=ConsolaState.asignar_accion,
            reset_on_submit=True,
            class_name="sgca-asignar-form",
        ),
        rx.el.div(
            rx.el.button(
                "Aprobar",
                on_click=ConsolaState.aprobar(paso.id),  # type: ignore[operator]
                class_name="sgca-btn-aprobar",
            ),
            rx.el.button(
                "Rechazar",
                on_click=ConsolaState.rechazar(paso.id),  # type: ignore[operator]
                class_name="sgca-btn-rechazar",
            ),
            class_name="sgca-paso-botones",
        ),
        class_name="sgca-paso-controles",
    )


def _controles_approved(paso: PasoVista) -> rx.Component:
    """Ejecutar la acción asignada (paso 'approved'); solo el sistema ejecuta."""
    return rx.cond(
        paso.accion != "",
        rx.el.button(
            "▶ Ejecutar acción del catálogo",
            on_click=ConsolaState.ejecutar(paso.id),  # type: ignore[operator]
            class_name="sgca-btn-ejecutar",
        ),
        rx.el.div(
            "Aprobado sin acción del catálogo asignada; no ejecutable.",
            class_name="sgca-nota",
        ),
    )


def _chip_comando(paso: PasoVista) -> rx.Component:
    """Chip monoespaciado tipo comando con la acción del catálogo asignada.

    NO es un comando de shell: es la referencia validada a una acción cerrada,
    parametrizada y reversible del catálogo Opción B.
    """
    return rx.cond(
        paso.comando != "",
        rx.el.div(
            rx.el.span("catálogo »", class_name="sgca-cmd-prompt"),
            rx.el.code(paso.comando, class_name="sgca-cmd-code"),
            class_name="sgca-cmd-chip",
        ),
    )


def _chip_ref(paso: PasoVista) -> rx.Component:
    """Chip de referencia normativa del paso (cita del procedimiento del RAG)."""
    return rx.cond(
        paso.referencia_fuente != "",
        rx.el.div("Ref: ", paso.referencia_fuente, class_name="sgca-ref-chip"),
    )


def _fila_paso(paso: PasoVista) -> rx.Component:
    """Un paso del plan como tarjeta, con su estado y controles según el estado."""
    return rx.el.div(
        rx.el.div(
            rx.el.span(paso.orden, class_name="sgca-paso-num"),
            rx.el.span(
                paso.status,
                class_name=rx.match(
                    paso.status,
                    ("suggested", "sgca-estado-badge sgca-estado-suggested"),
                    ("approved", "sgca-estado-badge sgca-estado-approved"),
                    ("executed", "sgca-estado-badge sgca-estado-executed"),
                    ("rejected", "sgca-estado-badge sgca-estado-rejected"),
                    "sgca-estado-badge",
                ),
            ),
            class_name="sgca-paso-head",
        ),
        rx.el.div(paso.descripcion, class_name="sgca-paso-desc"),
        _chip_comando(paso),
        _chip_ref(paso),
        rx.match(
            paso.status,
            ("suggested", _controles_suggested(paso)),
            ("approved", _controles_approved(paso)),
            (
                "executed",
                rx.el.div(
                    rx.el.span(
                        "✓ Ejecutado por el sistema", class_name="sgca-ejecutado-tag"
                    ),
                    rx.el.div(paso.result, class_name="sgca-ejecutado-res"),
                    class_name="sgca-ejecutado",
                ),
            ),
            (
                "rejected",
                rx.el.div("Rechazado por el analista.", class_name="sgca-nota"),
            ),
            rx.fragment(),
        ),
        class_name="sgca-paso",
    )


def _panel_flujo() -> rx.Component:
    """Tarjeta 'Flujo de Mitigación': triaje + traza + plan Opción B (o vacío)."""
    return rx.el.div(
        rx.el.div("✓ Flujo de Mitigación", class_name="sgca-card-title"),
        rx.cond(
            ConsolaState.investigado,
            rx.el.div(
                _bloque_triaje(),
                _panel_traza(),
                rx.el.div(
                    rx.el.div(
                        "Plan de mitigación sugerido", class_name="sgca-sub-titulo"
                    ),
                    _banner_contrato(),
                    rx.el.div(
                        rx.foreach(ConsolaState.pasos, _fila_paso),
                        class_name="sgca-plan-list",
                    ),
                    class_name="sgca-plan-bloque",
                ),
                class_name="sgca-flujo-contenido",
            ),
            rx.cond(
                ConsolaState.procesando,
                rx.el.div(
                    rx.spinner(size="3"),
                    rx.el.div(
                        "El agente está investigando (solo lectura)…",
                        class_name="sgca-flujo-cargando-txt",
                    ),
                    class_name="sgca-flujo-cargando",
                ),
                rx.el.div(
                    "Pega un log en «Logs & Eventos» y pulsa «Generar Flujo»: el "
                    "agente investigará (solo lectura) y sugerirá un plan de "
                    "mitigación.",
                    class_name="sgca-flujo-vacio",
                ),
            ),
        ),
        class_name="sgca-card sgca-col-flujo",
    )


# --------------------------------------------------------------------------- #
# Barra inferior de acciones (exportar / escalar).
# --------------------------------------------------------------------------- #
def _barra_acciones() -> rx.Component:
    """Acciones sobre el caso investigado: exportar informe y escalar."""
    return rx.cond(
        ConsolaState.investigado,
        rx.el.div(
            rx.cond(
                ConsolaState.escalado,
                rx.el.span(
                    "⬆ Incidente escalado a máxima prioridad",
                    class_name="sgca-escalado-ok",
                ),
            ),
            rx.el.div(
                rx.el.button(
                    "📄 Exportar Informe",
                    on_click=ConsolaState.exportar_informe,
                    class_name="sgca-btn-soft",
                ),
                rx.el.button(
                    "⬆ Escalar",
                    on_click=ConsolaState.escalar,
                    disabled=ConsolaState.escalado,
                    class_name="sgca-btn-danger",
                ),
                class_name="sgca-barra-btns",
            ),
            class_name="sgca-consola-barra",
        ),
    )


def consola_page() -> rx.Component:
    """Consola del Analista; protegida por rol y con recarga en ``on_load``."""
    return layout(
        "analista",
        "Agente de Respuesta a Incidentes",
        rx.el.div(
            rx.cond(
                ConsolaState.error != "",
                rx.el.div(ConsolaState.error, class_name="sgca-error-callout"),
            ),
            _barra_reputacion(),
            _barra_severidad(),
            rx.el.div(
                _panel_logs(),
                _panel_flujo(),
                class_name="sgca-consola-grid",
            ),
            _barra_acciones(),
            class_name="sgca-consola",
        ),
    )
