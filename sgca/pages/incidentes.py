"""Páginas de incidentes del analista: lista y detalle (reskin glass).

Consumen ``IncidentesState`` (que orquesta el servicio). La lista permite filtrar
y crear; el detalle muestra el incidente, sus IoCs, el alta de IoCs y el cierre
con causa raíz obligatoria. Sin lógica de negocio aquí: solo presentación con las
clases ``sgca-inc-*`` de ``assets/sgca.css`` (mismo lenguaje visual que el resto).
"""

import reflex as rx

from sgca.components.layout import layout
from sgca.state.incidentes import (
    AlertaEvidenciaVista,
    IncidentesState,
    IncidenteVista,
    IocVista,
    PasoMitigacionVista,
)


def _badge_sev(severidad: str) -> rx.Component:
    """Pastilla de severidad; tolera las escalas es (alta/media/baja) y en."""
    return rx.el.span(
        severidad,
        class_name=rx.match(
            severidad,
            ("critical", "sgca-sev-badge sgca-sev-critical"),
            ("high", "sgca-sev-badge sgca-sev-high"),
            ("alta", "sgca-sev-badge sgca-sev-high"),
            ("medium", "sgca-sev-badge sgca-sev-medium"),
            ("media", "sgca-sev-badge sgca-sev-medium"),
            ("low", "sgca-sev-badge sgca-sev-low"),
            ("baja", "sgca-sev-badge sgca-sev-low"),
            "sgca-sev-badge sgca-sev-medium",
        ),
    )


def _badge_estado(estado: str) -> rx.Component:
    """Pastilla de estado del incidente (open/escalated/closed/archived)."""
    return rx.el.span(
        estado,
        class_name=rx.match(
            estado,
            ("open", "sgca-est sgca-est-open"),
            ("escalated", "sgca-est sgca-est-escalated"),
            ("closed", "sgca-est sgca-est-closed"),
            ("archived", "sgca-est sgca-est-archived"),
            "sgca-est sgca-est-open",
        ),
    )


def _fila_incidente(incidente: IncidenteVista) -> rx.Component:
    """Fila de la tabla de incidentes con acciones 'Ver' y eliminar/restaurar."""
    return rx.el.div(
        rx.el.span(incidente.title, class_name="sgca-inc-titulo"),
        _badge_sev(incidente.severity),
        _badge_estado(incidente.status),
        rx.el.span(incidente.category, class_name="sgca-inc-cat"),
        rx.el.div(
            rx.el.button(
                "Ver",
                on_click=IncidentesState.ver(incidente.id),  # type: ignore[operator]
                class_name="sgca-btn-mini",
            ),
            rx.cond(
                incidente.status == "archived",
                rx.el.button(
                    "↩ Restaurar",
                    on_click=IncidentesState.restaurar_en_lista(incidente.id),  # type: ignore[operator]
                    class_name="sgca-btn-mini",
                ),
                rx.el.button(
                    "🗑 Eliminar",
                    on_click=IncidentesState.archivar_en_lista(incidente.id),  # type: ignore[operator]
                    class_name="sgca-btn-mini sgca-btn-x",
                ),
            ),
            class_name="sgca-inc-fila-acciones",
        ),
        class_name="sgca-inc-row",
    )


def _tabla() -> rx.Component:
    """Tabla de incidentes (cabecera + filas) dentro de una tarjeta glass."""
    return rx.el.div(
        rx.el.div(
            rx.el.span("Título", class_name="sgca-inc-titulo"),
            rx.el.span("Severidad"),
            rx.el.span("Estado"),
            rx.el.span("Categoría"),
            rx.el.span(""),
            class_name="sgca-inc-row sgca-inc-head",
        ),
        rx.cond(
            IncidentesState.incidentes,
            rx.foreach(IncidentesState.incidentes, _fila_incidente),
            rx.el.div("No hay incidentes que coincidan.", class_name="sgca-inc-vacio"),
        ),
        class_name="sgca-card sgca-inc-tabla",
    )


def _filtros() -> rx.Component:
    """Fila de filtros por estado y severidad."""
    return rx.el.div(
        rx.el.input(
            placeholder="Filtrar por estado (open/closed)",
            default_value=IncidentesState.filtro_estado,
            on_blur=IncidentesState.set_filtro_estado,
            class_name="sgca-input",
        ),
        rx.el.input(
            placeholder="Filtrar por severidad",
            default_value=IncidentesState.filtro_severidad,
            on_blur=IncidentesState.set_filtro_severidad,
            class_name="sgca-input",
        ),
        class_name="sgca-inc-filtros",
    )


def _formulario_alta() -> rx.Component:
    """Formulario de alta de un incidente."""
    return rx.form(
        rx.el.div("Nuevo incidente", class_name="sgca-card-title"),
        rx.el.input(placeholder="Título", name="title", class_name="sgca-input"),
        rx.el.textarea(
            placeholder="Descripción",
            name="description",
            rows="3",
            class_name="sgca-input sgca-textarea",
        ),
        rx.el.input(
            placeholder="Severidad (alta/media/baja)",
            name="severity",
            class_name="sgca-input",
        ),
        rx.el.input(placeholder="Categoría", name="category", class_name="sgca-input"),
        rx.el.input(placeholder="Fuente", name="source", class_name="sgca-input"),
        rx.el.button("Crear", type="submit", class_name="sgca-btn-primary"),
        on_submit=IncidentesState.crear,
        reset_on_submit=True,
        class_name="sgca-card sgca-inc-form",
    )


def incidentes_lista_page() -> rx.Component:
    """Lista de incidentes con filtros y alta; protegida por rol analista."""
    return layout(
        "analista",
        "Incidentes",
        rx.el.div(
            rx.cond(
                IncidentesState.error != "",
                rx.el.div(IncidentesState.error, class_name="sgca-error-callout"),
            ),
            _filtros(),
            _tabla(),
            _formulario_alta(),
            class_name="sgca-inc",
        ),
    )


def _fila_ioc(ioc: IocVista) -> rx.Component:
    """Fila de la tabla de IoCs del incidente."""
    return rx.el.div(
        rx.el.span(ioc.type, class_name="sgca-inc-ioc-tipo"),
        rx.el.span(ioc.value, class_name="sgca-inc-ioc-val"),
        rx.el.span("TLP:", ioc.tlp, class_name="sgca-inc-ioc-tlp"),
        rx.el.span(
            rx.cond(ioc.is_malicious, "malicioso", "benigno"),
            class_name=rx.cond(
                ioc.is_malicious,
                "sgca-inc-ioc-flag sgca-inc-ioc-mal",
                "sgca-inc-ioc-flag",
            ),
        ),
        class_name="sgca-inc-ioc-row",
    )


def _tabla_iocs() -> rx.Component:
    """Tabla de IoCs del incidente seleccionado."""
    return rx.el.div(
        rx.el.div("Indicadores (IoCs)", class_name="sgca-card-title"),
        rx.cond(
            IncidentesState.iocs,
            rx.el.div(
                rx.foreach(IncidentesState.iocs, _fila_ioc),
                class_name="sgca-inc-ioc-tabla",
            ),
            rx.el.div("Sin IoCs en este incidente.", class_name="sgca-inc-vacio"),
        ),
        class_name="sgca-card",
    )


def _fila_evidencia(alerta: AlertaEvidenciaVista) -> rx.Component:
    """Alerta del Vigilante vinculada: severidad, resumen y fragmento de log."""
    return rx.el.div(
        rx.el.div(
            _badge_sev(alerta.severity),
            rx.el.span(alerta.rule_type, class_name="sgca-ev-tipo"),
            rx.el.span(alerta.summary, class_name="sgca-ev-resumen"),
            rx.cond(
                alerta.count > 1,
                rx.el.span("×", alerta.count, class_name="sgca-ev-count"),
            ),
            class_name="sgca-ev-head",
        ),
        rx.el.div(alerta.raw_match, class_name="sgca-ev-raw"),
        class_name="sgca-ev-item",
    )


def _panel_evidencia() -> rx.Component:
    """Evidencia: alertas del Vigilante vinculadas al incidente (solo lectura)."""
    return rx.el.div(
        rx.el.div("Evidencia · alertas vinculadas", class_name="sgca-card-title"),
        rx.cond(
            IncidentesState.alertas_evidencia,
            rx.el.div(
                rx.foreach(IncidentesState.alertas_evidencia, _fila_evidencia),
                class_name="sgca-ev-lista",
            ),
            rx.el.div(
                "Sin alertas del Vigilante vinculadas a este incidente.",
                class_name="sgca-inc-vacio",
            ),
        ),
        class_name="sgca-card",
    )


def _form_logs() -> rx.Component:
    """Analiza un lote de logs (motor Sigma) y adjunta los IoCs al incidente."""
    return rx.el.div(
        rx.el.div("Analizar logs del caso", class_name="sgca-card-title"),
        rx.el.div(
            "Pega logs (JSON-lines). El motor de detección extrae los IoCs y los "
            "adjunta a este incidente (auditado). No se almacena el log crudo.",
            class_name="sgca-nota",
        ),
        rx.el.textarea(
            value=IncidentesState.logs_texto,
            on_change=IncidentesState.set_logs_texto,
            placeholder='{"Image": "certutil.exe", "CommandLine": "certutil ..."}',
            rows="5",
            class_name="sgca-input sgca-textarea sgca-log-input",
        ),
        rx.el.button(
            "🔎 Analizar y adjuntar IoCs",
            on_click=IncidentesState.analizar_y_adjuntar,
            class_name="sgca-btn-primary",
        ),
        rx.cond(
            IncidentesState.logs_resultado != "",
            rx.el.div(IncidentesState.logs_resultado, class_name="sgca-ev-ok"),
        ),
        class_name="sgca-card sgca-inc-form",
    )


def _formulario_ioc() -> rx.Component:
    """Formulario de alta de un IoC para el incidente seleccionado."""
    return rx.form(
        rx.el.div("Nuevo IoC", class_name="sgca-card-title"),
        rx.el.input(
            placeholder="Tipo (ip/domain/hash/url)",
            name="type",
            class_name="sgca-input",
        ),
        rx.el.input(placeholder="Valor", name="value", class_name="sgca-input"),
        rx.el.input(placeholder="TLP", name="tlp", class_name="sgca-input"),
        rx.el.input(placeholder="Fuente", name="source", class_name="sgca-input"),
        rx.el.button("Añadir IoC", type="submit", class_name="sgca-btn-primary"),
        on_submit=IncidentesState.agregar_ioc,
        reset_on_submit=True,
        class_name="sgca-card sgca-inc-form",
    )


def _formulario_cierre() -> rx.Component:
    """Formulario de cierre con causa raíz obligatoria."""
    return rx.form(
        rx.el.div("Cerrar incidente", class_name="sgca-card-title"),
        rx.el.textarea(
            placeholder="Causa raíz (obligatoria)",
            name="root_cause",
            required=True,
            rows="3",
            class_name="sgca-input sgca-textarea",
        ),
        rx.el.textarea(
            placeholder="Lecciones aprendidas",
            name="lessons_learned",
            rows="3",
            class_name="sgca-input sgca-textarea",
        ),
        rx.el.button(
            "Cerrar incidente", type="submit", class_name="sgca-btn-primary sgca-btn-x"
        ),
        on_submit=IncidentesState.cerrar,
        class_name="sgca-card sgca-inc-form",
    )


def _panel_analisis_agente() -> rx.Component:
    """Resultado del análisis del agente (severidad/recomendación/razonamiento).

    Se persiste en AUDIT_LOG al terminar «Investigar»/«Generar Flujo» en la
    Consola (``Accion.AGENTE_COMPLETADO``); aquí solo se muestra, de solo
    lectura, para que quede documentado en el caso.
    """
    return rx.cond(
        IncidentesState.tiene_analisis_agente,
        rx.el.div(
            rx.el.div("Análisis del agente", class_name="sgca-card-title"),
            rx.el.div(
                rx.el.span(
                    IncidentesState.severidad_agente,
                    class_name=rx.match(
                        IncidentesState.severidad_agente,
                        ("critical", "sgca-sev-badge sgca-sev-critical"),
                        ("high", "sgca-sev-badge sgca-sev-high"),
                        ("medium", "sgca-sev-badge sgca-sev-medium"),
                        "sgca-sev-badge sgca-sev-low",
                    ),
                ),
                rx.el.span(
                    "Recomendación: ",
                    rx.el.b(IncidentesState.recomendacion_agente),
                    class_name="sgca-triaje-rec",
                ),
                class_name="sgca-triaje-row",
            ),
            rx.el.div(
                IncidentesState.razonamiento_agente, class_name="sgca-razonamiento"
            ),
            class_name="sgca-card sgca-triaje-bloque",
        ),
    )


def _fila_paso_mitigacion(paso: PasoMitigacionVista) -> rx.Component:
    """Un paso de mitigación de solo lectura (sin controles de aprobación)."""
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
        rx.cond(
            paso.comando != "",
            rx.el.div(
                rx.el.span("catálogo »", class_name="sgca-cmd-prompt"),
                rx.el.code(paso.comando, class_name="sgca-cmd-code"),
                class_name="sgca-cmd-chip",
            ),
        ),
        rx.cond(
            paso.referencia_fuente != "",
            rx.el.div("Ref: ", paso.referencia_fuente, class_name="sgca-ref-chip"),
        ),
        rx.match(
            paso.status,
            (
                "executed",
                rx.el.div(
                    rx.el.span(
                        "✓ Ejecutado por el sistema", class_name="sgca-ejecutado-tag"
                    ),
                    rx.el.div(paso.resultado, class_name="sgca-ejecutado-res"),
                    class_name="sgca-ejecutado",
                ),
            ),
            (
                "rejected",
                rx.el.div("Rechazado por el analista.", class_name="sgca-nota"),
            ),
            (
                "approved",
                rx.el.div(
                    "Aprobado; pendiente de ejecutar en la Consola.",
                    class_name="sgca-nota",
                ),
            ),
            (
                "suggested",
                rx.el.div(
                    "Sugerido; pendiente de revisión en la Consola.",
                    class_name="sgca-nota",
                ),
            ),
            rx.fragment(),
        ),
        class_name="sgca-paso",
    )


def _panel_mitigacion() -> rx.Component:
    """Plan de mitigación (MITIGATION_STEPS) del incidente, de solo lectura.

    Aprobar/rechazar/ejecutar sigue viviendo en la Consola (humano en el lazo,
    Opción B); aquí queda documentado lo que ya se decidió.
    """
    return rx.el.div(
        rx.el.div("Plan de mitigación (Opción B)", class_name="sgca-card-title"),
        rx.cond(
            IncidentesState.pasos_mitigacion,
            rx.el.div(
                rx.foreach(IncidentesState.pasos_mitigacion, _fila_paso_mitigacion),
                class_name="sgca-plan-list",
            ),
            rx.el.div(
                "Sin pasos de mitigación para este incidente.",
                class_name="sgca-inc-vacio",
            ),
        ),
        rx.link(
            "Aprobar / ejecutar pasos en la Consola →",
            href="/analista/consola",
            class_name="sgca-panel-mas",
        ),
        class_name="sgca-card",
    )


def _detalle_cargado() -> rx.Component:
    """Cuerpo del detalle cuando hay un incidente seleccionado."""
    inc = IncidentesState.seleccionado
    return rx.el.div(
        rx.el.div(
            rx.el.div(inc.title, class_name="sgca-inc-det-titulo"),
            rx.el.div(
                _badge_sev(inc.severity),
                _badge_estado(inc.status),
                rx.el.span("Categoría: ", inc.category, class_name="sgca-inc-det-meta"),
                rx.el.span("Fuente: ", inc.source, class_name="sgca-inc-det-meta"),
                rx.cond(
                    inc.status == "archived",
                    rx.el.button(
                        "↩ Restaurar incidente",
                        on_click=IncidentesState.restaurar_en_lista(inc.id),  # type: ignore[operator]
                        class_name="sgca-btn-mini",
                    ),
                    rx.el.button(
                        "🗑 Eliminar incidente",
                        on_click=IncidentesState.archivar,
                        class_name="sgca-btn-mini sgca-btn-x",
                    ),
                ),
                class_name="sgca-inc-det-fila",
            ),
            rx.cond(
                inc.root_cause != "",
                rx.el.div(
                    rx.el.b("Causa raíz: "),
                    inc.root_cause,
                    class_name="sgca-inc-det-causa",
                ),
            ),
            class_name="sgca-card",
        ),
        _panel_analisis_agente(),
        _panel_mitigacion(),
        _panel_evidencia(),
        _tabla_iocs(),
        _form_logs(),
        _formulario_ioc(),
        # Solo se ofrece cerrar si el incidente sigue abierto.
        rx.cond(inc.status == "open", _formulario_cierre()),
        rx.link(
            "← Volver a la lista",
            href="/analista/incidentes",
            class_name="sgca-panel-mas",
        ),
        class_name="sgca-inc",
    )


def incidentes_detalle_page() -> rx.Component:
    """Detalle de un incidente: datos, IoCs, alta de IoC y cierre."""
    return layout(
        "analista",
        "Detalle de incidente",
        rx.cond(
            IncidentesState.error != "",
            rx.el.div(IncidentesState.error, class_name="sgca-error-callout"),
        ),
        rx.cond(
            IncidentesState.cargado,
            _detalle_cargado(),
            rx.el.div("No hay incidente seleccionado.", class_name="sgca-inc-vacio"),
        ),
    )
