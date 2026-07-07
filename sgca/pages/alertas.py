"""Página de alertas en vivo del Analista.

Muestra las alertas abiertas del Vigilante como tarjetas que aparecen SOLAS,
sin recargar, gracias al poller de fondo de ``AlertasState``. Solo presentación
(reskin glass, mismas clases ``sgca-*`` que el resto de la app — antes esta
página usaba componentes Radix sueltos sin esas clases, lo que dejaba texto
sin contraste sobre el fondo del shell): la lógica vive en el estado.
"""

import reflex as rx

from sgca.components.layout import layout
from sgca.state.alertas import AlertasState, AlertaVista
from sgca.state.consola import ConsolaState
from sgca.state.incidentes import IncidentesState


def _badge_sev(severidad: str) -> rx.Component:
    """Pastilla de severidad (mismas clases que Consola/Incidentes)."""
    return rx.el.span(
        severidad,
        class_name=rx.match(
            severidad,
            ("critical", "sgca-sev-badge sgca-sev-critical"),
            ("high", "sgca-sev-badge sgca-sev-high"),
            ("medium", "sgca-sev-badge sgca-sev-medium"),
            ("low", "sgca-sev-badge sgca-sev-low"),
            "sgca-sev-badge sgca-sev-medium",
        ),
    )


def _badge_estado(estado: str) -> rx.Component:
    """Pastilla de estado de la alerta (new/triaged/validated/dismissed/escalated)."""
    return rx.el.span(
        estado,
        class_name=rx.match(
            estado,
            ("new", "sgca-alerta-estado sgca-alerta-estado-new"),
            ("triaged", "sgca-alerta-estado sgca-alerta-estado-triaged"),
            ("validated", "sgca-alerta-estado sgca-alerta-estado-validated"),
            ("dismissed", "sgca-alerta-estado sgca-alerta-estado-dismissed"),
            ("escalated", "sgca-alerta-estado sgca-alerta-estado-escalated"),
            "sgca-alerta-estado sgca-alerta-estado-new",
        ),
    )


def _tarjeta_alerta(alerta: AlertaVista) -> rx.Component:
    """Una alerta como tarjeta; el contador ``count`` late al deduplicar ráfagas."""
    return rx.el.div(
        rx.el.div(
            _badge_sev(alerta.severity),
            rx.el.span(alerta.rule_type, class_name="sgca-ev-tipo"),
            _badge_estado(alerta.status),
            rx.cond(
                alerta.count > 1,
                rx.el.span("×", alerta.count, class_name="sgca-alertas-count"),
            ),
            class_name="sgca-alertas-head",
        ),
        rx.el.div(alerta.summary, class_name="sgca-ev-raw"),
        rx.el.div(
            rx.cond(
                alerta.status == "new",
                # 'new': "Investigar" (Regla de Oro v1.1) crea/vincula el incidente
                # y abre el triaje anclado. La lógica vive en ConsolaState (5.7).
                rx.el.button(
                    "Investigar",
                    type="button",
                    on_click=ConsolaState.investigar_alerta(alerta.id),  # type: ignore[operator]
                    disabled=ConsolaState.procesando,
                    class_name="sgca-btn-primary sgca-alertas-btn",
                ),
                # Ya triada: su incidente EXISTE (re-investigar duplicaría los pasos
                # del plan). Se abre el incidente ya creado, que muestra su plan de
                # mitigación y el análisis del agente. "Descartar" es el cierre como
                # falso positivo (única transición que el estado permite desde aquí).
                rx.fragment(
                    rx.el.button(
                        "Ver incidente →",
                        type="button",
                        on_click=IncidentesState.ver(alerta.incident_id),  # type: ignore[operator]
                        class_name="sgca-btn-primary sgca-alertas-btn",
                    ),
                    rx.el.button(
                        "Descartar",
                        type="button",
                        on_click=AlertasState.descartar(alerta.id),  # type: ignore[operator]
                        class_name="sgca-btn-soft sgca-alertas-btn",
                    ),
                ),
            ),
            class_name="sgca-alertas-pie",
        ),
        class_name="sgca-card sgca-alertas-item",
    )


def alertas_page() -> rx.Component:
    """Feed de alertas en vivo; protegido por rol y con poller en ``on_load``."""
    return layout(
        "analista",
        "Alertas en vivo",
        rx.el.div(
            rx.cond(
                AlertasState.error != "",
                rx.el.div(AlertasState.error, class_name="sgca-error-callout"),
            ),
            rx.cond(
                AlertasState.alertas,
                rx.el.div(
                    rx.foreach(AlertasState.alertas, _tarjeta_alerta),
                    class_name="sgca-alertas-lista",
                ),
                rx.el.div(
                    rx.el.div("🛡️", class_name="sgca-alertas-vacio-ico"),
                    rx.el.div(
                        "Sin alertas abiertas por ahora",
                        class_name="sgca-alertas-vacio-titulo",
                    ),
                    rx.el.div(
                        "En cuanto el Vigilante detecte algo (YARA o Sigma), "
                        "aparece aquí solo, sin recargar.",
                        class_name="sgca-alertas-vacio-sub",
                    ),
                    class_name="sgca-alertas-vacio",
                ),
            ),
            on_unmount=AlertasState.detener,
            class_name="sgca-alertas",
        ),
    )
