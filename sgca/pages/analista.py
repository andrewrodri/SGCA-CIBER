"""Panel (tablero de inicio) del analista: resumen real del turno.

Contadores agregados (incidentes abiertos, alertas sin triar, pasos por ejecutar)
y las últimas filas de incidentes y alertas para saltar directo. Datos reales de
``PanelState``; estilos en ``assets/sgca.css`` (clases ``sgca-panel-*``). Sin
lógica de negocio aquí: solo presentación enlazada al estado.
"""

import reflex as rx

from sgca.components.layout import layout
from sgca.state.incidentes import IncidentesState
from sgca.state.panel import AlertaResumen, IncidenteResumen, PanelState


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


def _stat(valor: int, etiqueta: str, ruta: str, clase: str) -> rx.Component:
    """Tarjeta-contador con enlace a la sección correspondiente."""
    return rx.link(
        rx.el.div(
            rx.el.div(valor, class_name="sgca-panel-num"),
            rx.el.div(etiqueta, class_name="sgca-panel-label"),
            class_name=f"sgca-panel-stat {clase}",
        ),
        href=ruta,
        class_name="sgca-panel-stat-link",
    )


def _fila_incidente(inc: IncidenteResumen) -> rx.Component:
    """Fila enlazable de un incidente reciente (abre su detalle)."""
    return rx.el.div(
        rx.el.div(
            rx.el.span(inc.title, class_name="sgca-panel-fila-titulo"),
            rx.el.span(inc.status, class_name="sgca-panel-fila-estado"),
            class_name="sgca-panel-fila-txt",
        ),
        _badge_sev(inc.severity),
        on_click=IncidentesState.ver(inc.id),  # type: ignore[operator]
        class_name="sgca-panel-fila sgca-panel-fila-click",
    )


def _fila_alerta(alerta: AlertaResumen) -> rx.Component:
    """Fila de una alerta abierta (resumen + severidad)."""
    return rx.el.div(
        rx.el.div(
            rx.el.span(alerta.summary, class_name="sgca-panel-fila-titulo"),
            rx.el.span(alerta.status, class_name="sgca-panel-fila-estado"),
            class_name="sgca-panel-fila-txt",
        ),
        _badge_sev(alerta.severity),
        class_name="sgca-panel-fila",
    )


def _panel_incidentes() -> rx.Component:
    """Tarjeta con los últimos incidentes."""
    return rx.el.div(
        rx.el.div("Últimos incidentes", class_name="sgca-card-title"),
        rx.cond(
            PanelState.ultimos_incidentes,
            rx.el.div(
                rx.foreach(PanelState.ultimos_incidentes, _fila_incidente),
                class_name="sgca-panel-lista",
            ),
            rx.el.div("Sin incidentes registrados.", class_name="sgca-panel-vacio"),
        ),
        rx.link(
            "Ver todos →", href="/analista/incidentes", class_name="sgca-panel-mas"
        ),
        class_name="sgca-card sgca-panel-col",
    )


def _panel_alertas() -> rx.Component:
    """Tarjeta con las alertas abiertas por atender."""
    return rx.el.div(
        rx.el.div("Alertas por atender", class_name="sgca-card-title"),
        rx.cond(
            PanelState.ultimas_alertas,
            rx.el.div(
                rx.foreach(PanelState.ultimas_alertas, _fila_alerta),
                class_name="sgca-panel-lista",
            ),
            rx.el.div("Sin alertas abiertas. ✓", class_name="sgca-panel-vacio"),
        ),
        rx.link("Ver el feed →", href="/analista/alertas", class_name="sgca-panel-mas"),
        class_name="sgca-card sgca-panel-col",
    )


def analista_page() -> rx.Component:
    """Panel del analista con el resumen del turno; protegido por ``requiere_rol``."""
    return layout(
        "analista",
        "Panel del analista",
        rx.el.div(
            rx.el.div(
                _stat(
                    PanelState.incidentes_abiertos,
                    "Incidentes abiertos",
                    "/analista/incidentes",
                    "sgca-panel-stat-inc",
                ),
                _stat(
                    PanelState.alertas_sin_triar,
                    "Alertas sin triar",
                    "/analista/alertas",
                    "sgca-panel-stat-ale",
                ),
                _stat(
                    PanelState.pasos_por_ejecutar,
                    "Mitigaciones por ejecutar",
                    "/analista/consola",
                    "sgca-panel-stat-mit",
                ),
                class_name="sgca-panel-stats",
            ),
            rx.el.div(
                _panel_incidentes(),
                _panel_alertas(),
                class_name="sgca-panel-cols",
            ),
            class_name="sgca-panel",
        ),
    )
