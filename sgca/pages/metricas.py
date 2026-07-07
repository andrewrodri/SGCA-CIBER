"""Página del tablero de métricas del administrador.

Ruta ``/admin/metricas`` (guarda de rol + ``MetricasState.cargar`` en el on_load,
registrados en ``sgca.sgca``). Cuatro tarjetas KPI (MTTA, MTTR, factor de
deduplicación, aprobación sin edición) y cuatro gráficos: alertas vs.
descartadas por regla (con tabla de respaldo), consultas de usuario por
módulo de chat, incidentes por categoría, y evolución del corpus de
conocimiento (ingesta mensual + acumulado).
"""

from typing import Any

import reflex as rx

from sgca.components.layout import layout
from sgca.state.metricas import MetricasState, ReglaVista

_TOOLTIP_STYLE = {
    "background": "var(--bg-card)",
    "border": "1px solid var(--border-glass)",
    "borderRadius": "var(--r-md)",
    "fontSize": "12.5px",
    "boxShadow": "var(--sh-sm)",
}
_LABEL_STYLE = {"fontSize": "11px", "fontWeight": 700}


def _kpi(titulo: str, valor: str, ayuda: str, clase: str) -> rx.Component:
    """Tarjeta de un indicador: título, valor grande y una línea de ayuda."""
    return rx.el.div(
        rx.el.div(titulo, class_name="sgca-met-kpi-titulo"),
        rx.el.div(valor, class_name="sgca-met-kpi-valor"),
        rx.el.div(ayuda, class_name="sgca-met-kpi-ayuda"),
        class_name=f"sgca-met-kpi {clase}",
    )


def _fila_fp(fila: ReglaVista) -> rx.Component:
    return rx.el.div(
        rx.el.div(fila.regla),
        rx.el.div(fila.total),
        rx.el.div(fila.descartadas),
        rx.el.div(fila.porcentaje),
        class_name="sgca-met-row",
    )


def _grafico_fp() -> rx.Component:
    """Gráfico de barras agrupadas: alertas totales vs. descartadas, por regla."""
    return rx.recharts.bar_chart(
        rx.recharts.cartesian_grid(
            horizontal=True,
            vertical=False,
            stroke="var(--border-glass)",
            stroke_dasharray="3 3",
        ),
        rx.recharts.legend(
            icon_type="circle",
            icon_size=9,
            wrapper_style={
                "fontSize": "12px",
                "color": "var(--t500)",
                "paddingBottom": "8px",
            },
        ),
        rx.recharts.bar(
            rx.recharts.label_list(
                data_key="total", position="top", style=_LABEL_STYLE, fill="var(--t600)"
            ),
            data_key="total",
            name="Alertas",
            fill="var(--b700)",
            radius=[4, 4, 0, 0],
            max_bar_size=48,
        ),
        rx.recharts.bar(
            rx.recharts.label_list(
                data_key="descartadas",
                position="top",
                style=_LABEL_STYLE,
                fill="var(--t600)",
            ),
            data_key="descartadas",
            name="Descartadas (FP)",
            fill="var(--orange)",
            radius=[4, 4, 0, 0],
            max_bar_size=48,
        ),
        rx.recharts.x_axis(
            data_key="regla", stroke="var(--t400)", tick_line=False, axis_line=False
        ),
        rx.recharts.y_axis(
            stroke="var(--t400)",
            tick_line=False,
            axis_line=False,
            allow_decimals=False,
            width=28,
        ),
        rx.recharts.graphing_tooltip(
            content_style=_TOOLTIP_STYLE, cursor={"fill": "var(--b100)"}
        ),
        data=MetricasState.grafico_fp,
        bar_gap=4,
        bar_category_gap="28%",
        margin={"top": 20, "right": 8, "left": 0, "bottom": 0},
        height=280,
        width="100%",
    )


def _grafico_consultas() -> rx.Component:
    """Barras: frecuencia de consultas de usuario por módulo de chat."""
    return rx.recharts.bar_chart(
        rx.recharts.cartesian_grid(
            horizontal=True,
            vertical=False,
            stroke="var(--border-glass)",
            stroke_dasharray="3 3",
        ),
        rx.recharts.bar(
            rx.recharts.label_list(
                data_key="total", position="top", style=_LABEL_STYLE, fill="var(--t600)"
            ),
            data_key="total",
            name="Consultas",
            fill="var(--b700)",
            radius=[4, 4, 0, 0],
            max_bar_size=56,
        ),
        rx.recharts.x_axis(
            data_key="modulo", stroke="var(--t400)", tick_line=False, axis_line=False
        ),
        rx.recharts.y_axis(
            stroke="var(--t400)",
            tick_line=False,
            axis_line=False,
            allow_decimals=False,
            width=28,
        ),
        rx.recharts.graphing_tooltip(
            content_style=_TOOLTIP_STYLE, cursor={"fill": "var(--b100)"}
        ),
        data=MetricasState.grafico_consultas,
        margin={"top": 20, "right": 8, "left": 0, "bottom": 0},
        height=240,
        width="100%",
    )


def _grafico_categorias() -> rx.Component:
    """Barras: distribución de incidentes por categoría."""
    return rx.recharts.bar_chart(
        rx.recharts.cartesian_grid(
            horizontal=True,
            vertical=False,
            stroke="var(--border-glass)",
            stroke_dasharray="3 3",
        ),
        rx.recharts.bar(
            rx.recharts.label_list(
                data_key="total", position="top", style=_LABEL_STYLE, fill="var(--t600)"
            ),
            data_key="total",
            name="Incidentes",
            fill="var(--purple)",
            radius=[4, 4, 0, 0],
            max_bar_size=56,
        ),
        rx.recharts.x_axis(
            data_key="categoria", stroke="var(--t400)", tick_line=False, axis_line=False
        ),
        rx.recharts.y_axis(
            stroke="var(--t400)",
            tick_line=False,
            axis_line=False,
            allow_decimals=False,
            width=28,
        ),
        rx.recharts.graphing_tooltip(
            content_style=_TOOLTIP_STYLE, cursor={"fill": "var(--b100)"}
        ),
        data=MetricasState.grafico_categorias,
        margin={"top": 20, "right": 8, "left": 0, "bottom": 0},
        height=240,
        width="100%",
    )


def _grafico_evolucion() -> rx.Component:
    """Barras (ingesta mensual) + línea acumulada del corpus de conocimiento."""
    return rx.recharts.composed_chart(
        rx.recharts.cartesian_grid(
            horizontal=True,
            vertical=False,
            stroke="var(--border-glass)",
            stroke_dasharray="3 3",
        ),
        rx.recharts.legend(
            icon_type="circle",
            icon_size=9,
            wrapper_style={
                "fontSize": "12px",
                "color": "var(--t500)",
                "paddingBottom": "8px",
            },
        ),
        rx.recharts.bar(
            data_key="total",
            name="Ingeridos en el mes",
            fill="var(--b600)",
            radius=[4, 4, 0, 0],
            max_bar_size=40,
        ),
        rx.recharts.line(
            rx.recharts.label_list(
                data_key="acumulado",
                position="top",
                style=_LABEL_STYLE,
                fill="var(--green)",
            ),
            data_key="acumulado",
            name="Acumulado",
            stroke="var(--green)",
            stroke_width=2.5,
            type_="monotone",
            dot={"r": 4, "fill": "var(--green)", "stroke": "#fff", "strokeWidth": 2},
        ),
        rx.recharts.x_axis(
            data_key="mes", stroke="var(--t400)", tick_line=False, axis_line=False
        ),
        rx.recharts.y_axis(
            stroke="var(--t400)",
            tick_line=False,
            axis_line=False,
            allow_decimals=False,
            width=28,
        ),
        rx.recharts.graphing_tooltip(
            content_style=_TOOLTIP_STYLE, cursor={"fill": "var(--b100)"}
        ),
        data=MetricasState.grafico_evolucion,
        margin={"top": 20, "right": 8, "left": 0, "bottom": 0},
        height=260,
        width="100%",
    )


def _seccion_grafico(
    titulo: str, datos: Any, grafico: rx.Component, vacio_msg: str
) -> rx.Component:
    """Tarjeta con título + gráfico, o un estado vacío si no hay datos aún."""
    return rx.el.div(
        rx.el.div(titulo, class_name="sgca-card-title"),
        rx.cond(datos, grafico, rx.el.div(vacio_msg, class_name="sgca-met-vacio")),
        class_name="sgca-card",
    )


def _contenido() -> rx.Component:
    return rx.el.div(
        rx.cond(
            MetricasState.error != "",
            rx.el.div(MetricasState.error, class_name="sgca-error-callout"),
        ),
        rx.el.div(
            _kpi(
                "MTTA",
                MetricasState.mtta,
                "tiempo medio hasta el triaje",
                "sgca-met-kpi-mtta",
            ),
            _kpi(
                "MTTR",
                MetricasState.mttr,
                "resolución (excluye falsos positivos)",
                "sgca-met-kpi-mttr",
            ),
            _kpi(
                "Deduplicación",
                MetricasState.dedup,
                "señales por alerta",
                "sgca-met-kpi-dedup",
            ),
            _kpi(
                "Aprobación sin edición",
                MetricasState.aprobacion,
                "planes aceptados tal cual",
                "sgca-met-kpi-aprob",
            ),
            class_name="sgca-met-kpis",
        ),
        rx.el.div(
            rx.el.div("Falsos positivos por regla", class_name="sgca-card-title"),
            rx.cond(
                MetricasState.tabla_fp,
                rx.fragment(
                    _grafico_fp(),
                    rx.el.div(
                        rx.el.div("Regla"),
                        rx.el.div("Alertas"),
                        rx.el.div("Descartadas"),
                        rx.el.div("Tasa FP"),
                        class_name="sgca-met-head",
                    ),
                    rx.el.div(
                        rx.foreach(MetricasState.tabla_fp, _fila_fp),
                        class_name="sgca-met-tabla",
                    ),
                ),
                rx.el.div(
                    "Sin alertas registradas todavía.", class_name="sgca-met-vacio"
                ),
            ),
            class_name="sgca-card",
        ),
        rx.el.div(
            _seccion_grafico(
                "Consultas por módulo",
                MetricasState.grafico_consultas,
                _grafico_consultas(),
                "Sin consultas de usuario registradas todavía.",
            ),
            _seccion_grafico(
                "Incidentes por categoría",
                MetricasState.grafico_categorias,
                _grafico_categorias(),
                "Sin incidentes registrados todavía.",
            ),
            class_name="sgca-met-fila2",
        ),
        rx.el.div(
            _seccion_grafico(
                f"Evolución del conocimiento — {MetricasState.total_conocimiento} "
                "documentos en el corpus",
                MetricasState.grafico_evolucion,
                _grafico_evolucion(),
                "Sin documentos de conocimiento ingeridos todavía.",
            ),
            class_name="sgca-met-evolucion",
        ),
        class_name="sgca-met",
    )


def metricas_page() -> rx.Component:
    """Tablero de métricas del administrador."""
    return layout("administrador", "Métricas", _contenido())
