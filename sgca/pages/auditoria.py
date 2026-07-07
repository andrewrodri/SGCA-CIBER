"""Página de consulta de auditoría del administrador.

Ruta ``/admin/auditoria`` (guarda de rol + ``AuditoriaState.cargar`` en on_load,
registrados en ``sgca.sgca``). Tabla paginada con filtros (actor, acción,
entidad, rango de fechas) y detalle expandible del ``detail_json``. Es
ESTRICTAMENTE de solo lectura: no hay ningún control de edición ni de borrado.
"""

import reflex as rx

from sgca.components.layout import layout
from sgca.state.auditoria import AuditoriaState, AuditoriaVista


def _filtros() -> rx.Component:
    return rx.el.form(
        rx.el.div(
            rx.el.select(
                rx.el.option("(actor)", value=""),
                rx.foreach(AuditoriaState.actores, lambda a: rx.el.option(a, value=a)),
                name="actor",
                default_value=AuditoriaState.f_actor,
                class_name="sgca-input sgca-select",
            ),
            rx.el.select(
                rx.el.option("(acción)", value=""),
                rx.foreach(AuditoriaState.acciones, lambda a: rx.el.option(a, value=a)),
                name="accion",
                default_value=AuditoriaState.f_accion,
                class_name="sgca-input sgca-select",
            ),
            rx.el.select(
                rx.el.option("(entidad)", value=""),
                rx.foreach(
                    AuditoriaState.entidades, lambda e: rx.el.option(e, value=e)
                ),
                name="entidad",
                default_value=AuditoriaState.f_entidad,
                class_name="sgca-input sgca-select",
            ),
            rx.el.input(
                type="date",
                name="desde",
                default_value=AuditoriaState.f_desde,
                class_name="sgca-input",
            ),
            rx.el.input(
                type="date",
                name="hasta",
                default_value=AuditoriaState.f_hasta,
                class_name="sgca-input",
            ),
            rx.el.button("Filtrar", type="submit", class_name="sgca-btn-mini"),
            rx.el.button(
                "Limpiar",
                type="button",
                on_click=AuditoriaState.limpiar,
                class_name="sgca-btn-soft",
            ),
            class_name="sgca-aud-filtros",
        ),
        on_submit=AuditoriaState.filtrar,
        reset_on_submit=False,
    )


def _detalle(fila: AuditoriaVista) -> rx.Component:
    return rx.cond(
        AuditoriaState.expandido == fila.id,
        rx.el.div(
            rx.el.div(f"IP: {fila.ip}", class_name="sgca-aud-detalle-ip"),
            rx.cond(
                fila.detalle != "",
                rx.el.pre(fila.detalle, class_name="sgca-aud-detalle-json"),
                rx.el.div("(sin detalle)", class_name="sgca-aud-detalle-ip"),
            ),
            class_name="sgca-aud-detalle",
        ),
    )


def _fila(fila: AuditoriaVista) -> rx.Component:
    return rx.fragment(
        rx.el.div(
            rx.el.div(fila.fecha, class_name="sgca-aud-fecha"),
            rx.el.div(fila.actor),
            rx.el.div(fila.accion, class_name="sgca-aud-accion"),
            rx.el.div(fila.entidad),
            rx.el.div(fila.entidad_id),
            rx.el.button(
                "Detalle",
                on_click=AuditoriaState.alternar(fila.id),  # type: ignore[operator]
                class_name="sgca-btn-soft",
            ),
            class_name="sgca-aud-row",
        ),
        _detalle(fila),
    )


def _tabla() -> rx.Component:
    return rx.el.div(
        rx.el.div(
            rx.el.div("Fecha (UTC)"),
            rx.el.div("Actor"),
            rx.el.div("Acción"),
            rx.el.div("Entidad"),
            rx.el.div("ID"),
            rx.el.div(""),
            class_name="sgca-aud-head",
        ),
        rx.cond(
            AuditoriaState.filas,
            rx.el.div(
                rx.foreach(AuditoriaState.filas, _fila),
                class_name="sgca-aud-tabla",
            ),
            rx.el.div(
                "Sin entradas de auditoría con estos filtros.",
                class_name="sgca-aud-vacio",
            ),
        ),
    )


def _paginacion() -> rx.Component:
    return rx.el.div(
        rx.el.button(
            "Anterior",
            on_click=AuditoriaState.anterior,
            disabled=AuditoriaState.pagina == 0,
            class_name="sgca-btn-soft",
        ),
        rx.el.span(AuditoriaState.etiqueta_pagina, class_name="sgca-aud-pagina-txt"),
        rx.el.button(
            "Siguiente",
            on_click=AuditoriaState.siguiente,
            disabled=~AuditoriaState.hay_siguiente,
            class_name="sgca-btn-soft",
        ),
        rx.el.span(f"{AuditoriaState.total} entradas", class_name="sgca-aud-total"),
        class_name="sgca-aud-paginacion",
    )


def _contenido() -> rx.Component:
    return rx.el.div(
        rx.cond(
            AuditoriaState.error != "",
            rx.el.div(AuditoriaState.error, class_name="sgca-error-callout"),
        ),
        rx.el.div("Registro de auditoría (solo lectura).", class_name="sgca-aud-nota"),
        rx.el.div(
            _filtros(),
            _tabla(),
            _paginacion(),
            class_name="sgca-card",
        ),
        class_name="sgca-aud",
    )


def auditoria_page() -> rx.Component:
    """Consulta de auditoría del administrador."""
    return layout("administrador", "Auditoría", _contenido())
