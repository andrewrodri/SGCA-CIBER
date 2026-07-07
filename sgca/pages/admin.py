"""Tablero del administrador: resumen real, mismo patrón que el
Panel del analista (contadores + últimas filas), reutilizando los servicios de
solo lectura ya existentes de Usuarios y Auditoría."""

import reflex as rx

from sgca.components.layout import layout
from sgca.state.admin_panel import AdminPanelState, AuditoriaResumen, UsuarioResumen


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


def _fila_usuario(u: UsuarioResumen) -> rx.Component:
    return rx.el.div(
        rx.el.div(
            rx.el.span(u.username, class_name="sgca-panel-fila-titulo"),
            rx.el.span(u.rol, class_name="sgca-panel-fila-estado"),
            class_name="sgca-panel-fila-txt",
        ),
        rx.el.span(
            rx.cond(u.activo, "activo", "inactivo"),
            class_name=rx.cond(
                u.activo,
                "sgca-usr-badge sgca-usr-badge-activo",
                "sgca-usr-badge sgca-usr-badge-inactivo",
            ),
        ),
        class_name="sgca-panel-fila",
    )


def _fila_auditoria(e: AuditoriaResumen) -> rx.Component:
    return rx.el.div(
        rx.el.div(
            rx.el.span(e.accion, class_name="sgca-panel-fila-titulo"),
            rx.el.span(e.entidad, class_name="sgca-panel-fila-estado"),
            class_name="sgca-panel-fila-txt",
        ),
        rx.el.span(e.fecha, class_name="sgca-aud-fecha"),
        class_name="sgca-panel-fila",
    )


def _panel_usuarios() -> rx.Component:
    return rx.el.div(
        rx.el.div("Usuarios recientes", class_name="sgca-card-title"),
        rx.cond(
            AdminPanelState.ultimos_usuarios,
            rx.el.div(
                rx.foreach(AdminPanelState.ultimos_usuarios, _fila_usuario),
                class_name="sgca-panel-lista",
            ),
            rx.el.div("Sin usuarios registrados.", class_name="sgca-panel-vacio"),
        ),
        rx.link(
            "Gestionar usuarios →", href="/admin/usuarios", class_name="sgca-panel-mas"
        ),
        class_name="sgca-card sgca-panel-col",
    )


def _panel_auditoria() -> rx.Component:
    return rx.el.div(
        rx.el.div("Actividad reciente", class_name="sgca-card-title"),
        rx.cond(
            AdminPanelState.ultima_auditoria,
            rx.el.div(
                rx.foreach(AdminPanelState.ultima_auditoria, _fila_auditoria),
                class_name="sgca-panel-lista",
            ),
            rx.el.div("Sin actividad registrada.", class_name="sgca-panel-vacio"),
        ),
        rx.link(
            "Ver auditoría →", href="/admin/auditoria", class_name="sgca-panel-mas"
        ),
        class_name="sgca-card sgca-panel-col",
    )


def admin_page() -> rx.Component:
    """Panel de administración con su menú; protegido por ``requiere_rol``."""
    return layout(
        "administrador",
        "Panel de administración",
        rx.el.div(
            rx.el.div(
                _stat(
                    AdminPanelState.usuarios_activos,
                    "Usuarios activos",
                    "/admin/usuarios",
                    "sgca-panel-stat-usr",
                ),
                _stat(
                    AdminPanelState.usuarios_inactivos,
                    "Usuarios inactivos",
                    "/admin/usuarios",
                    "sgca-panel-stat-usr",
                ),
                _stat(
                    AdminPanelState.total_auditoria,
                    "Entradas de auditoría",
                    "/admin/auditoria",
                    "sgca-panel-stat-aud",
                ),
                class_name="sgca-panel-stats",
            ),
            rx.el.div(
                _panel_usuarios(),
                _panel_auditoria(),
                class_name="sgca-panel-cols",
            ),
            class_name="sgca-panel",
        ),
    )
