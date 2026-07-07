"""Página de gestión de usuarios del administrador.

Ruta ``/admin/usuarios`` (guarda de rol + ``UsuariosState.cargar`` en on_load,
registrados en ``sgca.sgca``). Formulario de alta + tabla de usuarios con las
acciones por fila (activar/desactivar, cambiar rol, restablecer contraseña). Las
cuentas de sistema se muestran (transparencia) con las acciones deshabilitadas;
la barrera REAL vive en el servicio, no en esta interfaz.
"""

import reflex as rx

from sgca.components.layout import layout
from sgca.state.usuarios import UsuariosState, UsuarioVista


def _form_alta() -> rx.Component:
    return rx.el.form(
        rx.el.div(
            rx.el.input(
                name="username",
                placeholder="usuario",
                required=True,
                class_name="sgca-input",
            ),
            rx.el.input(
                name="email",
                placeholder="correo",
                required=True,
                class_name="sgca-input",
            ),
            rx.el.select(
                rx.foreach(UsuariosState.roles, lambda r: rx.el.option(r, value=r)),
                name="rol",
                class_name="sgca-input sgca-select",
            ),
            rx.el.input(
                name="password",
                type="password",
                placeholder="contraseña",
                required=True,
                class_name="sgca-input",
            ),
            rx.el.button("Crear", type="submit", class_name="sgca-btn-primary"),
            class_name="sgca-usr-form-fila",
        ),
        on_submit=UsuariosState.crear,
        reset_on_submit=True,
    )


def _form_rol(fila: UsuarioVista) -> rx.Component:
    return rx.el.form(
        rx.el.div(
            rx.el.select(
                rx.foreach(UsuariosState.roles, lambda r: rx.el.option(r, value=r)),
                name="rol",
                default_value=fila.rol,
                class_name="sgca-input sgca-select sgca-input-sm",
            ),
            rx.el.input(
                type="hidden",
                name="usuario_id",
                default_value=fila.id.to_string(),  # type: ignore[attr-defined]
            ),
            rx.el.button("Rol", type="submit", class_name="sgca-btn-mini"),
            class_name="sgca-usr-acciones-fila",
        ),
        on_submit=UsuariosState.cambiar_rol_submit,
        reset_on_submit=False,
    )


def _form_reset(fila: UsuarioVista) -> rx.Component:
    return rx.el.form(
        rx.el.div(
            rx.el.input(
                name="password",
                type="password",
                placeholder="nueva clave",
                class_name="sgca-input sgca-input-sm",
            ),
            rx.el.input(
                type="hidden",
                name="usuario_id",
                default_value=fila.id.to_string(),  # type: ignore[attr-defined]
            ),
            rx.el.button("Reset", type="submit", class_name="sgca-btn-soft"),
            class_name="sgca-usr-acciones-fila",
        ),
        on_submit=UsuariosState.reset_submit,
        reset_on_submit=True,
    )


def _eliminar(fila: UsuarioVista) -> rx.Component:
    """Borrar usuario, en dos pasos: "Eliminar" arma, "Sí, eliminar" confirma."""
    return rx.cond(
        UsuariosState.confirmar_eliminar_id == fila.id,
        rx.el.div(
            rx.el.span("¿Eliminar?", class_name="sgca-usr-confirmar-txt"),
            rx.el.button(
                "Sí, eliminar",
                on_click=UsuariosState.eliminar(fila.id),  # type: ignore[operator]
                class_name="sgca-btn-danger sgca-btn-mini",
            ),
            rx.el.button(
                "Cancelar",
                on_click=UsuariosState.cancelar_eliminar,
                class_name="sgca-btn-soft sgca-btn-mini",
            ),
            class_name="sgca-usr-confirmar",
        ),
        rx.el.button(
            "Eliminar",
            on_click=UsuariosState.armar_eliminar(fila.id),  # type: ignore[operator]
            class_name="sgca-btn-danger sgca-btn-mini",
        ),
    )


def _acciones(fila: UsuarioVista) -> rx.Component:
    return rx.el.div(
        rx.cond(
            fila.activo,
            rx.el.button(
                "Desactivar",
                on_click=UsuariosState.desactivar(fila.id),  # type: ignore[operator]
                class_name="sgca-btn-danger",
            ),
            rx.el.button(
                "Reactivar",
                on_click=UsuariosState.reactivar(fila.id),  # type: ignore[operator]
                class_name="sgca-btn-aprobar",
            ),
        ),
        _form_rol(fila),
        _form_reset(fila),
        _eliminar(fila),
        class_name="sgca-usr-acciones",
    )


def _fila(fila: UsuarioVista) -> rx.Component:
    return rx.el.div(
        rx.el.div(fila.username, class_name="sgca-usr-user"),
        rx.el.div(fila.email, class_name="sgca-usr-correo"),
        rx.el.div(fila.rol, class_name="sgca-usr-rol"),
        rx.el.span(
            rx.cond(fila.activo, "activo", "inactivo"),
            class_name=rx.cond(
                fila.activo,
                "sgca-usr-badge sgca-usr-badge-activo",
                "sgca-usr-badge sgca-usr-badge-inactivo",
            ),
        ),
        rx.cond(
            fila.sistema,
            rx.el.span(
                "sistema (inmutable)",
                class_name="sgca-usr-badge sgca-usr-badge-sistema",
            ),
            _acciones(fila),
        ),
        class_name="sgca-usr-row",
    )


def _contenido() -> rx.Component:
    return rx.el.div(
        rx.cond(
            UsuariosState.error != "",
            rx.el.div(UsuariosState.error, class_name="sgca-error-callout"),
        ),
        rx.cond(
            UsuariosState.aviso != "",
            rx.el.div(UsuariosState.aviso, class_name="sgca-aviso-callout"),
        ),
        rx.el.div(
            rx.el.div("Alta de usuario", class_name="sgca-card-title"),
            _form_alta(),
            class_name="sgca-card",
        ),
        rx.el.div(
            rx.el.div("Usuarios", class_name="sgca-card-title"),
            rx.el.div(
                rx.el.div("Usuario"),
                rx.el.div("Correo"),
                rx.el.div("Rol"),
                rx.el.div("Estado"),
                rx.el.div("Acciones"),
                class_name="sgca-usr-head",
            ),
            rx.el.div(
                rx.foreach(UsuariosState.usuarios, _fila),
                class_name="sgca-usr-tabla",
            ),
            class_name="sgca-card",
        ),
        class_name="sgca-usr",
    )


def usuarios_page() -> rx.Component:
    """Gestión de usuarios del administrador."""
    return layout("administrador", "Usuarios", _contenido())
