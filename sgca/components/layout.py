"""Layout común con barra lateral parametrizada por rol (, reskin glass).

Un único mapa ``MENU_POR_ROL`` define las entradas de menú de cada rol; la
barra lateral y las páginas protegidas se construyen a partir de él. Aquí no
hay lógica de negocio: solo presentación y el botón de cierre de sesión. Los
estilos viven en ``assets/sgca.css`` (clases ``sgca-sidebar-*``/``sgca-topbar-*``).
"""

import reflex as rx

from sgca.state.auth import AuthState

# Único mapa rol -> entradas de menú como (etiqueta, ruta). La guarda de rol es
# de coincidencia EXACTA (``ruta_redireccion_guarda``): cada rol solo puede abrir
# sus propias rutas, así que el menú de cada rol lista SOLO rutas alcanzables por
# él (un admin no ve secciones de analista ni el asistente, y viceversa). Solo se
# listan páginas que existen: "Mitigaciones" vive dentro de la Consola/detalle de
# incidente, por eso no aparece. "Base Conocimiento" es el catálogo de solo
# lectura del corpus (la ingesta sigue siendo por script).
MENU_POR_ROL: dict[str, list[tuple[str, str]]] = {
    "administrador": [
        ("Panel", "/admin"),
        ("Usuarios", "/admin/usuarios"),
        ("Métricas", "/admin/metricas"),
        ("Auditoría", "/admin/auditoria"),
    ],
    "analista": [
        ("Panel", "/analista"),
        ("Incidentes", "/analista/incidentes"),
        ("Consola", "/analista/consola"),
        ("Alertas", "/analista/alertas"),
        ("Asistente", "/analista/asistente"),
        ("Base Conocimiento", "/analista/conocimiento"),
    ],
    "usuario_final": [
        ("Chat Normativo", "/usuario"),
        ("Guía Prevención", "/usuario/guia"),
    ],
}

# Etiqueta legible del rol para la cabecera de la barra lateral.
_ETIQUETA_ROL: dict[str, str] = {
    "administrador": "Administrador",
    "analista": "Analista SOC",
    "usuario_final": "Usuario final",
}


def _enlace(etiqueta: str, ruta: str) -> rx.Component:
    """Enlace de navegación; resalta el activo comparando con la ruta actual.

    ``rx.link`` conserva la navegación SPA (no recarga la página). El estado
    activo se decide en cliente contra ``AuthState.ruta_actual``.
    """
    activo = AuthState.ruta_actual == ruta
    return rx.link(
        etiqueta,
        href=ruta,
        class_name=rx.cond(
            activo,
            "sgca-nav-link sgca-nav-link-active",
            "sgca-nav-link",
        ),
    )


def _barra_lateral(rol: str) -> rx.Component:
    """Barra lateral con el menú (enlaces) propio del ``rol`` y el cierre de sesión."""
    entradas = MENU_POR_ROL.get(rol, [])
    return rx.el.aside(
        rx.el.div(
            rx.el.div("SGCA-CIBER", class_name="sgca-sidebar-sigla"),
            rx.el.div(_ETIQUETA_ROL.get(rol, rol), class_name="sgca-sidebar-rol"),
            class_name="sgca-sidebar-head",
        ),
        rx.el.nav(
            *[_enlace(etiqueta, ruta) for etiqueta, ruta in entradas],
            class_name="sgca-nav",
        ),
        rx.el.button(
            "Cerrar sesión", on_click=AuthState.logout, class_name="sgca-logout"
        ),
        class_name="sgca-sidebar",
    )


def _topbar(titulo: str) -> rx.Component:
    """Barra superior con el título de la sección y el usuario autenticado."""
    return rx.el.header(
        rx.el.div(titulo, class_name="sgca-topbar-title"),
        rx.el.div(AuthState.username, class_name="sgca-topbar-user"),
        class_name="sgca-topbar",
    )


def layout(rol: str, titulo: str, *contenido: rx.Component) -> rx.Component:
    """Compone barra lateral + topbar + área principal con el contenido.

    El ``rol`` se resuelve al construir la página (cada página es de un rol),
    así que el menú se parametriza en Python. El título va en la topbar.
    """
    return rx.el.div(
        _barra_lateral(rol),
        rx.el.div(
            _topbar(titulo),
            rx.el.div(*contenido, class_name="sgca-content"),
            class_name="sgca-main",
        ),
        class_name="sgca-shell",
    )
