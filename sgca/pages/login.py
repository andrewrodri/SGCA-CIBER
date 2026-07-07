"""Página de inicio de sesión (, reskin glass).

Formulario de usuario/contraseña enlazado a ``AuthState.login``. Muestra un
único mensaje de error genérico (sin distinguir la causa del fallo). El rol NO
se elige aquí: lo determina la cuenta autenticada. Los estilos viven en
``assets/sgca.css`` (clases ``sgca-login-*``), inyectado como <link> en el
<head> desde ``sgca/sgca.py`` (head_components).
"""

import reflex as rx

from sgca.state.auth import AuthState

# Etiquetas de identidad del sistema (honestas al contrato: offline-first,
# Ollama local, RAG con cita, agente de solo lectura).
_TAGS = ("100% Offline", "Ollama local", "RAG con cita", "Agente de solo lectura")


def _panel_marca() -> rx.Component:
    """Columna izquierda: sigla, subtítulo y etiquetas del sistema."""
    return rx.el.div(
        rx.el.div("SGCA-CIBER", class_name="sgca-login-sigla"),
        rx.el.div(
            "Sistema Inteligente de Gestión del Conocimiento",
            rx.el.br(),
            "para la Automatización de Flujos de Trabajo",
            rx.el.br(),
            "en Respuesta a Ciberataques",
            class_name="sgca-login-subtitle",
        ),
        rx.el.div(
            *[rx.el.span(t, class_name="sgca-login-tag") for t in _TAGS],
            class_name="sgca-login-tags",
        ),
        class_name="sgca-login-left",
    )


def _panel_formulario() -> rx.Component:
    """Columna derecha: formulario de credenciales enlazado a ``AuthState``."""
    return rx.el.div(
        rx.el.div("Inicio de sesión", class_name="sgca-login-heading"),
        rx.el.div("Ingresa tus credenciales corporativas", class_name="sgca-login-sub"),
        rx.form(
            rx.el.div(
                rx.el.label("Usuario", class_name="sgca-field-label"),
                rx.el.input(
                    name="username",
                    placeholder="usuario",
                    required=True,
                    auto_complete="username",
                    class_name="sgca-input",
                ),
                class_name="sgca-field-group",
            ),
            rx.el.div(
                rx.el.label("Contraseña", class_name="sgca-field-label"),
                rx.el.input(
                    name="password",
                    type="password",
                    placeholder="••••••••••••",
                    required=True,
                    auto_complete="current-password",
                    class_name="sgca-input",
                ),
                class_name="sgca-field-group",
            ),
            rx.el.button(
                "Acceder al sistema", type="submit", class_name="sgca-login-btn"
            ),
            rx.cond(
                AuthState.error != "",
                rx.el.div(AuthState.error, class_name="sgca-login-error"),
            ),
            on_submit=AuthState.login,
            reset_on_submit=True,
            class_name="sgca-login-form",
        ),
        class_name="sgca-login-right",
    )


def login_page() -> rx.Component:
    """Inicio de sesión con el reskin glass de dos columnas."""
    return rx.el.div(
        _panel_marca(),
        _panel_formulario(),
        class_name="sgca-login",
    )
