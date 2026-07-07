"""Pantalla de chat del Usuario Final (Tareas 3.2, 3.3 y 3.4, reskin glass).

UI de burbujas sobre el ``layout`` por rol. La guarda ``requiere_rol`` se aplica
en el ``on_load`` al registrar la ruta (``sgca/sgca.py``). El estado y el
manejador asíncrono viven en ``sgca.state.chat``; aquí solo hay presentación.
Los estilos viven en ``assets/sgca.css`` (clases ``sgca-chat-*``/``sgca-bubble-*``).
"""

import reflex as rx

from sgca.components.layout import layout
from sgca.state.chat import ChatState, Cita, Mensaje

# Lleva el último mensaje a la vista tras cada actualización (auto-scroll).
_SCROLL_JS = (
    "document.getElementById('chat-ancla')"
    "?.scrollIntoView({behavior: 'smooth', block: 'end'})"
)


def _chip_cita(cita: Cita) -> rx.Component:
    """Chip con la fuente de un fragmento: '<documento> §<sección>'."""
    return rx.el.span(cita.doc_titulo, " §", cita.seccion, class_name="sgca-cite")


def _advertencia(mensaje: Mensaje) -> rx.Component:
    """Bloque de advertencia, ANTEPUESTO al texto si hay riesgo.

    Determinista: lo decide el detector de ``sgca.services.riesgos``, no el LLM.
    """
    return rx.cond(
        mensaje.advertencia,
        rx.el.div(
            rx.el.div(
                mensaje.advertencia.descripcion,  # type: ignore[union-attr]
                class_name="sgca-warn-title",
            ),
            rx.el.div(mensaje.advertencia.alternativa_segura),  # type: ignore[union-attr]
            class_name="sgca-warn",
        ),
        rx.fragment(),
    )


def _burbuja(mensaje: Mensaje) -> rx.Component:
    """Burbuja de un mensaje: usuario a la derecha, asistente a la izquierda."""
    es_usuario = mensaje.rol == "usuario"
    return rx.el.div(
        rx.el.div(
            # La advertencia va ANTES del texto de la respuesta del LLM.
            _advertencia(mensaje),
            rx.el.div(mensaje.texto, white_space="pre-wrap"),
            # Chips de cita al pie, solo si la respuesta usó el contexto.
            rx.cond(
                mensaje.citas,
                rx.el.div(
                    rx.foreach(mensaje.citas, _chip_cita),
                    class_name="sgca-cite-row",
                ),
                rx.fragment(),
            ),
            class_name=rx.cond(
                es_usuario,
                "sgca-bubble sgca-bubble-user",
                "sgca-bubble sgca-bubble-assistant",
            ),
        ),
        class_name=rx.cond(
            es_usuario,
            "sgca-bubble-row sgca-bubble-row-user",
            "sgca-bubble-row sgca-bubble-row-assistant",
        ),
        # Cada nueva burbuja, al montarse, desplaza la vista al final.
        on_mount=rx.call_script(_SCROLL_JS),
    )


def _indicador() -> rx.Component:
    """Indicador 'el asistente está escribiendo…' mientras se procesa."""
    return rx.el.div(
        rx.spinner(size="1"),
        rx.el.span("El asistente está escribiendo…"),
        class_name="sgca-typing",
        on_mount=rx.call_script(_SCROLL_JS),
    )


def _cabecera_chat() -> rx.Component:
    """Botón «Nuevo chat»: limpia la vista sin borrar la conversación anterior."""
    return rx.el.div(
        rx.el.button(
            "🆕 Nuevo chat",
            type="button",
            on_click=ChatState.nuevo_chat,
            class_name="sgca-btn-soft",
        ),
        class_name="sgca-chat-head",
    )


def _panel_chat() -> rx.Component:
    """Lista de burbujas + indicador + campo de entrada con botón Enviar."""
    return rx.el.div(
        _cabecera_chat(),
        # Historial desplazable con el ancla de auto-scroll al final.
        rx.el.div(
            rx.foreach(ChatState.mensajes, _burbuja),
            rx.cond(ChatState.procesando, _indicador(), rx.fragment()),
            rx.el.div(id="chat-ancla"),
            class_name="sgca-chat-scroll",
        ),
        # Entrada: deshabilitada mientras se procesa para no duplicar envíos.
        rx.el.div(
            rx.el.input(
                value=ChatState.entrada,
                on_change=ChatState.set_entrada,
                on_key_down=ChatState.al_presionar,
                placeholder="Escribe tu pregunta sobre ciberseguridad…",
                disabled=ChatState.procesando,
                class_name="sgca-input",
            ),
            rx.el.button(
                "Enviar",
                on_click=ChatState.enviar,
                disabled=ChatState.procesando,
                class_name="sgca-send",
            ),
            class_name="sgca-chat-input",
        ),
        class_name="sgca-chat",
    )


def usuario_page() -> rx.Component:
    """Área del usuario final con el chat; protegida por ``requiere_rol``."""
    return layout("usuario_final", "Asistente", _panel_chat())
