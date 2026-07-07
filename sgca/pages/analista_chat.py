"""Asistente técnico del analista (Chat RAG + herramientas de solo lectura).

UI de burbujas sobre el ``layout`` por rol (reutiliza las clases ``sgca-chat-*``
del chat del Usuario Final). Cada respuesta del agente muestra, plegada, la
**traza** de herramientas de SOLO LECTURA que consultó para responder — la prueba
visible de que el agente investiga pero nunca ejecuta (Exclusión #1). El estado y
el manejador asíncrono viven en ``sgca.state.analista_chat``; aquí solo hay
presentación.
"""

import reflex as rx

from sgca.components.layout import layout
from sgca.state.analista_chat import (
    AnalistaChatState,
    MensajeAnalista,
    PasoHerramienta,
)

# Lleva el último mensaje a la vista tras cada actualización (auto-scroll).
_SCROLL_JS = (
    "document.getElementById('chat-analista-ancla')"
    "?.scrollIntoView({behavior: 'smooth', block: 'end'})"
)

# Preguntas de ejemplo (chips): cada una es resoluble con las 7 herramientas de
# solo lectura del agente (search_rag, lookup_ioc, get_history, query_threat_intel,
# get_alert_context, lookup_detection_rule, search_audit). Solo se muestran antes
# del primer mensaje, a modo de guía inicial.
_SUGERENCIAS: list[str] = [
    "¿Cuál es el procedimiento para contener un ransomware?",
    "¿Qué técnica MITRE ATT&CK corresponde a una inyección SQL?",
    "¿Qué dice la ISO 27035 sobre gestión de incidentes?",
    "Revisa el historial de incidentes recientes",
]


def _fila_traza(paso: PasoHerramienta) -> rx.Component:
    """Una llamada a herramienta consultada por el agente (nombre, args, resultado)."""
    return rx.el.div(
        rx.el.div(
            rx.el.span(paso.nombre, class_name="sgca-traza-tool"),
            rx.cond(
                paso.argumentos != "",
                rx.el.span(paso.argumentos, class_name="sgca-traza-args"),
            ),
            class_name="sgca-traza-head",
        ),
        rx.el.div(paso.resultado, class_name="sgca-traza-res"),
        class_name="sgca-traza-item",
    )


def _traza(mensaje: MensajeAnalista) -> rx.Component:
    """Traza plegable con las herramientas de solo lectura usadas por la respuesta."""
    return rx.cond(
        mensaje.pasos,
        rx.el.details(
            rx.el.summary(
                "🔍 ",
                mensaje.pasos.length().to_string(),  # type: ignore[attr-defined]
                " consulta(s) de solo lectura",
                class_name="sgca-traza-summary",
            ),
            rx.el.div(
                rx.foreach(mensaje.pasos, _fila_traza),
                class_name="sgca-traza-list",
            ),
            class_name="sgca-traza-details",
        ),
    )


def _burbuja(mensaje: MensajeAnalista) -> rx.Component:
    """Burbuja de un mensaje: usuario a la derecha, asistente a la izquierda."""
    es_usuario = mensaje.rol == "usuario"
    return rx.el.div(
        rx.el.div(
            rx.el.div(mensaje.texto, white_space="pre-wrap"),
            _traza(mensaje),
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
        on_mount=rx.call_script(_SCROLL_JS),
    )


def _indicador() -> rx.Component:
    """Indicador 'el agente está investigando…' mientras se procesa."""
    return rx.el.div(
        rx.spinner(size="1"),
        rx.el.span("El agente está investigando (consultando herramientas)…"),
        class_name="sgca-typing",
        on_mount=rx.call_script(_SCROLL_JS),
    )


def _aviso() -> rx.Component:
    """Nota fija: el agente consulta pero no ejecuta (contrato)."""
    return rx.el.div(
        rx.el.b("Asistente del analista · "),
        "el agente razona y CONSULTA 7 herramientas de solo lectura (RAG con "
        "alcance analista, IoCs, historial, intel, alertas, reglas y auditoría). "
        "No ejecuta ni decide ejecutar: las acciones viven en la Consola (Opción B).",
        class_name="sgca-contrato",
    )


def _chip_sugerencia(texto: str) -> rx.Component:
    """Chip de pregunta de ejemplo: rellena la entrada y envía en un solo clic."""
    return rx.el.button(
        texto,
        type="button",
        on_click=[AnalistaChatState.set_entrada(texto), AnalistaChatState.enviar],  # type: ignore[operator]
        disabled=AnalistaChatState.procesando,
        class_name="sgca-sugerencia-chip",
    )


def _sugerencias() -> rx.Component:
    """Fila de preguntas de ejemplo; solo antes del primer mensaje de la sesión."""
    return rx.cond(
        AnalistaChatState.mensajes.length() == 0,  # type: ignore[attr-defined]
        rx.el.div(
            *[_chip_sugerencia(texto) for texto in _SUGERENCIAS],
            class_name="sgca-sugerencias",
        ),
    )


def _cabecera_chat() -> rx.Component:
    """Botón «Nuevo chat»: limpia la vista sin borrar la conversación anterior."""
    return rx.el.div(
        rx.el.button(
            "🆕 Nuevo chat",
            type="button",
            on_click=AnalistaChatState.nuevo_chat,
            class_name="sgca-btn-soft",
        ),
        class_name="sgca-chat-head",
    )


def _panel_chat() -> rx.Component:
    """Lista de burbujas + indicador + campo de entrada con botón Enviar."""
    return rx.el.div(
        _cabecera_chat(),
        _aviso(),
        rx.el.div(
            rx.foreach(AnalistaChatState.mensajes, _burbuja),
            rx.cond(AnalistaChatState.procesando, _indicador(), rx.fragment()),
            rx.el.div(id="chat-analista-ancla"),
            class_name="sgca-chat-scroll",
        ),
        rx.el.div(
            rx.el.input(
                value=AnalistaChatState.entrada,
                on_change=AnalistaChatState.set_entrada,
                on_key_down=AnalistaChatState.al_presionar,
                placeholder="Consulta técnica: IoCs, historial de incidentes, reglas…",
                disabled=AnalistaChatState.procesando,
                class_name="sgca-input",
            ),
            rx.el.button(
                "Enviar",
                on_click=AnalistaChatState.enviar,
                disabled=AnalistaChatState.procesando,
                class_name="sgca-send",
            ),
            class_name="sgca-chat-input",
        ),
        _sugerencias(),
        class_name="sgca-chat",
    )


def analista_chat_page() -> rx.Component:
    """Asistente técnico del analista; protegido por ``requiere_rol``."""
    return layout("analista", "Asistente Técnico · Chat RAG", _panel_chat())
