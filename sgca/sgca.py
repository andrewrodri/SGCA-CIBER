"""Welcome to Reflex! This file outlines the steps to create a basic app."""

import asyncio
import logging

import reflex as rx

from sgca.pages.admin import admin_page
from sgca.pages.alertas import alertas_page
from sgca.pages.analista import analista_page
from sgca.pages.analista_chat import analista_chat_page
from sgca.pages.auditoria import auditoria_page
from sgca.pages.conocimiento import conocimiento_page
from sgca.pages.consola import consola_page
from sgca.pages.guia import guia_page
from sgca.pages.incidentes import incidentes_detalle_page, incidentes_lista_page
from sgca.pages.login import login_page
from sgca.pages.metricas import metricas_page
from sgca.pages.usuario import usuario_page
from sgca.pages.usuarios import usuarios_page
from sgca.state.admin_panel import AdminPanelState
from sgca.state.alertas import AlertasState
from sgca.state.analista_chat import AnalistaChatState
from sgca.state.auditoria import AuditoriaState
from sgca.state.auth import AuthState
from sgca.state.chat import ChatState
from sgca.state.conocimiento import ConocimientoState
from sgca.state.consola import ConsolaState
from sgca.state.incidentes import IncidentesState
from sgca.state.metricas import MetricasState
from sgca.state.panel import PanelState
from sgca.state.usuarios import UsuariosState


class State(rx.State):
    """The app state."""


def index() -> rx.Component:
    """Raíz de la app: no hay landing pública, se redirige al login.

    El componente es mínimo (solo visible el instante previo al redirect, que lo
    dispara ``on_load``). El destino ``/login`` deriva luego al tablero del rol.
    """
    return rx.center(
        rx.text("Redirigiendo al inicio de sesión…"),
        min_height="100vh",
    )


# Hoja de estilos del reskin y fuentes inyectadas como <link> reales en el
# <head> (head_components), no vía Config.stylesheets: Tailwind v4 descartaba el
# @import y el CSS no se aplicaba. `/sgca.css` se sirve desde assets/.
app = rx.App(
    head_components=[
        rx.el.link(
            rel="stylesheet",
            href=(
                "https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans"
                ":wght@300;400;500;600;700;800&family=JetBrains+Mono"
                ":wght@300;400;500;600&display=swap"
            ),
        ),
        rx.el.link(rel="stylesheet", href="/sgca.css"),
    ],
)


@app.register_lifespan_task  # type: ignore[misc]
async def _precalentar_modelos() -> None:
    """Calienta los modelos de Ollama (7B + embeddings) UNA vez, al arrancar.

    Causa raíz de los cuelgues de "Generar Flujo"/"Investigar" y del "Guardando…"
    de la Base de Conocimiento: el *cold-load* del modelo (7B para el agente,
    bge-m3 para los embeddings) satura la máquina y tira el WebSocket de Reflex
    justo dentro de la acción; la tarea de fondo termina y persiste, pero la
    mutación que apaga el spinner ya no llega al cliente (memoria del proyecto
    ``ollama-cold-load-websocket-drop``). El precalentado por ``on_load`` de cada
    página NO cubre "Investigar" desde una alerta (redirige a la Consola y lanza
    el agente a la vez, compitiendo con el propio precalentado). Calentar ambos
    modelos al arrancar el backend saca ese cold-load fuera de todo clic del
    analista.

    Se registra como tarea de *lifespan* (no como hilo al importar) para correr
    SOLO cuando el backend sirve de verdad —nunca en la compilación del front ni
    en las pruebas— y como corrutina para que Reflex la programe concurrente al
    arranque (``asyncio.to_thread``): no bloquea el servidor mientras carga el
    modelo. Best-effort: si Ollama no está, se degrada sin romper el arranque.
    """
    from sgca.state.conocimiento import _precalentar_embed
    from sgca.state.consola import _precalentar_llm

    for calentar in (_precalentar_llm, _precalentar_embed):
        try:
            await asyncio.to_thread(calentar)
        except Exception:
            logging.getLogger(__name__).debug(
                "arranque: precalentado de modelo omitido", exc_info=True
            )


# La raíz redirige al login en ``on_load`` (la app no expone página de bienvenida).
app.add_page(index, route="/", on_load=rx.redirect("/login"))
app.add_page(login_page, route="/login")
# Tableros por rol: cada uno aplica la guarda de la  en su on_load.
# Llamar a un event handler con argumentos devuelve un EventSpec en tiempo de
# ejecución (forma idiomática de parametrizar on_load); mypy no modela ese
# __call__, de ahí el type: ignore puntual.
app.add_page(
    admin_page,
    route="/admin",
    on_load=[
        AuthState.requiere_rol("administrador"),  # type: ignore[operator]
        AdminPanelState.cargar,
    ],
)
# Tablero de métricas: guarda de rol admin + cálculo del resumen.
app.add_page(
    metricas_page,
    route="/admin/metricas",
    on_load=[
        AuthState.requiere_rol("administrador"),  # type: ignore[operator]
        MetricasState.cargar,
    ],
)
# Gestión de usuarios: guarda de rol admin + carga de la tabla.
app.add_page(
    usuarios_page,
    route="/admin/usuarios",
    on_load=[
        AuthState.requiere_rol("administrador"),  # type: ignore[operator]
        UsuariosState.cargar,
    ],
)
# Consulta de auditoría: guarda de rol admin + carga solo lectura.
app.add_page(
    auditoria_page,
    route="/admin/auditoria",
    on_load=[
        AuthState.requiere_rol("administrador"),  # type: ignore[operator]
        AuditoriaState.cargar,
    ],
)
app.add_page(
    analista_page,
    route="/analista",
    on_load=[
        AuthState.requiere_rol("analista"),  # type: ignore[operator]
        PanelState.cargar,
    ],
)
# Incidentes del analista: guarda por rol + carga de datos en on_load.
app.add_page(
    incidentes_lista_page,
    route="/analista/incidentes",
    on_load=[
        AuthState.requiere_rol("analista"),  # type: ignore[operator]
        IncidentesState.cargar_lista,
    ],
)
app.add_page(
    incidentes_detalle_page,
    route="/analista/incidentes/detalle",
    on_load=[
        AuthState.requiere_rol("analista"),  # type: ignore[operator]
        IncidentesState.cargar_detalle,
    ],
)
# Consola del Analista: pegar caso -> triaje + plan sugerido.
# on_load recarga los pasos desde la base (tolerante a reconexión, ).
app.add_page(
    consola_page,
    route="/analista/consola",
    on_load=[
        AuthState.requiere_rol("analista"),  # type: ignore[operator]
        ConsolaState.cargar,
        ConsolaState.precalentar,
    ],
)
# Alertas en vivo: feed del Vigilante con poller de fondo.
app.add_page(
    alertas_page,
    route="/analista/alertas",
    on_load=[
        AuthState.requiere_rol("analista"),  # type: ignore[operator]
        AlertasState.iniciar,
    ],
)
# Asistente Técnico del analista (Chat RAG + 7 herramientas de solo lectura):
# guarda por rol + carga del user_id para la persistencia de la sesión de chat.
app.add_page(
    analista_chat_page,
    route="/analista/asistente",
    on_load=[
        AuthState.requiere_rol("analista"),  # type: ignore[operator]
        AnalistaChatState.iniciar,
    ],
)
# Base de Conocimiento del analista: catálogo de solo lectura del corpus RAG.
app.add_page(
    conocimiento_page,
    route="/analista/conocimiento",
    on_load=[
        AuthState.requiere_rol("analista"),  # type: ignore[operator]
        ConocimientoState.cargar,
        ConocimientoState.precalentar,
    ],
)
app.add_page(
    usuario_page,
    route="/usuario",
    # Guarda por rol + carga del user_id para la persistencia del
    # chat. El on_load admite una lista de eventos.
    on_load=[
        AuthState.requiere_rol("usuario_final"),  # type: ignore[operator]
        ChatState.iniciar,
    ],
)
# Guía de Prevención (página estática de concienciación): misma guarda de rol.
app.add_page(
    guia_page,
    route="/usuario/guia",
    on_load=AuthState.requiere_rol("usuario_final"),  # type: ignore[operator]
)
