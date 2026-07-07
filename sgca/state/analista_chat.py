"""Chat técnico del analista: RAG + 7 herramientas de SOLO LECTURA (lazo ReAct).

A diferencia del chat del Usuario Final (``sgca.state.chat``, RAG directo), el
asistente del analista corre el lazo ReAct del ``Orquestador``: el agente razona
y CONSULTA las 7 herramientas de solo lectura (``search_rag`` con RBAC de
analista, ``lookup_ioc``, ``get_history``, ``query_threat_intel``,
``get_alert_context``, ``lookup_detection_rule``, ``search_audit``) y devuelve su
respuesta junto con la **traza** de lo que consultó. NUNCA ejecuta ni decide
ejecutar (Exclusión #1); las acciones de producción viven en el catálogo Opción B,
fuera de este lazo.

El manejador de envío es ASÍNCRONO (como ``ChatState``): pinta el mensaje del
usuario y hace ``yield`` antes de investigar, así el WebSocket no se congela. El
trabajo pesado (LLM + herramientas) corre en un hilo con ``asyncio.to_thread``.

Aislamiento para pruebas: la investigación vive en la función de módulo
``responder_analista``, doblable con ``mock`` sin tocar Ollama, Chroma ni la BD.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import logging
from collections.abc import AsyncGenerator
from typing import Any

import reflex as rx

from sgca.core.database import get_session
from sgca.models import MensajeChat, SesionChat
from sgca.state.auth import AuthState

log = logging.getLogger(__name__)

# Módulo de la sesión de chat de este tablero (columna CHAT_SESSIONS.module).
MODULO_ANALISTA = "analista_tecnico"
# Tope de iteraciones del lazo ReAct por pregunta (acota la carga sostenida del
# LLM que puede tirar el WebSocket; ver memoria del proyecto).
_MAX_ITERACIONES = 3
# Recorte del resultado de cada herramienta al proyectarlo a la traza de la UI.
_LIMITE_RESULTADO = 320
# Mensaje EXACTO de degradación si el agente no está disponible; la pregunta ya
# quedó persistida antes de investigar.
MENSAJE_DEGRADADO = "El agente no está disponible; tu consulta quedó guardada."


@dataclasses.dataclass
class PasoHerramienta:
    """Proyección de una llamada a herramienta de lectura para la traza de la UI."""

    nombre: str
    argumentos: str
    resultado: str


@dataclasses.dataclass
class MensajeAnalista:
    """Mensaje de la conversación; las respuestas llevan su traza de herramientas."""

    rol: str  # "usuario" | "asistente"
    texto: str
    pasos: list[PasoHerramienta] = dataclasses.field(default_factory=list)
    degradado: bool = False


def _resumen_argumentos(argumentos: dict[str, Any]) -> str:
    """Formatea los argumentos de una herramienta (JSON compacto) para mostrarlos."""
    if not argumentos:
        return ""
    return json.dumps(argumentos, ensure_ascii=False)


def _recortar(texto: str, limite: int = _LIMITE_RESULTADO) -> str:
    """Recorta un texto largo (resultado de herramienta) para la vista."""
    texto = texto.strip()
    return texto if len(texto) <= limite else texto[:limite].rstrip() + "…"


def responder_analista(pregunta: str) -> tuple[str, list[PasoHerramienta]]:
    """Investiga la ``pregunta`` con el lazo ReAct y proyecta su traza.

    Punto de aislamiento: las pruebas doblan esta función para no tocar el LLM.
    Devuelve ``(respuesta, pasos)`` donde ``pasos`` es la traza de herramientas de
    solo lectura consultadas. Lanza si el agente no está disponible (el llamador
    degrada con gracia).
    """
    from sgca.agent.orquestador import Orquestador

    investigacion = Orquestador(max_iteraciones=_MAX_ITERACIONES).investigar(pregunta)
    pasos = [
        PasoHerramienta(
            nombre=paso.nombre,
            argumentos=_resumen_argumentos(paso.argumentos),
            resultado=_recortar(paso.resultado),
        )
        for paso in investigacion.pasos
    ]
    return investigacion.respuesta, pasos


def _crear_sesion(user_id: int) -> int:
    """Crea una fila CHAT_SESSIONS (module='analista_tecnico') y devuelve su id."""
    with get_session() as db:
        sesion = SesionChat(user_id=user_id, module=MODULO_ANALISTA)
        db.add(sesion)
        db.commit()
        db.refresh(sesion)
        assert sesion.id is not None
        return sesion.id


def _guardar_mensaje(
    session_id: int, role: str, content: str, *, is_degraded: bool = False
) -> None:
    """Persiste un turno en CHAT_MESSAGES (pregunta o respuesta)."""
    with get_session() as db:
        db.add(
            MensajeChat(
                session_id=session_id,
                role=role,
                content=content,
                is_degraded=is_degraded,
            )
        )


class AnalistaChatState(rx.State):
    """Conversación del asistente técnico del analista (RAG + herramientas)."""

    mensajes: list[MensajeAnalista] = []
    procesando: bool = False
    entrada: str = ""
    session_id: int | None = None
    user_id: int | None = None

    @rx.event
    async def iniciar(self) -> None:
        """on_load: carga el ``user_id`` autenticado (sesión de chat perezosa)."""
        auth = await self.get_state(AuthState)
        self.user_id = auth.user_id

    @rx.event
    async def enviar(self) -> AsyncGenerator[None, None]:
        """Envía la consulta y responde con el agente (RAG + herramientas + traza).

        El ``yield`` intermedio pinta el mensaje del usuario y el indicador antes
        de investigar; el trabajo pesado corre en un hilo. La pregunta se persiste
        ANTES de investigar; un fallo del agente degrada a un mensaje amable.
        """
        pregunta = self.entrada.strip()
        if not pregunta:
            return

        self.mensajes.append(MensajeAnalista(rol="usuario", texto=pregunta))
        self.entrada = ""
        self.procesando = True
        yield  # OBLIGATORIO: devuelve el control a la UI antes de investigar.

        try:
            if self.session_id is None and self.user_id is not None:
                self.session_id = await asyncio.to_thread(_crear_sesion, self.user_id)
            texto, pasos, degradado = await asyncio.to_thread(
                self._responder_y_persistir, pregunta, self.session_id
            )
        except Exception:
            # Red de seguridad: ni la BD ni el agente deben romper la interfaz.
            log.exception("AnalistaChatState.enviar: fallo no controlado")
            texto, pasos, degradado = MENSAJE_DEGRADADO, [], True

        self.mensajes.append(
            MensajeAnalista(
                rol="asistente", texto=texto, pasos=pasos, degradado=degradado
            )
        )
        self.procesando = False

    def _responder_y_persistir(
        self, pregunta: str, session_id: int | None
    ) -> tuple[str, list[PasoHerramienta], bool]:
        """Persiste la pregunta, investiga (degradando si falla) y persiste la
        respuesta. Devuelve ``(texto, pasos, degradado)``.

        Síncrono: se ejecuta en un hilo desde ``enviar`` para no bloquear el bucle
        de eventos mientras el LLM y las herramientas trabajan.
        """
        if session_id is not None:
            _guardar_mensaje(session_id, "user", pregunta)

        try:
            texto, pasos = responder_analista(pregunta)
            degradado = False
        except Exception:
            log.exception("AnalistaChatState: agente no disponible; se degrada")
            texto, pasos, degradado = MENSAJE_DEGRADADO, [], True

        if session_id is not None:
            _guardar_mensaje(session_id, "assistant", texto, is_degraded=degradado)

        return texto, pasos, degradado

    @rx.event
    def nuevo_chat(self) -> None:
        """Empieza una conversación nueva; el próximo mensaje abre otra sesión.

        Solo limpia la vista (no borra nada de CHAT_SESSIONS/CHAT_MESSAGES): la
        conversación anterior queda persistida, igual que un "New chat".
        """
        self.mensajes = []
        self.entrada = ""
        self.session_id = None
        self.procesando = False

    @rx.event
    def set_entrada(self, valor: str) -> None:
        """Liga el campo de texto a ``entrada`` (setter explícito y tipado)."""
        self.entrada = valor

    @rx.event
    def al_presionar(self, tecla: str) -> Any:
        """Envía con la tecla Enter encadenando el evento ``enviar`` (UX básica)."""
        if tecla == "Enter":
            return AnalistaChatState.enviar
        return None
