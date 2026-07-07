"""Estado del chat del Usuario Final.

Conversación con burbujas y respuesta REAL por RAG. El manejador de envío es
ASÍNCRONO a propósito: tras pintar el mensaje del usuario y activar el
indicador hace ``yield``, devolviendo el control a la interfaz ANTES de generar.
Así la pantalla nunca se congela y el usuario no reenvía (ni duplica).

Flujo de generación, en orden estricto:
  A. Recuperación con RBAC fijo de Usuario Final (filtro ``role_scope`` en
     ChromaDB, lo hace el recuperador) recortada al presupuesto de contexto.
  B. Bloque de contexto etiquetado por fuente (las citas se guardan aparte,
     como objetos, NUNCA se piden al LLM en texto libre).
  C. Prompt = sistema + <contexto> + historial PRESUPUESTADO + turno actual.
  D. Generación vía ``cliente_llm`` (fuerza ``num_ctx`` en cada llamada).
  E. Corpus vacío: respuesta honesta exacta, SIN llamar al LLM.

Aislamiento para pruebas: la recuperación y la generación viven en funciones de
módulo (``recuperar_fragmentos`` / ``generar_respuesta``) para poder doblarlas
con ``mock`` sin tocar ChromaDB ni Ollama.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import logging
from collections.abc import AsyncGenerator
from functools import lru_cache
from pathlib import Path
from typing import Any

import reflex as rx

from sgca.agent.cliente_llm import ClienteLLM
from sgca.core.config import config
from sgca.core.database import get_session
from sgca.models import MensajeChat, SesionChat
from sgca.rag.presupuesto import PresupuestoContexto
from sgca.rag.recuperador import recuperar
from sgca.rag.store import AlmacenChroma, AlmacenVectorial
from sgca.rag.troceado import contar_tokens
from sgca.services.riesgos import evaluar_riesgo
from sgca.state.auth import AuthState

log = logging.getLogger(__name__)

# --- Parámetros del chat del Usuario Final ---
ROL_USUARIO = "usuario_final"  # RBAC fijo: este chat es público.
K_FRAGMENTOS = 5
# Cotas (en tokens) que el presupuesto reserva fuera de los fragmentos.
RESERVA_HISTORIAL = 1024
RESERVA_RESPUESTA = 1024
# Frase EXACTA de la Regla C de chatbot_educativo.md (anti-alucinación).
FRASE_SIN_INFO = "No encuentro esta información en la documentación cargada."
# Mensaje EXACTO de degradación si el recuperador/LLM falla. El
# mensaje del usuario ya quedó persistido antes de generar.
MENSAJE_DEGRADADO = "El asistente de IA no está disponible; tu mensaje quedó guardado."
# Módulo de la sesión de chat de este tablero.
MODULO_EDUCATIVO = "educativo"

# Ruta de la instrucción de sistema, versionada como Markdown.
_RUTA_SISTEMA = (
    Path(__file__).resolve().parents[1] / "agent" / "prompts" / "chatbot_educativo.md"
)


@dataclasses.dataclass
class Cita:
    """Cita de un fragmento para el render (chip al pie de la respuesta)."""

    doc_titulo: str
    seccion: str


@dataclasses.dataclass
class Advertencia:
    """Advertencia determinista antepuesta a una respuesta riesgosa."""

    descripcion: str
    alternativa_segura: str


@dataclasses.dataclass
class Mensaje:
    """Mensaje de la conversación; las citas solo las llevan las respuestas."""

    rol: str  # "usuario" | "asistente"
    texto: str
    citas: list[Cita] = dataclasses.field(default_factory=list)
    advertencia: Advertencia | None = None


@lru_cache(maxsize=1)
def _cargar_sistema() -> str:
    """Lee la instrucción de sistema una sola vez (texto plano, cacheado)."""
    return _RUTA_SISTEMA.read_text(encoding="utf-8")


@lru_cache(maxsize=1)
def _almacen() -> AlmacenVectorial:
    """Almacén vectorial del proceso (perezoso: no se abre hasta la 1.ª consulta)."""
    return AlmacenChroma()


@lru_cache(maxsize=1)
def _cliente() -> ClienteLLM:
    """Cliente LLM del proceso (perezoso)."""
    return ClienteLLM()


def recuperar_fragmentos(
    mensaje: str, presupuesto: PresupuestoContexto
) -> list[dict[str, Any]]:
    """Recupera con RBAC de Usuario Final, abriendo almacén y sesión de BD.

    Punto de aislamiento: las pruebas doblan esta función para no tocar ChromaDB.
    El filtro ``role_scope`` lo aplica el recuperador dentro de la base vectorial.
    """
    with get_session() as db:
        return recuperar(
            mensaje,
            ROL_USUARIO,
            K_FRAGMENTOS,
            _almacen(),
            db,
            presupuesto=presupuesto,
        )


def generar_respuesta(prompt: str) -> str:
    """Genera con el LLM local. Punto de aislamiento para las pruebas.

    ``ClienteLLM.generar`` fuerza ``options={"num_ctx": ...}`` en cada llamada.
    """
    return _cliente().generar(prompt)


def crear_sesion_chat(user_id: int) -> int:
    """Crea una fila en CHAT_SESSIONS (module='educativo') y devuelve su id."""
    with get_session() as db:
        sesion = SesionChat(user_id=user_id, module=MODULO_EDUCATIVO)
        db.add(sesion)
        db.commit()
        db.refresh(sesion)
        assert sesion.id is not None
        return sesion.id


def guardar_mensaje_chat(
    session_id: int,
    role: str,
    content: str,
    *,
    retrieved_context_ids: str | None = None,
    is_degraded: bool = False,
) -> None:
    """Persiste un turno en CHAT_MESSAGES (pregunta o respuesta)."""
    with get_session() as db:
        db.add(
            MensajeChat(
                session_id=session_id,
                role=role,
                content=content,
                retrieved_context_ids=retrieved_context_ids,
                is_degraded=is_degraded,
            )
        )


def _serializar_citas(citas: list[Cita]) -> str | None:
    """Serializa las citas a JSON para ``retrieved_context_ids`` (None si vacío)."""
    if not citas:
        return None
    return json.dumps(
        [{"doc_titulo": c.doc_titulo, "seccion": c.seccion} for c in citas],
        ensure_ascii=False,
    )


def _advertencia_de(mensaje: str) -> Advertencia | None:
    """Evalúa el riesgo del mensaje y lo tipa como ``Advertencia`` (o ``None``).

    Aísla el servicio determinista (que devuelve un dict) del modelo de estado.
    """
    riesgo = evaluar_riesgo(mensaje)
    if riesgo is None:
        return None
    return Advertencia(
        descripcion=riesgo["descripcion"],
        alternativa_segura=riesgo["alternativa_segura"],
    )


def _etiqueta(titulo: str, seccion: str) -> str:
    """Etiqueta de procedencia de un fragmento (formato de cita del Maestro)."""
    return f"[Fuente: {titulo}, §{seccion}]"


def _componer_prompt(
    sistema: str,
    contexto_str: str,
    mensajes_previos: list[Mensaje],
    mensaje_actual: str,
    presupuesto: PresupuestoContexto,
    reserva_sistema: int,
) -> str:
    """Arma el prompt final con historial PRESUPUESTADO (nunca el completo).

    La ventana de historial es la que queda tras restar sistema + contexto +
    reserva de respuesta de ``num_ctx``; se toman los ÚLTIMOS mensajes que
    quepan (más recientes primero), preservando su orden cronológico.
    """
    ventana = (
        config.llm_num_ctx
        - RESERVA_RESPUESTA
        - reserva_sistema
        - presupuesto.contar(contexto_str)
    )
    seleccion: list[str] = []
    usados = 0
    for mensaje in reversed(mensajes_previos):
        autor = "Usuario" if mensaje.rol == "usuario" else "Asistente"
        linea = f"{autor}: {mensaje.texto}"
        coste = presupuesto.contar(linea)
        if usados + coste > ventana:
            break
        seleccion.append(linea)
        usados += coste
    historial_str = "\n".join(reversed(seleccion))

    partes = [
        f"<sistema>{sistema}</sistema>",
        f"<contexto>\n{contexto_str}\n</contexto>",
    ]
    if historial_str:
        partes.append(historial_str)
    partes.append(f"Usuario: {mensaje_actual}")
    return "\n".join(partes)


class ChatState(rx.State):
    """Conversación del asistente educativo para el Usuario Final."""

    mensajes: list[Mensaje] = []
    procesando: bool = False
    entrada: str = ""
    # Persistencia: id de la fila CHAT_SESSIONS (perezoso) y del
    # usuario autenticado (lo fija ``iniciar`` desde AuthState en el on_load).
    session_id: int | None = None
    user_id: int | None = None

    @rx.event
    async def iniciar(self) -> None:
        """Carga el ``user_id`` de la sesión autenticada (on_load del tablero).

        La fila CHAT_SESSIONS se crea de forma perezosa al primer mensaje, para
        no abrir sesiones de chat vacías si el usuario solo abre la página.
        """
        auth = await self.get_state(AuthState)
        self.user_id = auth.user_id

    @rx.event
    async def enviar(self) -> AsyncGenerator[None, None]:
        """Envía la entrada del usuario y responde con RAG (o la frase honesta).

        El ``yield`` intermedio vacía el estado a la interfaz (pinta el mensaje y
        muestra el indicador) antes de generar: es lo que evita bloquear el
        WebSocket y congelar la pantalla. La pregunta se persiste ANTES de
        generar; los fallos del recuperador/LLM degradan a un mensaje amable.
        """
        # Paso 1: ignorar entradas vacías o de solo espacios.
        mensaje = self.entrada.strip()
        if not mensaje:
            return

        # Paso 2-3: pintar el mensaje del usuario, limpiar la entrada y marcar
        # que se está procesando.
        self.mensajes.append(Mensaje(rol="usuario", texto=mensaje))
        self.entrada = ""
        self.procesando = True

        # Paso 4: OBLIGATORIO. Devuelve el control a la UI antes de generar.
        yield

        try:
            # Sesión perezosa: se crea en el primer mensaje (en contexto de
            # evento, no en el hilo, para no mutar estado fuera del bucle).
            if self.session_id is None and self.user_id is not None:
                self.session_id = await asyncio.to_thread(
                    crear_sesion_chat, self.user_id
                )
            texto, citas, advertencia, _degradado = await asyncio.to_thread(
                self._responder_y_persistir, mensaje, self.session_id
            )
        except Exception:
            # Red de seguridad: ni la BD ni nada deben romper la interfaz.
            log.exception("ChatState.enviar: fallo no controlado")
            texto = MENSAJE_DEGRADADO
            citas = []
            advertencia = _advertencia_de(mensaje)

        # Paso F: añadir la respuesta (texto + citas + advertencia) a la
        # conversación. La advertencia se antepone en el render.
        self.mensajes.append(
            Mensaje(rol="asistente", texto=texto, citas=citas, advertencia=advertencia)
        )

        # Rehabilitar la entrada.
        self.procesando = False

    def _responder_y_persistir(
        self, mensaje: str, session_id: int | None
    ) -> tuple[str, list[Cita], Advertencia | None, bool]:
        """Persiste la pregunta, genera (degradando si falla) y persiste la
        respuesta. Devuelve ``(texto, citas, advertencia, degradado)``.

        Síncrono: se ejecuta en un hilo desde ``enviar`` para no bloquear el
        bucle de eventos mientras Ollama/ChromaDB trabajan.
        """
        # La advertencia es determinista: se evalúa siempre.
        advertencia = _advertencia_de(mensaje)

        # Regla estricta: la pregunta se persiste ANTES de recuperar o generar.
        if session_id is not None:
            guardar_mensaje_chat(session_id, "user", mensaje)

        # Bloque protegido: cualquier fallo de recuperación/generación degrada
        # a un mensaje amable, sin propagar la excepción a la interfaz.
        try:
            texto, citas = self._responder(mensaje)
            degradado = False
        except Exception:
            log.exception("ChatState: recuperador/LLM no disponible; se degrada")
            texto, citas, degradado = MENSAJE_DEGRADADO, [], True

        # Persistencia de la respuesta con sus citas (JSON) y la marca de
        # degradación.
        if session_id is not None:
            guardar_mensaje_chat(
                session_id,
                "assistant",
                texto,
                retrieved_context_ids=_serializar_citas(citas),
                is_degraded=degradado,
            )

        return texto, citas, advertencia, degradado

    def _responder(self, mensaje: str) -> tuple[str, list[Cita]]:
        """Ejecuta el flujo RAG síncrono (recuperar + generar). Lanza en fallo.

        Devuelve ``(texto_respuesta, citas)``. La degradación y la persistencia
        las gestiona ``_responder_y_persistir``.
        """
        sistema = _cargar_sistema()
        reserva_sistema = contar_tokens(sistema)
        presupuesto = PresupuestoContexto(
            config.llm_num_ctx,
            reserva_sistema,
            RESERVA_HISTORIAL,
            RESERVA_RESPUESTA,
        )

        # Paso A: recuperación con RBAC, ya recortada al presupuesto.
        fragmentos = recuperar_fragmentos(mensaje, presupuesto)

        # Paso E: sin resultados -> frase honesta, SIN llamar al LLM.
        if not fragmentos:
            return FRASE_SIN_INFO, []

        # Paso B: bloque de contexto etiquetado; citas guardadas como objetos.
        bloques: list[str] = []
        citas: list[Cita] = []
        for fragmento in fragmentos:
            titulo, seccion, _indice = fragmento["cita"]
            bloques.append(f"{_etiqueta(titulo, seccion)}\n{fragmento['texto']}")
            citas.append(Cita(doc_titulo=titulo, seccion=seccion))
        contexto_str = "\n\n".join(bloques)

        # Paso C: prompt con historial presupuestado (excluye el turno actual,
        # que se añade explícitamente al final).
        prompt = _componer_prompt(
            sistema,
            contexto_str,
            self.mensajes[:-1],
            mensaje,
            presupuesto,
            reserva_sistema,
        )

        # Paso D: generación.
        texto = generar_respuesta(prompt)
        return texto, citas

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
        """Envía con la tecla Enter encadenando el evento ``enviar`` (UX básica).

        Devuelve el manejador ``enviar`` (no lo invoca): Reflex lo programa como
        evento de seguimiento. Tipo de retorno dinámico (spec de evento), de Any.
        """
        if tecla == "Enter":
            return ChatState.enviar
        return None
