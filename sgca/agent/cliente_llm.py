"""Cliente del LLM local: única puerta de generación con Ollama.

NADIE fuera de este módulo debe llamar a Ollama para generar texto. Así el
modelo, el endpoint y —sobre todo— el tamaño de ventana de contexto se fijan en
un solo sitio.

Patrón absorbido de *sovereign-rag* (``query.py`` ~188): aquel inyecta
explícitamente ``num_ctx`` al construir el cliente
(``llm_kwargs = {"additional_kwargs": {"num_ctx": num_ctx}}``). Adaptado a
nuestro stack: TODA llamada de generación pasa ``options={"num_ctx": ...}`` al
cliente de Ollama, con el valor de la config (8192), NUNCA el defecto silencioso
de Ollama (2048) que truncaría el prompt sin avisar. El presupuesto de contexto
(``sgca.rag.presupuesto``) garantiza aguas arriba que el prompt cabe en ese
``num_ctx``; este cliente garantiza que el límite llega de verdad al motor.

Los errores de Ollama se propagan: una generación que falla no se enmascara.
"""

from __future__ import annotations

import logging
from typing import Any, Protocol, cast

import ollama

from sgca.core.config import config

log = logging.getLogger(__name__)

# Rol de cada mensaje del historial de chat (formato de Ollama).
Mensaje = dict[str, str]


class ClienteChat(Protocol):
    """Interfaz mínima del cliente de chat de Ollama (permite inyectar dobles)."""

    def chat(
        self,
        *,
        model: str,
        messages: list[Any],
        options: dict[str, Any],
        tools: list[dict[str, Any]] | None = None,
    ) -> Any: ...


def _construir_cliente() -> ClienteChat:
    """Crea el cliente Ollama apuntando a la URL del servicio configurada."""
    return cast(ClienteChat, ollama.Client(host=config.ollama_url))


class ClienteLLM:
    """Genera texto con el LLM local fijando ``num_ctx`` en cada llamada.

    ``cliente`` y ``num_ctx`` se inyectan en pruebas; por defecto usan Ollama y
    el ``llm_num_ctx`` de la config (8192).
    """

    def __init__(
        self,
        *,
        cliente: ClienteChat | None = None,
        modelo: str = config.llm_model,
        num_ctx: int = config.llm_num_ctx,
        temperatura: float = config.llm_temperatura,
    ) -> None:
        if num_ctx <= 0:
            raise ValueError("num_ctx debe ser positivo")
        if temperatura < 0:
            raise ValueError("temperatura no puede ser negativa")
        self._cliente = cliente if cliente is not None else _construir_cliente()
        self._modelo = modelo
        self._num_ctx = num_ctx
        self._temperatura = temperatura

    @property
    def num_ctx(self) -> int:
        return self._num_ctx

    @property
    def temperatura(self) -> float:
        return self._temperatura

    def generar(
        self,
        prompt: str,
        *,
        sistema: str | None = None,
        historial: list[Mensaje] | None = None,
        temperatura: float | None = None,
        seed: int | None = None,
    ) -> str:
        """Genera una respuesta para ``prompt`` forzando ``num_ctx`` en Ollama.

        ``sistema`` es el mensaje de sistema (instrucciones); ``historial`` son
        los turnos previos del chat. El contenido no confiable (logs, resultados
        de herramientas) ya debe venir delimitado por el llamador; este cliente
        no lo interpreta, solo lo transmite.

        ``temperatura`` sobrescribe la del cliente para esta llamada; si no se
        pasa, se usa la configurada (BAJA por defecto, 0.15) para minimizar
        alucinaciones en tareas extractivas. ``seed`` es opcional para
        reproducibilidad: con temperatura baja y una semilla, dos
        ejecuciones dan salidas estables.
        """
        mensajes: list[Mensaje] = []
        if sistema is not None:
            mensajes.append({"role": "system", "content": sistema})
        if historial:
            mensajes.extend(historial)
        mensajes.append({"role": "user", "content": prompt})

        # CLAVE: num_ctx explícito en CADA llamada (no el defecto 2048 de Ollama)
        # y temperatura baja explícita (no el 0.8 de Ollama, que dispara inventos).
        opciones: dict[str, Any] = {
            "num_ctx": self._num_ctx,
            "temperature": (
                temperatura if temperatura is not None else self._temperatura
            ),
        }
        if seed is not None:
            opciones["seed"] = seed

        try:
            respuesta = self._cliente.chat(
                model=self._modelo,
                messages=mensajes,
                options=opciones,
            )
        except Exception:
            log.exception(
                "ClienteLLM: fallo al generar con %s (num_ctx=%d)",
                self._modelo,
                self._num_ctx,
            )
            raise

        return str(respuesta.message.content)

    def chat(
        self,
        mensajes: list[dict[str, Any]],
        *,
        herramientas: list[dict[str, Any]] | None = None,
    ) -> Any:
        """Una ronda de chat con *tool-calling*; devuelve el ``message`` crudo.

        A diferencia de ``generar`` (que devuelve solo texto), aquí se conserva
        el mensaje completo de Ollama para que el orquestador lea sus
        ``tool_calls``. Fuerza ``num_ctx`` igual que ``generar``; ``herramientas``
        es el esquema de *tool-calling* del catálogo de solo lectura. El llamador
        ya entrega los mensajes con el contenido no confiable delimitado.
        """
        try:
            respuesta = self._cliente.chat(
                model=self._modelo,
                messages=mensajes,
                options={
                    "num_ctx": self._num_ctx,
                    "temperature": self._temperatura,
                },
                tools=herramientas,
            )
        except Exception:
            log.exception(
                "ClienteLLM: fallo en chat con %s (num_ctx=%d)",
                self._modelo,
                self._num_ctx,
            )
            raise

        return respuesta.message
