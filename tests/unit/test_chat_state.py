"""Pruebas de la mecánica asíncrona del chat del Usuario Final.

No tocan Ollama ni ChromaDB: doblan las costuras de RAG
(``recuperar_fragmentos`` / ``generar_respuesta``) con ``mock`` y conducen el
generador asíncrono de ``enviar`` para observar el estado ANTES y DESPUÉS del
``yield`` obligatorio. La integración RAG completa se prueba en
``tests/integration/test_rag_chat.py``.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from typing import Any
from unittest.mock import patch

from sgca.state.chat import FRASE_SIN_INFO, ChatState


def _crear_estado() -> ChatState:
    """Instancia el estado para pruebas (flag interno de Reflex)."""
    return ChatState(_reflex_internal_init=True)  # type: ignore[call-arg]


def _generador(estado: ChatState) -> AsyncGenerator[Any, None]:
    """Obtiene el generador asíncrono subyacente del manejador ``enviar``."""
    return ChatState.enviar.fn(estado)  # type: ignore[attr-defined,no-any-return]


async def _consumir(estado: ChatState) -> None:
    """Ejecuta ``enviar`` de principio a fin."""
    async for _ in _generador(estado):
        pass


def _fragmento(titulo: str, seccion: str, texto: str) -> dict[str, Any]:
    """Fragmento con la forma que devuelve el recuperador (cita = tupla)."""
    return {
        "texto": texto,
        "cita": (titulo, seccion, 0),
        "metadatos": {"doc_id": "1", "role_scope": "publico"},
        "distancia": 0.1,
    }


def test_envio_vacio() -> None:
    """Una entrada vacía (o de solo espacios) no añade ningún mensaje."""
    estado = _crear_estado()
    estado.entrada = "   "

    with patch("sgca.state.chat.recuperar_fragmentos") as m_rec:
        asyncio.run(_consumir(estado))

    assert estado.mensajes == []
    assert estado.procesando is False
    m_rec.assert_not_called()  # ni siquiera se intenta recuperar


def test_flujo_envio() -> None:
    """Tras un envío válido: el mensaje del usuario y la respuesta generada
    quedan en la lista (con sus citas), y ``procesando`` vuelve a False."""
    estado = _crear_estado()
    estado.entrada = "¿qué es el phishing?"

    fragmentos = [_fragmento("ISO-27001-ES", "A.8.2", "El phishing suplanta…")]
    with (
        patch("sgca.state.chat.recuperar_fragmentos", return_value=fragmentos),
        patch("sgca.state.chat.generar_respuesta", return_value="respuesta generada"),
    ):
        asyncio.run(_consumir(estado))

    assert estado.mensajes[0].rol == "usuario"
    assert estado.mensajes[0].texto == "¿qué es el phishing?"
    assert estado.mensajes[1].rol == "asistente"
    assert estado.mensajes[1].texto == "respuesta generada"
    assert [(c.doc_titulo, c.seccion) for c in estado.mensajes[1].citas] == [
        ("ISO-27001-ES", "A.8.2")
    ]
    assert estado.entrada == ""  # la entrada se limpió
    assert estado.procesando is False


def test_procesando_desactiva_entrada() -> None:
    """``procesando`` se activa ANTES del yield (con el mensaje del usuario ya
    pintado) y se desactiva al finalizar."""
    estado = _crear_estado()
    estado.entrada = "hola"

    async def _verificar() -> None:
        # Corpus vacío: el camino tras el yield no llama al LLM.
        with (
            patch("sgca.state.chat.recuperar_fragmentos", return_value=[]),
            patch("sgca.state.chat.generar_respuesta") as m_gen,
        ):
            generador = _generador(estado)
            # Avanzar hasta el yield: el mensaje ya está pintado y la entrada
            # bloqueada, pero todavía no hay respuesta.
            await generador.__anext__()
            assert estado.procesando is True
            assert estado.mensajes[0].rol == "usuario"
            assert estado.mensajes[0].texto == "hola"
            assert estado.entrada == ""

            # Agotar el generador: llega la respuesta y se rehabilita la entrada.
            async for _ in generador:
                pass
            assert estado.procesando is False
            assert estado.mensajes[-1].texto == FRASE_SIN_INFO
            m_gen.assert_not_called()  # sin contexto, no se invoca al LLM

    asyncio.run(_verificar())


def test_advertencia_se_antepone_en_riesgo() -> None:
    """Una frase riesgosa adjunta la advertencia al mensaje del asistente, aun
    sin contexto (el LLM no interviene): la interceptación es determinista."""
    estado = _crear_estado()
    estado.entrada = "Voy a desactivar el antivirus para instalar un juego."

    with (
        patch("sgca.state.chat.recuperar_fragmentos", return_value=[]),
        patch("sgca.state.chat.generar_respuesta") as m_gen,
    ):
        asyncio.run(_consumir(estado))

    asistente = estado.mensajes[-1]
    assert asistente.advertencia is not None
    assert "control de seguridad" in asistente.advertencia.descripcion
    assert asistente.advertencia.alternativa_segura  # alternativa presente
    m_gen.assert_not_called()  # el riesgo no depende del LLM


def test_sin_riesgo_no_hay_advertencia() -> None:
    """Una pregunta inocua no adjunta advertencia."""
    estado = _crear_estado()
    estado.entrada = "¿Cuál es la política de contraseñas?"

    with (
        patch("sgca.state.chat.recuperar_fragmentos", return_value=[]),
        patch("sgca.state.chat.generar_respuesta"),
    ):
        asyncio.run(_consumir(estado))

    assert estado.mensajes[-1].advertencia is None
