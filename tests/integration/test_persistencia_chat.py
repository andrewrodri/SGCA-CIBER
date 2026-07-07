"""Persistencia y degradación del chat del Usuario Final.

- ``test_persistencia_citas``: flujo feliz. Se crea CHAT_SESSIONS, los
  CHAT_MESSAGES respetan el turno (pregunta antes que respuesta) y las citas se
  guardan serializadas en ``retrieved_context_ids``.
- ``test_degradacion_llm_caido``: con el LLM lanzando ``TimeoutError``, la
  excepción NO escapa, se produce el mensaje amable exacto y la fila guardada
  lleva la marca de degradación.

Se usa una BD SQLite temporal repuntando el motor global (``get_session`` lo
resuelve en cada llamada), y se doblan ``recuperar_fragmentos`` /
``generar_respuesta`` para no tocar ChromaDB ni Ollama.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncGenerator, Iterator
from typing import Any
from unittest.mock import patch

import pytest
from sqlmodel import Session, select

from scripts.sembrar_base import sembrar
from sgca.core.config import config
from sgca.core.database import crear_engine, crear_esquema
from sgca.models import MensajeChat, SesionChat, Usuario
from sgca.state.chat import MENSAJE_DEGRADADO, ChatState


@pytest.fixture
def bd_temp(tmp_path: Any) -> Iterator[tuple[Any, int]]:
    """Motor SQLite temporal con la base sembrada; devuelve (motor, user_id)."""
    eng = crear_engine(tmp_path / "persistencia.db")
    crear_esquema(eng)
    with Session(eng) as s:
        sembrar(s)
        s.commit()
        usuario = s.exec(
            select(Usuario).where(Usuario.username == config.admin_username)
        ).one()
        assert usuario.id is not None
        user_id = usuario.id
    # get_session() lee el global ``engine`` en cada llamada: al repuntarlo, toda
    # la persistencia del chat usa la BD temporal.
    with patch("sgca.core.database.engine", eng):
        yield eng, user_id


def _estado(user_id: int) -> ChatState:
    estado = ChatState(_reflex_internal_init=True)  # type: ignore[call-arg]
    estado.user_id = user_id
    return estado


def _generador(estado: ChatState) -> AsyncGenerator[Any, None]:
    return ChatState.enviar.fn(estado)  # type: ignore[attr-defined,no-any-return]


async def _consumir(estado: ChatState) -> None:
    async for _ in _generador(estado):
        pass


def _fragmento(titulo: str, seccion: str, indice: int) -> dict[str, Any]:
    return {
        "texto": f"texto {indice}",
        "cita": (titulo, seccion, indice),
        "metadatos": {"doc_id": "1", "role_scope": "publico"},
        "distancia": 0.1 * (indice + 1),
    }


def test_persistencia_citas(bd_temp: tuple[Any, int]) -> None:
    """Flujo feliz: sesión creada, turno respetado, citas en JSON."""
    eng, user_id = bd_temp
    estado = _estado(user_id)
    estado.entrada = "¿qué dice la norma sobre soportes?"

    fragmentos = [
        _fragmento("ISO-27001-ES", "A.8.2", 0),
        _fragmento("ISO-27001-ES", "A.8.3", 1),
    ]
    with (
        patch("sgca.state.chat.recuperar_fragmentos", return_value=fragmentos),
        patch(
            "sgca.state.chat.generar_respuesta", return_value="Respuesta del modelo."
        ),
    ):
        asyncio.run(_consumir(estado))

    with Session(eng) as s:
        sesiones = s.exec(select(SesionChat)).all()
        assert len(sesiones) == 1
        assert sesiones[0].module == "educativo"
        assert sesiones[0].user_id == user_id

        mensajes = s.exec(
            select(MensajeChat).order_by(MensajeChat.id)  # type: ignore[arg-type]
        ).all()
        # Turno respetado: primero la pregunta, luego la respuesta.
        assert [m.role for m in mensajes] == ["user", "assistant"]
        pregunta, respuesta = mensajes
        assert pregunta.content == "¿qué dice la norma sobre soportes?"
        assert pregunta.retrieved_context_ids is None  # la pregunta no cita
        assert respuesta.content == "Respuesta del modelo."
        assert respuesta.is_degraded is False

        # Las citas se serializaron en JSON en retrieved_context_ids.
        assert respuesta.retrieved_context_ids is not None
        citas = json.loads(respuesta.retrieved_context_ids)
        assert citas == [
            {"doc_titulo": "ISO-27001-ES", "seccion": "A.8.2"},
            {"doc_titulo": "ISO-27001-ES", "seccion": "A.8.3"},
        ]


def test_degradacion_llm_caido(bd_temp: tuple[Any, int]) -> None:
    """LLM caído (TimeoutError): no escapa, mensaje amable y marca de degradación."""
    eng, user_id = bd_temp
    estado = _estado(user_id)
    estado.entrada = "¿cómo reporto un incidente?"

    def _explota(_prompt: str) -> str:
        raise TimeoutError("ollama no responde")

    with (
        patch(
            "sgca.state.chat.recuperar_fragmentos",
            return_value=[_fragmento("ISO-27001-ES", "A.5", 0)],
        ),
        patch("sgca.state.chat.generar_respuesta", side_effect=_explota),
    ):
        # (a) La excepción NO escapa: asyncio.run completa sin propagar.
        asyncio.run(_consumir(estado))

    # (b) Se produjo el mensaje amable EXACTO de degradación.
    asistente = estado.mensajes[-1]
    assert asistente.rol == "asistente"
    assert asistente.texto == MENSAJE_DEGRADADO

    with Session(eng) as s:
        mensajes = s.exec(
            select(MensajeChat).order_by(MensajeChat.id)  # type: ignore[arg-type]
        ).all()
        # La pregunta quedó guardada ANTES de generar; la respuesta degradada también.
        assert [m.role for m in mensajes] == ["user", "assistant"]
        respuesta = mensajes[-1]
        # (c) La fila guardada lleva la marca de degradación.
        assert respuesta.is_degraded is True
        assert respuesta.content == MENSAJE_DEGRADADO
        assert respuesta.retrieved_context_ids is None  # sin citas en degradación
