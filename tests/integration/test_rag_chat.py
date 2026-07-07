"""Integración RAG en el chat del Usuario Final.

Tres garantías:
- ``test_respuesta_citada_sobre_corpus``: con contexto, la respuesta del LLM se
  muestra acompañada de sus citas (objetos, no texto libre).
- ``test_fuera_de_corpus_no_inventa``: sin contexto, NO se llama al LLM y la
  respuesta es la frase honesta exacta (Regla C).
- ``test_fragmento_analista_nunca_aparece``: con el recuperador REAL sobre un
  ChromaDB de fixture, un fragmento ``role_scope="analista"`` jamás llega al
  Usuario Final, ni siquiera siendo el más similar (RBAC en la base, no en
  memoria).

Las dos primeras doblan ``recuperar_fragmentos`` y ``generar_respuesta`` con
``mock`` (sin Ollama ni ChromaDB). La tercera usa ChromaDB embebido y un
vectorizador falso: es RBAC puro, no requiere Ollama.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator, Iterator
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from sqlmodel import Session

from sgca.core.database import crear_engine, crear_esquema
from sgca.rag.recuperador import recuperar
from sgca.rag.store import AlmacenChroma
from sgca.state.chat import FRASE_SIN_INFO, ChatState


def _crear_estado() -> ChatState:
    return ChatState(_reflex_internal_init=True)  # type: ignore[call-arg]


def _generador(estado: ChatState) -> AsyncGenerator[Any, None]:
    return ChatState.enviar.fn(estado)  # type: ignore[attr-defined,no-any-return]


async def _consumir(estado: ChatState) -> None:
    async for _ in _generador(estado):
        pass


def _fragmento(titulo: str, seccion: str, texto: str, indice: int) -> dict[str, Any]:
    """Fragmento con la forma que devuelve el recuperador (cita = tupla)."""
    return {
        "texto": texto,
        "cita": (titulo, seccion, indice),
        "metadatos": {"doc_id": "1", "role_scope": "publico"},
        "distancia": 0.1 * (indice + 1),
    }


def test_respuesta_citada_sobre_corpus() -> None:
    """Con contexto recuperado: la respuesta del LLM se cita con 2 fuentes."""
    estado = _crear_estado()
    estado.entrada = "¿qué controla la ISO sobre el manejo de soportes?"

    fragmentos = [
        _fragmento("ISO-27001-ES", "A.8.2", "Clasificación de la información…", 0),
        _fragmento("ISO-27001-ES", "A.8.2", "Etiquetado y manejo de soportes…", 1),
    ]
    respuesta = "La norma exige clasificar y etiquetar la información [Fuente: …]."

    with (
        patch("sgca.state.chat.recuperar_fragmentos", return_value=fragmentos),
        patch("sgca.state.chat.generar_respuesta", return_value=respuesta) as m_generar,
    ):
        asyncio.run(_consumir(estado))

    asistente = estado.mensajes[-1]
    assert asistente.rol == "asistente"
    # El texto del asistente es exactamente lo que devolvió el LLM.
    assert asistente.texto == respuesta
    m_generar.assert_called_once()
    # Exactamente 2 citas con los valores correctos.
    assert len(asistente.citas) == 2
    for cita in asistente.citas:
        assert cita.doc_titulo == "ISO-27001-ES"
        assert cita.seccion == "A.8.2"


def test_fuera_de_corpus_no_inventa() -> None:
    """Sin resultados: NO se llama al LLM y se responde la frase honesta exacta."""
    estado = _crear_estado()
    estado.entrada = "¿cuál es la capital de Francia?"

    with (
        patch("sgca.state.chat.recuperar_fragmentos", return_value=[]),
        patch("sgca.state.chat.generar_respuesta") as m_generar,
    ):
        asyncio.run(_consumir(estado))

    asistente = estado.mensajes[-1]
    # El LLM nunca se invoca (anti-alucinación).
    m_generar.assert_not_called()
    # Respuesta EXACTA de la Regla C; sin citas.
    assert asistente.texto == FRASE_SIN_INFO
    assert asistente.citas == []


@pytest.fixture
def session(tmp_path: Path) -> Iterator[Session]:
    eng = crear_engine(tmp_path / "rag_chat.db")
    crear_esquema(eng)
    with Session(eng) as s:
        yield s


def _meta(doc_id: str, role_scope: str) -> dict[str, Any]:
    return {
        "doc_id": doc_id,
        "seccion": "1",
        "indice_fragmento": 0,
        "role_scope": role_scope,
        "tlp": "clear",
        "version": "1",
        "checksum": "x",
    }


def test_fragmento_analista_nunca_aparece(tmp_path: Path, session: Session) -> None:
    """RBAC real: un fragmento 'analista', aun siendo el más similar, no llega
    al Usuario Final. El filtro lo aplica ChromaDB, no la memoria."""
    almacen = AlmacenChroma(ruta=tmp_path / "chroma")
    # El fragmento 'analista' es el MÁS parecido al vector de consulta; el
    # 'publico' es menos parecido. Si el RBAC fallara, saldría el de analista.
    almacen.insertar(
        fragmentos=["secreto del analista", "guía pública"],
        vectores=[[1.0, 0.0, 0.0], [0.0, 1.0, 0.0]],
        metadatos=[_meta("10", "analista"), _meta("20", "publico")],
        ids=["10#0", "20#0"],
    )

    resultados = recuperar(
        "cualquier cosa",
        "usuario_final",
        5,
        almacen,
        session,
        vectorizar_fn=lambda textos: [[1.0, 0.0, 0.0] for _ in textos],
    )

    # Ningún resultado puede ser del alcance 'analista'.
    assert all(r["metadatos"]["role_scope"] != "analista" for r in resultados)
    # El fragmento público sí es accesible (no se filtró de más).
    assert any(r["metadatos"]["role_scope"] == "publico" for r in resultados)
