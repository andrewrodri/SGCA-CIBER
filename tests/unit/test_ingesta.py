"""Pruebas del proceso de ingesta por lotes.

Integración acotada: usa SQLite real y lectores reales (markdown) sobre un
corpus de fixtures, pero aísla las dependencias pesadas (spaCy y Ollama)
inyectando dobles de troceado y vectorización, y un doble del almacén vectorial.
Así se prueba la ORQUESTACIÓN: recorrido del manifiesto, filtro ``--solo``,
resiliencia ante un documento corrupto y el resumen final.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from sqlmodel import Session, select

from scripts.ingestar_conocimiento import (
    ESTADO_AUSENTE,
    ESTADO_ERROR,
    ESTADO_NUEVO,
    ESTADO_SIN_CAMBIOS,
    formatear_resumen,
    ingestar,
)
from sgca.core.database import crear_engine, crear_esquema
from sgca.models import DocumentoConocimiento
from sgca.rag.troceado import Fragmento


@pytest.fixture
def session(tmp_path: Path) -> Iterator[Session]:
    eng = crear_engine(tmp_path / "ingesta.db")
    crear_esquema(eng)
    with Session(eng) as s:
        yield s


class AlmacenFalso:
    """Doble de ``AlmacenVectorial`` que registra inserciones y borrados."""

    def __init__(self) -> None:
        self.insertados: list[dict[str, Any]] = []
        self.eliminados: list[str] = []

    def insertar(
        self,
        fragmentos: list[str],
        vectores: list[list[float]],
        metadatos: list[dict[str, Any]],
        ids: list[str],
    ) -> None:
        self.insertados.append({"ids": ids, "metadatos": metadatos})

    def consultar(self, *args: Any, **kwargs: Any) -> list[dict[str, Any]]:
        return []

    def eliminar_documento(self, doc_id: str) -> None:
        self.eliminados.append(doc_id)


def _trocear_fake(texto: str, doc_id: str) -> list[Fragmento]:
    """Troceado determinista; simula corrupción si el texto trae 'FALLA'."""
    if "FALLA" in texto:
        raise RuntimeError("documento corrupto simulado")
    return [
        Fragmento(doc_id, "1", 0, "primer fragmento"),
        Fragmento(doc_id, "1", 1, "segundo fragmento"),
    ]


def _vectorizar_fake(textos: list[str]) -> list[list[float]]:
    return [[0.1, 0.2] for _ in textos]


@pytest.fixture
def corpus(tmp_path: Path) -> Path:
    """Crea un knowledge/ mínimo: un documento bueno y uno que provoca fallo."""
    guias = tmp_path / "knowledge" / "guias"
    guias.mkdir(parents=True)
    (guias / "buena.md").write_text("# Guía buena\n\nTexto válido de prueba.", "utf-8")
    (guias / "mala.md").write_text("# Mala\n\nContenido FALLA al trocear.", "utf-8")
    return tmp_path / "knowledge"


def _entrada(ruta: str, role_scope: str = "publico") -> dict[str, Any]:
    return {
        "ruta": ruta,
        "titulo": f"Doc {ruta}",
        "doc_type": "guia_tecnica",
        "role_scope": role_scope,
        "tlp": "clear",
    }


def _ingestar(
    documentos: list[dict[str, Any]],
    corpus: Path,
    almacen: AlmacenFalso,
    session: Session,
    *,
    solo: str | None = None,
) -> Any:
    return ingestar(
        documentos,
        corpus,
        almacen,  # type: ignore[arg-type]
        session,
        solo=solo,
        trocear=_trocear_fake,
        vectorizar_fn=_vectorizar_fake,
    )


def test_ingesta_nueva_inserta_y_es_resiliente(session: Session, corpus: Path) -> None:
    almacen = AlmacenFalso()
    documentos = [_entrada("guias/buena.md"), _entrada("guias/mala.md", "analista")]

    resultados = _ingestar(documentos, corpus, almacen, session)

    estados = {r.documento: r for r in resultados}
    # El documento bueno se ingiere; el corrupto se marca ERROR sin abortar.
    assert estados["guias/buena.md"].estado == ESTADO_NUEVO
    assert estados["guias/buena.md"].fragmentos == 2
    assert estados["guias/mala.md"].estado == ESTADO_ERROR
    assert estados["guias/mala.md"].fragmentos == 0

    # Solo se insertaron los fragmentos del bueno, etiquetados con su role_scope.
    assert len(almacen.insertados) == 1
    assert all(m["role_scope"] == "publico" for m in almacen.insertados[0]["metadatos"])

    # En SQLite solo quedó la fila del bueno: el corrupto hizo rollback.
    filas = session.exec(select(DocumentoConocimiento)).all()
    assert [f.source_path.endswith("buena.md") for f in filas] == [True]
    assert len(filas) == 1


def test_solo_filtra_un_documento(session: Session, corpus: Path) -> None:
    almacen = AlmacenFalso()
    documentos = [_entrada("guias/buena.md"), _entrada("guias/mala.md")]

    # --solo por nombre de archivo: ignora el resto del manifiesto.
    resultados = _ingestar(documentos, corpus, almacen, session, solo="buena.md")

    assert len(resultados) == 1
    assert resultados[0].documento == "guias/buena.md"
    assert resultados[0].estado == ESTADO_NUEVO


def test_documento_ausente_se_marca(session: Session, corpus: Path) -> None:
    almacen = AlmacenFalso()
    resultados = _ingestar([_entrada("guias/no_existe.md")], corpus, almacen, session)

    assert resultados[0].estado == ESTADO_AUSENTE
    assert resultados[0].omitido is True
    assert not almacen.insertados


def test_reingesta_identica_es_omitida(session: Session, corpus: Path) -> None:
    almacen = AlmacenFalso()
    documentos = [_entrada("guias/buena.md")]

    _ingestar(documentos, corpus, almacen, session)
    resultados = _ingestar(documentos, corpus, almacen, session)

    assert resultados[0].estado == ESTADO_SIN_CAMBIOS
    assert resultados[0].omitido is True
    # No se reinsertó nada en la segunda pasada (sigue habiendo una sola inserción).
    assert len(almacen.insertados) == 1


def test_resumen_incluye_cabeceras_y_totales(session: Session, corpus: Path) -> None:
    almacen = AlmacenFalso()
    documentos = [_entrada("guias/buena.md"), _entrada("guias/mala.md")]
    resultados = _ingestar(documentos, corpus, almacen, session)

    resumen = formatear_resumen(resultados)
    assert "Documento" in resumen
    assert "Fragmentos" in resumen
    assert "Omitidos" in resumen
    assert "Estado" in resumen
    assert "TOTAL" in resumen
    assert "1 error(es)" in resumen
