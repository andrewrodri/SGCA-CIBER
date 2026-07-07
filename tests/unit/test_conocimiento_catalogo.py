"""Pruebas del catálogo de solo lectura de la Base de Conocimiento.

Criterios:
- ``listar_documentos`` devuelve el corpus ordenado por fuente y título.
- ``resumen_corpus`` cuenta documentos y suma sus fragmentos (``chunk_count``).
- ``_proyectar`` traduce la fuente cruda a su etiqueta legible conservando la clave.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from unittest.mock import patch

import pytest
from sqlmodel import Session

from sgca.core.database import crear_engine, crear_esquema
from sgca.models import DocumentoConocimiento
from sgca.services.conocimiento import listar_documentos, resumen_corpus
from sgca.state.conocimiento import ConocimientoState, _proyectar


@pytest.fixture
def session(tmp_path: Path) -> Iterator[Session]:
    eng = crear_engine(tmp_path / "kb.db")
    crear_esquema(eng)
    with Session(eng) as s:
        yield s


def _doc(session: Session, title: str, fuente: str, chunks: int) -> None:
    session.add(
        DocumentoConocimiento(
            title=title,
            doc_type="norma",
            source_path=f"knowledge/{title}.md",
            version="1",
            checksum=f"sha-{title}",
            role_scope="analista",
            tlp="green",
            fuente=fuente,
            chunk_count=chunks,
        )
    )
    session.commit()


def test_listar_documentos_ordena_por_fuente_y_titulo(session: Session) -> None:
    _doc(session, "Zulu", "nist", 10)
    _doc(session, "Alfa", "iso", 5)
    _doc(session, "Beta", "iso", 7)

    docs = listar_documentos(session)

    # Orden: fuente asc, luego título asc -> iso/Alfa, iso/Beta, nist/Zulu.
    assert [(d.fuente, d.title) for d in docs] == [
        ("iso", "Alfa"),
        ("iso", "Beta"),
        ("nist", "Zulu"),
    ]


def test_resumen_corpus_cuenta_y_suma_fragmentos(session: Session) -> None:
    assert resumen_corpus(session) == (0, 0)
    _doc(session, "A", "iso", 5)
    _doc(session, "B", "mitre", 7)
    _doc(session, "C", "owasp", 0)

    assert resumen_corpus(session) == (3, 12)


def test_cargar_no_lanza_detached_instance_error(tmp_path: Path) -> None:
    """Regresión: ``get_session`` confirma y cierra al salir del ``with``, lo que
    EXPIRA los atributos ORM de ``filas``; ``cargar`` debe proyectarlos DENTRO
    del bloque. Proyectar después lanza ``DetachedInstanceError`` (visto en
    ``/analista/conocimiento`` pese a que el corpus sí estaba ingerido).
    """
    eng = crear_engine(tmp_path / "kb_cargar.db")
    crear_esquema(eng)
    with Session(eng) as s:
        _doc(s, "Alfa", "iso", 5)
        _doc(s, "Beta", "nist", 3)

    with patch("sgca.core.database.engine", eng):
        estado = ConocimientoState(_reflex_internal_init=True)  # type: ignore[call-arg]
        estado.cargar()

    assert estado.total_docs == 2
    assert estado.total_chunks == 8
    assert [d.title for d in estado.documentos] == ["Alfa", "Beta"]


def test_proyectar_traduce_la_fuente() -> None:
    doc = DocumentoConocimiento(
        title="ISO 27001",
        doc_type="norma",
        source_path="knowledge/iso/x.md",
        version="2022",
        checksum="sha",
        role_scope="analista",
        tlp="green",
        fuente="ccn_cert",
        chunk_count=42,
    )
    vista = _proyectar(doc)
    assert vista.fuente == "CCN-CERT"
    assert vista.fuente_clave == "ccn_cert"
    assert vista.chunk_count == 42
