"""Pruebas del recuperador con RBAC y citas.

Usan SQLite real (para resolver títulos) y un doble del almacén vectorial que
captura los ``filtros`` recibidos: así se verifica que el RBAC viaja a la base
(no se filtra en memoria) y que la cita se arma con el título real del documento.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from sqlmodel import Session

from sgca.core.database import crear_engine, crear_esquema
from sgca.models import DocumentoConocimiento
from sgca.rag.recuperador import recuperar


@pytest.fixture
def session(tmp_path: Path) -> Iterator[Session]:
    eng = crear_engine(tmp_path / "recuperador.db")
    crear_esquema(eng)
    with Session(eng) as s:
        yield s


class AlmacenEspia:
    """Doble de ``AlmacenVectorial`` que captura ``filtros`` y devuelve fijos."""

    def __init__(self, devuelve: list[dict[str, Any]] | None = None) -> None:
        self.filtros_recibidos: Any = "no-llamado"
        self.vector_recibido: Any = None
        self.k_recibido: Any = None
        self._devuelve = devuelve or []

    def insertar(self, *args: Any, **kwargs: Any) -> None:  # pragma: no cover
        raise AssertionError("el recuperador no debe insertar")

    def consultar(
        self, vector: list[float], k: int = 5, filtros: dict[str, Any] | None = None
    ) -> list[dict[str, Any]]:
        self.vector_recibido = vector
        self.k_recibido = k
        self.filtros_recibidos = filtros
        return self._devuelve

    def eliminar_documento(self, doc_id: str) -> None:  # pragma: no cover
        raise AssertionError("el recuperador no debe eliminar")


def _vector_falso(textos: list[str]) -> list[list[float]]:
    return [[0.1, 0.2, 0.3] for _ in textos]


def test_seguridad_usuario_final_filtra_solo_publico(session: Session) -> None:
    """RBAC: el Usuario Final exige role_scope 'publico' y excluye el resto."""
    almacen = AlmacenEspia()

    recuperar(
        "¿cómo notifico un incidente?",
        "Usuario Final",
        5,
        almacen,  # type: ignore[arg-type]
        session,
        vectorizar_fn=_vector_falso,
    )

    filtros = almacen.filtros_recibidos
    # El filtro viaja a la base vectorial (no es None ni se filtró en memoria).
    assert filtros is not None
    assert filtros == {"role_scope": {"$in": ["publico"]}}
    # No se puede colar ningún alcance elevado.
    assert "analista" not in filtros["role_scope"]["$in"]
    assert "admin" not in filtros["role_scope"]["$in"]
    assert "confidencial" not in filtros["role_scope"]["$in"]


def test_seguridad_analista_incluye_publico_y_analista(session: Session) -> None:
    almacen = AlmacenEspia()
    recuperar(
        "playbook de ransomware",
        "Analista",
        3,
        almacen,  # type: ignore[arg-type]
        session,
        vectorizar_fn=_vector_falso,
    )
    assert almacen.filtros_recibidos == {"role_scope": {"$in": ["publico", "analista"]}}
    assert almacen.k_recibido == 3


def test_seguridad_admin_sin_filtro(session: Session) -> None:
    """El administrador ve todo: filtros None (sin restricción de alcance)."""
    almacen = AlmacenEspia()
    recuperar(
        "todo",
        "Administrador",
        5,
        almacen,  # type: ignore[arg-type]
        session,
        vectorizar_fn=_vector_falso,
    )
    assert almacen.filtros_recibidos is None


def test_rol_desconocido_se_rechaza(session: Session) -> None:
    almacen = AlmacenEspia()
    with pytest.raises(ValueError, match="rol desconocido"):
        recuperar(
            "x",
            "intruso",
            5,
            almacen,  # type: ignore[arg-type]
            session,
            vectorizar_fn=_vector_falso,
        )


def test_citas_resuelven_titulo_desde_sqlite(session: Session) -> None:
    """La cita usa el título real consultado en KNOWLEDGE_DOCUMENTS por doc_id."""
    documento = DocumentoConocimiento(
        title="ISO/IEC 27035-1:2023 — Gestión de incidentes",
        doc_type="norma",
        source_path="iso/27035-1.pdf",
        version="1",
        checksum="abc",
        role_scope="analista",
        tlp="clear",
    )
    session.add(documento)
    session.commit()
    session.refresh(documento)
    doc_id = str(documento.id)

    almacen = AlmacenEspia(
        devuelve=[
            {
                "id": f"{doc_id}#0",
                "documento": "Notifique el incidente al CSIRT en menos de 1 h.",
                "metadatos": {
                    "doc_id": doc_id,
                    "seccion": "4.2",
                    "indice_fragmento": 0,
                    "role_scope": "analista",
                    "tlp": "clear",
                },
                "distancia": 0.12,
            }
        ]
    )

    resultados = recuperar(
        "¿plazo de notificación?",
        "Analista",
        5,
        almacen,  # type: ignore[arg-type]
        session,
        vectorizar_fn=_vector_falso,
    )

    assert len(resultados) == 1
    resultado = resultados[0]
    # Cita = (titulo_documento, seccion, indice_fragmento).
    assert resultado["cita"] == (
        "ISO/IEC 27035-1:2023 — Gestión de incidentes",
        "4.2",
        0,
    )
    # Texto del fragmento y metadatos crudos presentes.
    assert resultado["texto"].startswith("Notifique el incidente")
    assert resultado["metadatos"]["doc_id"] == doc_id
    assert resultado["distancia"] == 0.12


def test_cita_documento_ausente_no_rompe(session: Session) -> None:
    """Si el doc_id no tiene fila en SQLite, se cita con un marcador, sin fallar."""
    almacen = AlmacenEspia(
        devuelve=[
            {
                "id": "999#0",
                "documento": "huérfano",
                "metadatos": {
                    "doc_id": "999",
                    "seccion": "1",
                    "indice_fragmento": 0,
                },
                "distancia": 0.5,
            }
        ]
    )
    resultados = recuperar(
        "x",
        "Administrador",
        5,
        almacen,  # type: ignore[arg-type]
        session,
        vectorizar_fn=_vector_falso,
    )
    assert resultados[0]["cita"] == ("documento desconocido", "1", 0)
