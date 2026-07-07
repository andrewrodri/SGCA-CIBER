"""Pruebas del almacén vectorial.

Usan ChromaDB real sobre un directorio temporal (no requieren Ollama). Los
vectores se construyen a mano para que las distancias sean predecibles.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from sgca.rag.store import NOMBRE_COLECCION, AlmacenChroma


def _meta(
    doc_id: str, indice: int, role_scope: str, tlp: str = "clear"
) -> dict[str, Any]:
    """Metadato con el contrato completo del puente a SQLite."""
    return {
        "doc_id": doc_id,
        "seccion": "4.2",
        "indice_fragmento": indice,
        "role_scope": role_scope,
        "tlp": tlp,
        "version": "1.0",
        "checksum": "abc123",
    }


def test_instanciar_crea_coleccion(tmp_path: Path) -> None:
    almacen = AlmacenChroma(ruta=tmp_path)
    assert almacen._coleccion.name == NOMBRE_COLECCION
    assert almacen._coleccion.count() == 0


def test_insertar_y_consultar_con_filtro_rbac(tmp_path: Path) -> None:
    almacen = AlmacenChroma(ruta=tmp_path)
    almacen.insertar(
        fragmentos=["solo analista", "para todos", "otro analista"],
        vectores=[[1.0, 0.0], [0.0, 1.0], [0.9, 0.1]],
        metadatos=[
            _meta("d1", 0, "analista"),
            _meta("d1", 1, "publico"),
            _meta("d2", 0, "analista"),
        ],
        ids=["d1#0", "d1#1", "d2#0"],
    )

    # Sin filtro: devuelve los más cercanos al vector consultado.
    todos = almacen.consultar([1.0, 0.0], k=3)
    assert {r["id"] for r in todos} == {"d1#0", "d1#1", "d2#0"}
    assert todos[0]["id"] == "d1#0"  # el más cercano
    assert todos[0]["metadatos"]["role_scope"] == "analista"

    # Con filtro RBAC: solo los fragmentos 'analista'.
    soloanalista = almacen.consultar(
        [1.0, 0.0], k=3, filtros={"role_scope": "analista"}
    )
    assert {r["id"] for r in soloanalista} == {"d1#0", "d2#0"}
    assert all(r["metadatos"]["role_scope"] == "analista" for r in soloanalista)


def test_eliminar_documento_borra_sus_fragmentos(tmp_path: Path) -> None:
    almacen = AlmacenChroma(ruta=tmp_path)
    almacen.insertar(
        fragmentos=["a", "b", "c"],
        vectores=[[1.0, 0.0], [0.9, 0.1], [0.0, 1.0]],
        metadatos=[
            _meta("d1", 0, "analista"),
            _meta("d1", 1, "analista"),
            _meta("d2", 0, "analista"),
        ],
        ids=["d1#0", "d1#1", "d2#0"],
    )
    assert almacen._coleccion.count() == 3

    almacen.eliminar_documento("d1")

    assert almacen._coleccion.count() == 1
    restantes = almacen.consultar([0.0, 1.0], k=5)
    assert {r["id"] for r in restantes} == {"d2#0"}


def test_reiniciar_instancia_preserva_datos(tmp_path: Path) -> None:
    primero = AlmacenChroma(ruta=tmp_path)
    primero.insertar(
        fragmentos=["persistente"],
        vectores=[[1.0, 0.0]],
        metadatos=[_meta("d1", 0, "analista")],
        ids=["d1#0"],
    )
    del primero

    # Nueva instancia sobre la misma ruta: los datos siguen ahí.
    segundo = AlmacenChroma(ruta=tmp_path)
    assert segundo._coleccion.count() == 1
    resultado = segundo.consultar([1.0, 0.0], k=1)
    assert resultado[0]["id"] == "d1#0"
    assert resultado[0]["documento"] == "persistente"


def test_insertar_longitudes_desiguales_lanza_error(tmp_path: Path) -> None:
    almacen = AlmacenChroma(ruta=tmp_path)
    with pytest.raises(ValueError, match="misma longitud"):
        almacen.insertar(
            fragmentos=["a", "b"],
            vectores=[[1.0, 0.0]],  # falta uno
            metadatos=[_meta("d1", 0, "analista"), _meta("d1", 1, "analista")],
            ids=["d1#0", "d1#1"],
        )
