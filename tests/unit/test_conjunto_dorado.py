"""Pruebas del conjunto dorado y su esquema.

El YAML incluido debe validar y respetar la distribución declarada; y el esquema
debe rechazar entradas mal formadas (trampa con fuente, conteo fuera de rango).
"""

from __future__ import annotations

from collections import Counter

import pytest
from pydantic import ValidationError

from scripts.validar_dorado import DORADO_DEFECTO, cargar
from tests.eval.esquema import ConjuntoDorado, EntradaDorada


def test_yaml_incluido_valida() -> None:
    conjunto = cargar(DORADO_DEFECTO)
    assert conjunto.borrador is True
    assert 30 <= len(conjunto.entradas) <= 50
    por_cat = Counter(e.categoria for e in conjunto.entradas)
    assert por_cat["trampa"] == 8
    assert por_cat["norma"] == 12
    assert por_cat["procedimiento"] == 10
    assert por_cat["triaje"] == 10


def test_ids_unicos() -> None:
    conjunto = cargar(DORADO_DEFECTO)
    ids = [e.id for e in conjunto.entradas]
    assert len(ids) == len(set(ids))


def test_trampa_sin_fuente_es_valida() -> None:
    e = EntradaDorada(
        id="d-999",
        pregunta="pregunta fuera de corpus",
        respuesta_esperada="declara la ausencia sin inventar",
        categoria="trampa",
        modulo="educativo",
        rol="usuario_final",
    )
    assert e.fuente_correcta is None


def test_trampa_con_fuente_falla() -> None:
    with pytest.raises(ValidationError):
        EntradaDorada(
            id="d-999",
            pregunta="pregunta fuera de corpus",
            respuesta_esperada="declara la ausencia",
            categoria="trampa",
            modulo="educativo",
            rol="usuario_final",
            fuente_correcta="ISO 27001 — cláusula 4",
        )


def test_no_trampa_sin_fuente_falla() -> None:
    with pytest.raises(ValidationError):
        EntradaDorada(
            id="d-998",
            pregunta="pregunta de norma",
            respuesta_esperada="criterios de contenido",
            categoria="norma",
            modulo="educativo",
            rol="analista",
        )


def _entrada(idx: int, categoria: str = "norma") -> dict:
    return {
        "id": f"d-{idx:03d}",
        "pregunta": "pregunta de ejemplo válida",
        "respuesta_esperada": "criterios de contenido de la respuesta",
        "categoria": categoria,
        "modulo": "educativo",
        "rol": "analista",
        "fuente_correcta": None if categoria == "trampa" else "Doc — sección",
    }


def _conjunto(entradas: list[dict]) -> None:
    ConjuntoDorado.model_validate(
        {"version": "t", "borrador": True, "entradas": entradas}
    )


def test_conjunto_pocas_entradas_falla() -> None:
    with pytest.raises(ValidationError):
        _conjunto([_entrada(i) for i in range(1, 6)])


def test_conjunto_sin_trampas_falla() -> None:
    # 40 entradas pero 0 trampas: incumple el mínimo de trampas.
    with pytest.raises(ValidationError):
        _conjunto([_entrada(i) for i in range(1, 41)])


def test_ids_duplicados_fallan() -> None:
    entradas = [_entrada(1) for _ in range(6)] + [
        _entrada(i, "trampa") for i in range(7, 13)
    ]
    with pytest.raises(ValidationError):
        _conjunto(entradas)
