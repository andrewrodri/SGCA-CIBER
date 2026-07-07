"""Pruebas de la generación de embeddings.

Las unitarias mockean el cliente Ollama (no requieren servicio). Las de
integración están marcadas ``integration`` y se saltan solas si Ollama o el
modelo ``bge-m3`` no están disponibles.
"""

from __future__ import annotations

import json
import math
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import httpx
import ollama
import pytest

from sgca.core.config import config
from sgca.rag.embeddings import DIM_BGE_M3, vectorizar


def _cliente_falso(dim: int = 4) -> MagicMock:
    """Cliente con ``embed`` que devuelve un vector de ``dim`` ceros por texto."""

    def _embed(*, model: str, input: list[str]) -> Any:
        return SimpleNamespace(embeddings=[[0.0] * dim for _ in input])

    cliente = MagicMock()
    cliente.embed.side_effect = _embed
    return cliente


# --- Unitarias (sin Ollama) ---


def test_vectorizar_procesa_por_lotes(tmp_path: Path) -> None:
    cliente = _cliente_falso(dim=4)
    textos = ["a", "b", "c", "d", "e"]

    vectores = vectorizar(
        textos, cliente=cliente, lote=2, ruta_dim=tmp_path / "dim.json"
    )

    # Cinco vectores, en orden, de la dimensión devuelta por el cliente.
    assert len(vectores) == 5
    assert all(len(v) == 4 for v in vectores)

    # Tres llamadas (2 + 2 + 1) con los lotes correctos y el modelo configurado.
    llamadas = cliente.embed.call_args_list
    assert len(llamadas) == 3
    assert [c.kwargs["input"] for c in llamadas] == [["a", "b"], ["c", "d"], ["e"]]
    assert all(c.kwargs["model"] == config.embed_model for c in llamadas)


def test_vectorizar_lista_vacia_no_llama(tmp_path: Path) -> None:
    cliente = _cliente_falso()
    assert vectorizar([], cliente=cliente, ruta_dim=tmp_path / "dim.json") == []
    cliente.embed.assert_not_called()


def test_primera_llamada_fija_dimension(tmp_path: Path) -> None:
    ruta = tmp_path / "dim.json"
    vectorizar(["hola"], cliente=_cliente_falso(dim=8), ruta_dim=ruta)
    datos = json.loads(ruta.read_text(encoding="utf-8"))
    assert datos["dim"] == 8
    assert datos["model"] == config.embed_model


def test_dimension_inconsistente_lanza_error(tmp_path: Path) -> None:
    ruta = tmp_path / "dim.json"
    ruta.write_text(json.dumps({"model": "otro", "dim": DIM_BGE_M3}), encoding="utf-8")
    # El cliente ahora devuelve dim 4, distinta de la persistida (1024).
    with pytest.raises(ValueError, match="Dimensión de embedding inconsistente"):
        vectorizar(["hola"], cliente=_cliente_falso(dim=4), ruta_dim=ruta)


def test_reintento_ante_fallo_transitorio(tmp_path: Path) -> None:
    cliente = MagicMock()
    # Falla dos veces (transitorio) y a la tercera responde.
    cliente.embed.side_effect = [
        ollama.ResponseError("temporalmente no disponible"),
        httpx.ConnectError("conexión rechazada"),
        SimpleNamespace(embeddings=[[0.0] * 4]),
    ]
    vectores = vectorizar(
        ["hola"],
        cliente=cliente,
        ruta_dim=tmp_path / "dim.json",
        espera_base=0.0,  # sin esperas reales en la prueba
    )
    assert len(vectores) == 1
    assert cliente.embed.call_count == 3


def test_reintento_agotado_propaga(tmp_path: Path) -> None:
    cliente = MagicMock()
    cliente.embed.side_effect = ollama.ResponseError("caído")
    with pytest.raises(ollama.ResponseError):
        vectorizar(
            ["hola"], cliente=cliente, ruta_dim=tmp_path / "dim.json", espera_base=0.0
        )
    assert cliente.embed.call_count == 3


# --- Integración (requiere Ollama + bge-m3) ---


def _coseno(a: list[float], b: list[float]) -> float:
    num = sum(x * y for x, y in zip(a, b, strict=True))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    return num / (na * nb)


@pytest.mark.integration
def test_embeddings_integracion(tmp_path: Path) -> None:
    ruta = tmp_path / "dim.json"
    errores = (
        ollama.ResponseError,
        ollama.RequestError,
        httpx.HTTPError,
        ConnectionError,
    )

    try:
        primero = vectorizar(["gestión de incidentes"], ruta_dim=ruta)
    except errores as exc:
        pytest.skip(f"Ollama/bge-m3 no disponible: {exc}")

    # Un texto -> un vector de dimensión 1024.
    assert len(primero) == 1
    assert len(primero[0]) == DIM_BGE_M3

    textos = [
        "Gestión de incidentes de seguridad de la información",
        "Tratamiento y respuesta ante incidentes de ciberseguridad",
        "Proceso de gestión de incidentes según la norma",
        "Recetas de cocina italiana con tomate y albahaca",
    ]
    vs = vectorizar(textos, ruta_dim=ruta)
    sim_similares = min(
        _coseno(vs[0], vs[1]), _coseno(vs[0], vs[2]), _coseno(vs[1], vs[2])
    )
    sim_no_relacionada = max(
        _coseno(vs[0], vs[3]), _coseno(vs[1], vs[3]), _coseno(vs[2], vs[3])
    )
    assert sim_similares > sim_no_relacionada

    # Cambiar la dimensión persistida -> error claro.
    ruta.write_text(json.dumps({"model": "otro", "dim": 7}), encoding="utf-8")
    with pytest.raises(ValueError, match="Dimensión de embedding inconsistente"):
        vectorizar(["otra frase"], ruta_dim=ruta)
