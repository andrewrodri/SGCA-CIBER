"""Pruebas del asistente técnico del analista (RAG + herramientas, lazo ReAct).

Criterios:
- ``responder_analista`` corre el lazo del ``Orquestador`` y PROYECTA su traza
  (nombre + argumentos JSON + resultado recortado) sin tocar Ollama ni la BD (se
  dobla el ``Orquestador``).
- Los helpers de formato recortan resultados largos y omiten argumentos vacíos.
"""

from __future__ import annotations

import pytest

from sgca.agent.orquestador import Investigacion, LlamadaHerramienta
from sgca.state import analista_chat as A


def test_responder_analista_proyecta_la_traza(monkeypatch: pytest.MonkeyPatch) -> None:
    investigacion = Investigacion(
        respuesta="La IP 1.2.3.4 aparece como maliciosa.",
        pasos=[
            LlamadaHerramienta("lookup_ioc", {"valor": "1.2.3.4"}, "malicioso (95%)"),
            LlamadaHerramienta("get_history", {}, "sin incidentes previos"),
        ],
        iteraciones=2,
    )

    class _OrquestadorFalso:
        def __init__(self, *args: object, **kwargs: object) -> None: ...

        def investigar(
            self, consulta: str, *, contexto: str | None = None
        ) -> Investigacion:
            return investigacion

    monkeypatch.setattr("sgca.agent.orquestador.Orquestador", _OrquestadorFalso)

    texto, pasos = A.responder_analista("¿es maliciosa la IP 1.2.3.4?")

    assert texto == "La IP 1.2.3.4 aparece como maliciosa."
    assert [p.nombre for p in pasos] == ["lookup_ioc", "get_history"]
    # Argumentos serializados a JSON; los vacíos quedan como cadena vacía.
    assert pasos[0].argumentos == '{"valor": "1.2.3.4"}'
    assert pasos[1].argumentos == ""
    assert pasos[0].resultado == "malicioso (95%)"


def test_responder_analista_sin_herramientas() -> None:
    """Sin traza (respuesta directa): igualmente devuelve el texto y lista vacía."""

    investigacion = Investigacion(
        respuesta="Respuesta directa.", pasos=[], iteraciones=1
    )

    class _OrquestadorFalso:
        def __init__(self, *args: object, **kwargs: object) -> None: ...

        def investigar(self, consulta: str, **_: object) -> Investigacion:
            return investigacion

    import sgca.agent.orquestador as orq

    orig = orq.Orquestador
    orq.Orquestador = _OrquestadorFalso  # type: ignore[misc,assignment]
    try:
        texto, pasos = A.responder_analista("consulta general")
    finally:
        orq.Orquestador = orig  # type: ignore[misc]

    assert texto == "Respuesta directa."
    assert pasos == []


def test_recortar_trunca_resultados_largos() -> None:
    largo = "x" * 500
    recortado = A._recortar(largo, limite=100)
    assert len(recortado) <= 101  # 100 + el carácter de elipsis
    assert recortado.endswith("…")


def test_resumen_argumentos_vacio() -> None:
    assert A._resumen_argumentos({}) == ""
    assert A._resumen_argumentos({"k": "v"}) == '{"k": "v"}'
