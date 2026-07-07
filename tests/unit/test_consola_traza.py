"""Pruebas de la captura de traza ReAct y helpers de la consola (reskin).

Criterios:
- ``_GeneradorConTraza`` cumple la firma de ``GenerarPlan``, captura la traza
  estructurada del agente como canal lateral y enriquece el prompt del plan con
  su versión aplanada, sin tocar Ollama ni Chroma (se doblan sus dependencias).
- ``_accion_de`` extrae el nombre de la acción de Opción B del ``command_suggested``.
- ``ACCIONES_B`` expone el catálogo cerrado (lista blanca del selector).
"""

from __future__ import annotations

import pytest

from sgca.agent.orquestador import Investigacion, LlamadaHerramienta
from sgca.agent.triaje import Plan, Triaje
from sgca.services.acciones_b import referencia
from sgca.state import consola as C


def test_generador_con_traza_captura_y_enriquece(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    investigacion = Investigacion(
        respuesta="Resumen de la investigación.",
        pasos=[
            LlamadaHerramienta("get_history", {"incidente_id": 7}, "INC-7: phishing"),
            LlamadaHerramienta("search_rag", {"consulta": "phishing"}, "Norma P-01"),
        ],
        iteraciones=3,
    )
    monkeypatch.setattr(C, "_investigar_estructurado", lambda _desc: investigacion)

    capturado: dict[str, object] = {}

    class _GeneradorFalso:
        def generar(
            self,
            *,
            severidad_base: str,
            descripcion_caso: str,
            iocs: object,
            procedimientos: object,
            contexto_investigacion: str | None = None,
        ) -> Plan:
            capturado["contexto"] = contexto_investigacion
            return Plan(
                triaje=Triaje("high", 7.5, "programada"),
                pasos=(),
                razonamiento="razón",
            )

    monkeypatch.setattr(C, "GeneradorPlan", _GeneradorFalso)

    generador = C._GeneradorConTraza()
    plan = generador(
        severidad_base="high", descripcion_caso="log del caso", procedimientos=()
    )

    # La traza estructurada quedó capturada como canal lateral.
    assert [p.nombre for p in generador.traza] == ["get_history", "search_rag"]
    # El plan se generó (severidad determinista intacta).
    assert plan.triaje.severidad == "high"
    # El contexto enriquecido lleva la respuesta y los hallazgos aplanados.
    contexto = capturado["contexto"]
    assert isinstance(contexto, str)
    assert "Resumen de la investigación." in contexto
    assert "- get_history: INC-7: phishing" in contexto
    assert "- search_rag: Norma P-01" in contexto


def test_generador_sin_agente_no_rompe(monkeypatch: pytest.MonkeyPatch) -> None:
    """Si el agente no está disponible, la traza queda vacía y el contexto es None."""
    monkeypatch.setattr(C, "_investigar_estructurado", lambda _desc: None)

    capturado: dict[str, object] = {}

    class _GeneradorFalso:
        def generar(self, **kwargs: object) -> Plan:
            capturado["contexto"] = kwargs.get("contexto_investigacion")
            return Plan(Triaje("low", 1.5, "programada"), (), "r")

    monkeypatch.setattr(C, "GeneradorPlan", _GeneradorFalso)

    generador = C._GeneradorConTraza()
    generador(severidad_base="low", descripcion_caso="log", procedimientos=())

    assert generador.traza == []
    assert capturado["contexto"] is None


def test_accion_de_extrae_nombre_del_comando() -> None:
    comando = referencia("block_ip", ip="203.0.113.7")
    assert C._accion_de(comando) == "block_ip"


def test_accion_de_tolera_none_y_texto_libre() -> None:
    assert C._accion_de(None) == ""
    assert C._accion_de("") == ""
    # Un comando libre (no-JSON) no revela ninguna acción del catálogo.
    assert C._accion_de("rm -rf /") == ""


def test_catalogo_expuesto_es_lista_blanca() -> None:
    # El selector ofrece EXACTAMENTE acciones del catálogo (incluye reversibles).
    assert "block_ip" in C.ACCIONES_B
    assert "disable_user" in C.ACCIONES_B
    assert "isolate_host" in C.ACCIONES_B
    # Ninguna entrada vacía o de comando libre.
    assert all(nombre and " " not in nombre for nombre in C.ACCIONES_B)
