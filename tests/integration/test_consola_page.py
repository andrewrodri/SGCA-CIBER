"""Integración de la Consola del Analista.

- La página se construye sin error.
- ``ConsolaState.cargar`` recarga los pasos DESDE LA BASE (primitiva de
  tolerancia a reconexión de la ), repuntando el motor global como en
  ``test_incidentes_page``.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from unittest.mock import patch

import pytest
import reflex as rx
from sqlmodel import Session, select

from scripts.sembrar_base import sembrar
from sgca.agent.triaje import PasoSugerido
from sgca.core.config import config
from sgca.core.database import crear_engine, crear_esquema, get_session
from sgca.models import Usuario
from sgca.pages.consola import consola_page
from sgca.services.incidentes import crear_incidente
from sgca.services.mitigaciones import persistir_plan
from sgca.state.consola import ConsolaState


@pytest.fixture
def bd_temp(tmp_path: Path) -> Iterator[int]:
    eng = crear_engine(tmp_path / "consola_page.db")
    crear_esquema(eng)
    with Session(eng) as s:
        sembrar(s)
        s.commit()
        usuario = s.exec(
            select(Usuario).where(Usuario.username == config.admin_username)
        ).one()
        assert usuario.id is not None
        user_id = usuario.id
    with patch("sgca.core.database.engine", eng):
        yield user_id


def _estado() -> ConsolaState:
    return ConsolaState(_reflex_internal_init=True)  # type: ignore[call-arg]


def test_pagina_se_construye() -> None:
    assert isinstance(consola_page(), rx.Component)


def test_cargar_recarga_pasos_desde_bd(bd_temp: int) -> None:
    actor_id = bd_temp
    with get_session() as db:
        inc = crear_incidente(
            db,
            actor_id=actor_id,
            title="Caso",
            description="log",
            severity="high",
            category="triaje",
            source="consola",
        )
        incidente_id = inc.id
        assert incidente_id is not None
        persistir_plan(
            db,
            incidente_id,
            (
                PasoSugerido(1, "Aislar.", "[Fuente: IR-01, §3]"),
                PasoSugerido(2, "Preservar.", "[Fuente: IR-02, §1]"),
            ),
        )

    estado = _estado()
    estado.incidente_id = incidente_id
    estado.cargar()

    assert [p.orden for p in estado.pasos] == [1, 2]
    assert all(p.status == "suggested" for p in estado.pasos)
    # La cita del procedimiento se separa de la descripción y va al chip "Ref:".
    assert estado.pasos[0].descripcion == "Aislar."
    assert "IR-01" in estado.pasos[0].referencia_fuente


# --------------------------------------------------------------------------- #
# Auditoría 360: los manejadores pesados NO deben bloquear el bucle de eventos.
# --------------------------------------------------------------------------- #
def test_manejadores_pesados_no_bloquean_el_bucle() -> None:
    """Los manejadores pesados NO deben llamar al LLM en línea en el bucle.

    - ``investigar`` (Generar Flujo) es una TAREA DE FONDO (``background=True``):
      corrutina marcada como tal, que corre el trabajo en hilos y sobrevive a una
      caída del WebSocket (el cold-load del 7B; ver ``ollama-cold-load``). Si
      alguien la revierte a un evento normal, vuelve el bug del "segundo clic".
    - ``investigar_alerta`` es TAREA DE FONDO (``background=True``) y async
      generator (``yield rx.redirect`` + to_thread): comparte la misma fase de
      agente que ``investigar`` (30-60 s con el 7B), así que también debe
      sobrevivir a la caída del socket. Un evento normal se cancelaba a mitad y
      dejaba la consola vacía ("nunca investiga, solo se va a la consola").

    En ambos casos: async (nunca una corrutina síncrona con el LLM en línea).
    """
    import inspect

    fn_inv = getattr(ConsolaState.investigar, "fn", ConsolaState.investigar)
    assert inspect.iscoroutinefunction(fn_inv), "investigar debe ser async"
    assert getattr(fn_inv, "_reflex_background_task", False) is True, (
        "investigar debe ser @rx.event(background=True) para sobrevivir la caída "
        "del socket durante la carga del 7B"
    )

    fn_alerta = getattr(
        ConsolaState.investigar_alerta, "fn", ConsolaState.investigar_alerta
    )
    assert inspect.isasyncgenfunction(fn_alerta), (
        "investigar_alerta debe ser async generator (yield + to_thread)"
    )
    assert getattr(fn_alerta, "_reflex_background_task", False) is True, (
        "investigar_alerta debe ser @rx.event(background=True): comparte la fase "
        "del agente con investigar y debe sobrevivir la caída del socket"
    )
