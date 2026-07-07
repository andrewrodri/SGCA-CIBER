"""Pruebas del motor de políticas del agente.

Criterio de aceptación: el agente no puede ejecutar nada fuera de la lista
blanca; las 7 herramientas canónicas están permitidas; las acciones mutantes
y desconocidas son denegadas.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from sgca.agent.herramientas import NOMBRES_CANONICOS
from sgca.agent.politicas import (
    Decision,
    EjecutorHerramienta,
    MotorPoliticas,
    PermisoDenegado,
)


@pytest.fixture
def motor() -> MotorPoliticas:
    return MotorPoliticas()


# --------------------------------------------------------------------------- #
# Criterio de aceptación principal: nada fuera de la lista blanca pasa.
# --------------------------------------------------------------------------- #


def test_herramienta_desconocida_denegada(motor: MotorPoliticas) -> None:
    dec = motor.evaluar("ejecutar_comando")
    assert not dec.permitido
    assert "ejecutar_comando" in dec.razon


def test_cadena_vacia_denegada(motor: MotorPoliticas) -> None:
    dec = motor.evaluar("")
    assert not dec.permitido


def test_verbo_mutante_directo_denegado(motor: MotorPoliticas) -> None:
    """Nombres que contienen verbos de ejecución se deniegan aunque suenen útiles."""
    for nombre in ("delete_logs", "execute_step", "run_playbook", "block_ip"):
        dec = motor.evaluar(nombre)
        assert not dec.permitido, f"'{nombre}' debería estar denegado"


def test_todas_las_canonicas_permitidas(motor: MotorPoliticas) -> None:
    """Criterio de aceptación: las 7 herramientas del catálogo pasan la política."""
    for nombre in NOMBRES_CANONICOS:
        dec = motor.evaluar(nombre)
        assert dec.permitido, f"'{nombre}' debería estar permitida: {dec.razon}"


def test_decision_es_dataclass_inmutable(motor: MotorPoliticas) -> None:
    dec = motor.evaluar("search_rag")
    assert isinstance(dec, Decision)
    with pytest.raises(AttributeError):
        dec.permitido = False  # type: ignore[misc]


# --------------------------------------------------------------------------- #
# verificar_sugerencia: solo 'suggested' es el estado inicial del agente.
# --------------------------------------------------------------------------- #


def test_verificar_sugerencia_acepta_suggested() -> None:
    assert MotorPoliticas.verificar_sugerencia("suggested") is True


def test_verificar_sugerencia_rechaza_otros_estados() -> None:
    for estado in ("approved", "executed", "rejected", "", "SUGGESTED"):
        assert MotorPoliticas.verificar_sugerencia(estado) is False, estado


# --------------------------------------------------------------------------- #
# EjecutorHerramienta: política como primera barrera antes de invocar.
# --------------------------------------------------------------------------- #


def test_ejecutor_deniega_herramienta_fuera_de_lista() -> None:
    ej = EjecutorHerramienta()
    with pytest.raises(PermisoDenegado, match="catálogo"):
        ej.ejecutar("rm_rf_slash")


def test_ejecutor_deniega_accion_mutante() -> None:
    ej = EjecutorHerramienta()
    with pytest.raises(PermisoDenegado):
        ej.ejecutar("delete_everything")


def test_ejecutor_permite_e_invoca_herramienta_de_lectura(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """La herramienta supera la política y se ejecuta, devolviendo un dict.

    ``get_session`` se apunta a una base temporal vacía: ``lookup_ioc`` corre de
    verdad (solo lectura) y devuelve su diccionario estructurado.
    """
    from contextlib import contextmanager

    from sqlmodel import Session

    from sgca.agent import herramientas
    from sgca.core.database import crear_engine, crear_esquema

    eng = crear_engine(tmp_path / "politicas.db")
    crear_esquema(eng)

    @contextmanager
    def _sesion() -> Iterator[Session]:
        with Session(eng) as s:
            yield s

    monkeypatch.setattr(herramientas, "get_session", _sesion)

    ej = EjecutorHerramienta()
    resultado = ej.ejecutar("lookup_ioc", valor="203.0.113.7")
    assert resultado == {"resultado": "IoC no registrado localmente"}
