"""Pruebas del sembrador de la alerta de demostración (herramienta de pruebas).

Criterio: en una pasada deja registrada la regla Sigma, la fuente de log y la
línea que la dispara; el motor Sigma compila esa regla y casa el evento; y correr
dos veces no duplica reglas ni fuentes (idempotencia).
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlmodel import Session, select

from scripts.sembrar_demo_alerta import (
    _ARCHIVO_LOG,
    _ARCHIVO_REGLA,
    _EVENTO_DEMO,
    _NOMBRE_FUENTE,
    sembrar_demo,
)
from sgca.core.database import crear_engine, crear_esquema
from sgca.detection.motor_sigma import cargar_motor
from sgca.models import FuenteLog, ReglaDeteccion


@pytest.fixture
def session(tmp_path: Path) -> Iterator[Session]:
    eng = crear_engine(tmp_path / "demo.db")
    crear_esquema(eng)
    with Session(eng) as s:
        yield s


def test_siembra_regla_fuente_y_linea(session: Session, tmp_path: Path) -> None:
    sembrar_demo(session, raiz=tmp_path)
    session.commit()

    regla = session.exec(
        select(ReglaDeteccion).where(ReglaDeteccion.type == "sigma")
    ).one()
    assert regla.enabled is True
    assert regla.rule_ref == _ARCHIVO_REGLA.as_posix()
    assert (tmp_path / _ARCHIVO_REGLA).exists()

    fuente = session.exec(
        select(FuenteLog).where(FuenteLog.name == _NOMBRE_FUENTE)
    ).one()
    assert fuente.enabled is True
    assert fuente.format == "json"
    assert fuente.path == _ARCHIVO_LOG.as_posix()

    contenido = (tmp_path / _ARCHIVO_LOG).read_text(encoding="utf-8")
    assert "prueba_alerta" in contenido


def test_la_regla_demo_casa_el_evento(session: Session, tmp_path: Path) -> None:
    """End-to-end: el motor Sigma compila la regla sembrada y casa el evento."""
    sembrar_demo(session, raiz=tmp_path)
    session.commit()

    motor = cargar_motor(session, raiz=tmp_path)
    coincidencias = motor.evaluar(dict(_EVENTO_DEMO))
    assert len(coincidencias) == 1


def test_idempotente(session: Session, tmp_path: Path) -> None:
    sembrar_demo(session, raiz=tmp_path)
    session.commit()
    sembrar_demo(session, raiz=tmp_path)
    session.commit()

    assert len(session.exec(select(ReglaDeteccion)).all()) == 1
    assert len(session.exec(select(FuenteLog)).all()) == 1
