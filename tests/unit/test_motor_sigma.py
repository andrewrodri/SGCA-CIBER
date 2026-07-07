"""Pruebas del motor de evaluación Sigma en memoria.

Criterio de aceptación:
- un evento malicioso de fixture casa con la regla esperada;
- mil eventos benignos producen cero coincidencias;
- la conversión/compilación de reglas ocurre UNA vez (al cargar), no por evento;
- rendimiento básico (mil eventos por debajo de un umbral generoso);
- una regla con construcción no soportada se omite al cargar, sin abortar.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlmodel import Session, select

from scripts.registrar_reglas import REGLAS_SIGMA_DEFECTO, registrar_reglas
from sgca.core.database import crear_engine, crear_esquema
from sgca.detection.motor_sigma import (
    ReglaNoSoportada,
    _compilar_regla,
    cargar_motor,
)
from sgca.models import ReglaDeteccion

# Raíz del repo (este archivo vive en tests/unit/).
_RAIZ_REPO = Path(__file__).resolve().parents[2]

# Eventos normalizados de fixture (lo que el Vigilante 5.5 entregará al motor).
_EVENTO_WMIC = {
    "Image": r"C:\Windows\System32\wbem\WMIC.exe",
    "CommandLine": 'wmic process call create "calc.exe"',
}
_EVENTO_OUTLOOK = {
    "ParentImage": r"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE",
    "Image": r"C:\Windows\System32\cmd.exe",
    "CommandLine": "cmd /c whoami",
}
_EVENTO_BENIGNO = {
    "Image": r"C:\Windows\explorer.exe",
    "ParentImage": r"C:\Windows\System32\userinit.exe",
    "CommandLine": "explorer.exe",
}


@pytest.fixture
def session(tmp_path: Path) -> Iterator[Session]:
    """BD temporal con las 20 reglas Sigma reales registradas."""
    eng = crear_engine(tmp_path / "motor.db")
    crear_esquema(eng)
    with Session(eng) as s:
        registrar_reglas(s, REGLAS_SIGMA_DEFECTO, repo_raiz=_RAIZ_REPO)
        s.commit()
        yield s


def _id_por_nombre(session: Session, nombre: str) -> int:
    fila = session.exec(
        select(ReglaDeteccion).where(ReglaDeteccion.name == nombre)
    ).one()
    assert fila.id is not None
    return fila.id


# --------------------------------------------------------------------------- #
# Detección positiva.
# --------------------------------------------------------------------------- #
def test_evento_malicioso_casa_regla_esperada(session: Session) -> None:
    motor = cargar_motor(session, raiz=_RAIZ_REPO)
    esperado = _id_por_nombre(session, "Process Creation Attempt via Wmic.EXE")

    coincidencias = motor.evaluar(_EVENTO_WMIC)

    assert esperado in {c.rule_id for c in coincidencias}
    match = next(c for c in coincidencias if c.rule_id == esperado)
    assert match.severity == "medium"
    assert "wmic" in match.raw_match.lower()


def test_condicion_and_con_lista_or(session: Session) -> None:
    """La regla de Outlook (ParentImage AND Image en lista) casa el evento."""
    motor = cargar_motor(session, raiz=_RAIZ_REPO)
    esperado = _id_por_nombre(session, "Suspicious Outlook Child Process")

    coincidencias = motor.evaluar(_EVENTO_OUTLOOK)

    assert esperado in {c.rule_id for c in coincidencias}


# --------------------------------------------------------------------------- #
# Cero falsos positivos y rendimiento.
# --------------------------------------------------------------------------- #
def test_mil_eventos_benignos_cero_coincidencias(session: Session) -> None:
    motor = cargar_motor(session, raiz=_RAIZ_REPO)

    inicio = time.perf_counter()
    total = 0
    for i in range(1000):
        evento = dict(_EVENTO_BENIGNO)
        evento["CommandLine"] = f"explorer.exe /n item{i}"
        total += len(motor.evaluar(evento))
    transcurrido = time.perf_counter() - inicio

    assert total == 0
    # Umbral generoso: mil eventos contra ~20 reglas muy por debajo de 5 s.
    assert transcurrido < 5.0


def test_raw_match_se_trunca(session: Session) -> None:
    motor = cargar_motor(session, raiz=_RAIZ_REPO, limite_raw_match=50)
    evento = dict(_EVENTO_WMIC)
    evento["CommandLine"] = "wmic process call create " + "A" * 5000

    coincidencias = motor.evaluar(evento)

    assert coincidencias
    assert all(len(c.raw_match) <= 50 + len("…[truncado]") for c in coincidencias)
    assert any("truncado" in c.raw_match for c in coincidencias)


# --------------------------------------------------------------------------- #
# Compilación única y degradación honesta.
# --------------------------------------------------------------------------- #
def test_compilacion_unica_reglas_habilitadas(session: Session) -> None:
    """El motor compila solo las reglas habilitadas (una deshabilitada se excluye)."""
    fila = session.exec(select(ReglaDeteccion)).first()
    assert fila is not None
    fila.enabled = False
    session.add(fila)
    session.commit()

    motor = cargar_motor(session, raiz=_RAIZ_REPO)
    total = len(session.exec(select(ReglaDeteccion)).all())
    assert motor.num_reglas == total - 1


_REGLA_KEYWORD = """\
title: Regla por palabra clave (no soportada)
logsource:
    product: windows
    category: process_creation
detection:
    keywords:
        - "algo"
    condition: keywords
level: low
"""


def test_regla_no_soportada_lanza_al_compilar() -> None:
    with pytest.raises(ReglaNoSoportada):
        _compilar_regla(_REGLA_KEYWORD)


def test_regla_no_soportada_se_omite_al_cargar(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Una regla no soportada se omite al cargar el motor, con advertencia."""
    reglas_dir = tmp_path / "rules" / "sigma"
    reglas_dir.mkdir(parents=True)
    (reglas_dir / "keyword.yml").write_text(_REGLA_KEYWORD, encoding="utf-8")

    eng = crear_engine(tmp_path / "motor.db")
    crear_esquema(eng)
    with Session(eng) as s:
        registrar_reglas(s, reglas_dir, repo_raiz=tmp_path)
        s.commit()
        with caplog.at_level(logging.WARNING):
            motor = cargar_motor(s, raiz=tmp_path)

    assert motor.num_reglas == 0
    assert any("omitida" in m for m in caplog.messages)
