"""Pruebas de integración del Vigilante.

Filesystem + SQLite reales, sin Ollama ni web. Cubren el criterio de aceptación:
- detección e2e al inyectar una línea maliciosa;
- ráfaga de 1000 líneas idénticas → UNA alerta con count=1000;
- caída/reinicio simulado entre lotes → sin pérdida ni duplicado (offset persistido);
- rotación de log (archivo encoge) → offset reiniciado y línea nueva detectada;
- carpeta vigilada → archivo malicioso nuevo detectado por YARA.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlmodel import Session, select

from scripts.registrar_reglas import (
    REGLAS_SIGMA_DEFECTO,
    registrar_firmas_yara,
    registrar_reglas,
)
from sgca.core.database import crear_engine, crear_esquema
from sgca.detection.motor_sigma import cargar_motor
from sgca.detection.motor_yara import cargar_motor_yara
from sgca.detection.vigilante import Vigilante
from sgca.models import AlertaAgente, FuenteLog

_RAIZ_REPO = Path(__file__).resolve().parents[2]

# Evento Sysmon-like que dispara la regla de wmic (product=windows, proc_creation).
_LINEA_MALICIOSA = json.dumps(
    {
        "Image": r"C:\Windows\System32\wbem\WMIC.exe",
        "CommandLine": 'wmic process call create "calc.exe"',
    }
)
_LINEA_BENIGNA = json.dumps(
    {"Image": r"C:\Windows\explorer.exe", "CommandLine": "explorer.exe"}
)


@pytest.fixture
def session(tmp_path: Path) -> Iterator[Session]:
    eng = crear_engine(tmp_path / "vig.db")
    crear_esquema(eng)
    with Session(eng) as s:
        registrar_reglas(s, REGLAS_SIGMA_DEFECTO, repo_raiz=_RAIZ_REPO)
        s.commit()
        yield s


def _fuente_archivo(session: Session, ruta: Path) -> int:
    fuente = FuenteLog(name="sysmon", path=str(ruta), format="json", enabled=True)
    session.add(fuente)
    session.commit()
    assert fuente.id is not None
    return fuente.id


def _vigilante(session: Session) -> Vigilante:
    return Vigilante(
        session, cargar_motor(session, raiz=_RAIZ_REPO), cargar_motor_yara(session)
    )


# --------------------------------------------------------------------------- #
# Detección e2e.
# --------------------------------------------------------------------------- #
def test_deteccion_e2e(session: Session, tmp_path: Path) -> None:
    log = tmp_path / "sysmon.log"
    log.write_text(_LINEA_MALICIOSA + "\n", encoding="utf-8")
    _fuente_archivo(session, log)

    alertas = _vigilante(session).procesar_una_vez()

    assert alertas == 1
    fila = session.exec(select(AlertaAgente)).one()
    assert fila.rule_type == "sigma"
    assert fila.count == 1
    assert fila.status == "new"


def test_linea_benigna_no_alerta(session: Session, tmp_path: Path) -> None:
    log = tmp_path / "sysmon.log"
    log.write_text(_LINEA_BENIGNA + "\n", encoding="utf-8")
    _fuente_archivo(session, log)

    assert _vigilante(session).procesar_una_vez() == 0
    assert session.exec(select(AlertaAgente)).all() == []


# --------------------------------------------------------------------------- #
# Deduplicación de ráfaga.
# --------------------------------------------------------------------------- #
def test_rafaga_mil_lineas_una_alerta_count_1000(
    session: Session, tmp_path: Path
) -> None:
    log = tmp_path / "sysmon.log"
    log.write_text((_LINEA_MALICIOSA + "\n") * 1000, encoding="utf-8")
    _fuente_archivo(session, log)

    _vigilante(session).procesar_una_vez()

    fila = session.exec(select(AlertaAgente)).one()  # exactamente UNA alerta
    assert fila.count == 1000


# --------------------------------------------------------------------------- #
# Exactamente-una-vez: offset persiste, no se reprocesa.
# --------------------------------------------------------------------------- #
def test_reinicio_no_reprocesa_ni_duplica(session: Session, tmp_path: Path) -> None:
    log = tmp_path / "sysmon.log"
    log.write_text(_LINEA_MALICIOSA + "\n", encoding="utf-8")
    fuente_id = _fuente_archivo(session, log)

    _vigilante(session).procesar_una_vez()
    offset_tras_lote = session.get(FuenteLog, fuente_id).last_offset  # type: ignore[union-attr]
    assert offset_tras_lote > 0

    # "Reinicio": un Vigilante nuevo (estado en memoria vacío) relee desde la BD.
    total = _vigilante(session).procesar_una_vez()

    assert total == 0  # nada nuevo que procesar
    fila = session.exec(select(AlertaAgente)).one()
    assert fila.count == 1  # sin duplicar


def test_lineas_nuevas_incrementales(session: Session, tmp_path: Path) -> None:
    log = tmp_path / "sysmon.log"
    log.write_text(_LINEA_MALICIOSA + "\n", encoding="utf-8")
    _fuente_archivo(session, log)

    vig = _vigilante(session)
    vig.procesar_una_vez()
    # Anexa otra línea idéntica: el mismo Vigilante solo lee lo nuevo.
    with log.open("a", encoding="utf-8") as f:
        f.write(_LINEA_MALICIOSA + "\n")
    vig.procesar_una_vez()

    fila = session.exec(select(AlertaAgente)).one()
    assert fila.count == 2


# --------------------------------------------------------------------------- #
# Rotación de log.
# --------------------------------------------------------------------------- #
def test_rotacion_reinicia_offset(session: Session, tmp_path: Path) -> None:
    log = tmp_path / "sysmon.log"
    log.write_text((_LINEA_BENIGNA + "\n") * 5, encoding="utf-8")
    _fuente_archivo(session, log)

    vig = _vigilante(session)
    vig.procesar_una_vez()  # avanza el offset leyendo líneas benignas

    # Rotación: el archivo se reemplaza por uno más pequeño con una línea nueva.
    log.write_text(_LINEA_MALICIOSA + "\n", encoding="utf-8")
    vig.procesar_una_vez()

    fila = session.exec(select(AlertaAgente)).one()
    assert fila.count == 1  # la línea del archivo rotado se detectó


# --------------------------------------------------------------------------- #
# Carpeta vigilada con YARA.
# --------------------------------------------------------------------------- #
_FIRMA_YARA = """\
rule SGCA_Vig_Test
{
    strings:
        $m = "cadena_maliciosa_sgca"
    condition:
        $m
}
"""


def test_carpeta_vigilada_yara(tmp_path: Path) -> None:
    # BD propia con una firma YARA registrada (no las reglas Sigma).
    reglas_dir = tmp_path / "rules" / "yara"
    reglas_dir.mkdir(parents=True)
    (reglas_dir / "vig.yar").write_text(_FIRMA_YARA, encoding="utf-8")

    eng = crear_engine(tmp_path / "vig.db")
    crear_esquema(eng)
    carpeta = tmp_path / "cuarentena"
    carpeta.mkdir()
    with Session(eng) as s:
        registrar_firmas_yara(s, reglas_dir, repo_raiz=tmp_path)
        fuente = FuenteLog(name="drop", path=str(carpeta), format="dir", enabled=True)
        s.add(fuente)
        s.commit()

        vig = Vigilante(
            s,
            cargar_motor(s, raiz=tmp_path),
            cargar_motor_yara(s, raiz=tmp_path),
        )
        # Un archivo nuevo malicioso aparece en la carpeta.
        (carpeta / "muestra.bin").write_bytes(b"contiene cadena_maliciosa_sgca")
        total = vig.procesar_una_vez()

        assert total == 1
        fila = s.exec(select(AlertaAgente)).one()
        assert fila.rule_type == "yara"
