"""Prueba de concurrencia.

Lanza un hilo escritor (inserciones continuas) y un hilo lector durante varios
segundos sobre un motor configurado con WAL + busy_timeout, y verifica:
- cero errores de bloqueo ("database is locked") ni cualquier otra excepción;
- que el modo de journal efectivo es 'wal'.

Usa FuenteLog porque no tiene claves foráneas (foreign_keys=ON está activo) ni
restricciones de unicidad, lo que permite inserciones masivas sin conflictos
ajenos al objetivo de la prueba.
"""

import threading
import time

import pytest
from sqlalchemy.engine import Engine
from sqlmodel import Session, select

from sgca.core.database import crear_engine, crear_esquema
from sgca.models import FuenteLog

DURACION_S = 3.0


@pytest.fixture
def motor(tmp_path) -> Engine:
    """Motor SQLite real (con PRAGMAs) sobre archivo temporal, esquema creado."""
    eng = crear_engine(tmp_path / "concurrencia.db")
    crear_esquema(eng)
    return eng


def test_lectura_y_escritura_concurrentes_sin_bloqueo(motor: Engine) -> None:
    errores: list[tuple[str, str]] = []
    parar = threading.Event()

    def escritor() -> None:
        i = 0
        try:
            while not parar.is_set():
                with Session(motor) as s:
                    s.add(FuenteLog(name=f"src{i}", path="/var/log/x", format="raw"))
                    s.commit()
                i += 1
        except Exception as exc:
            errores.append(("escritor", repr(exc)))

    def lector() -> None:
        try:
            while not parar.is_set():
                with Session(motor) as s:
                    s.exec(select(FuenteLog)).all()
        except Exception as exc:
            errores.append(("lector", repr(exc)))

    hilos = [threading.Thread(target=escritor), threading.Thread(target=lector)]
    for h in hilos:
        h.start()
    time.sleep(DURACION_S)
    parar.set()
    for h in hilos:
        h.join(timeout=10)

    assert not errores, f"errores de concurrencia: {errores}"

    # Se escribió de verdad durante la ventana de concurrencia.
    with Session(motor) as s:
        assert len(s.exec(select(FuenteLog)).all()) > 0


def test_journal_mode_es_wal(motor: Engine) -> None:
    with motor.connect() as conn:
        modo = conn.exec_driver_sql("PRAGMA journal_mode").scalar()
    assert modo == "wal"
