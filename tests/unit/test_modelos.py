"""Pruebas de los modelos.

Verifica que se crean las 15 tablas y, sobre todo, el comportamiento del índice
único PARCIAL de AGENT_ALERTS: rechaza duplicados de dedup_hash mientras la
alerta está ABIERTA (new/triaged) y permite reutilizar el hash si la previa
quedó cerrada (dismissed).

Nota: en la  no está activado foreign_keys=ON (eso es la 1.2), por lo
que se usan rule_id/log_source_id dummy sin filas reales; el test se centra en
el índice parcial, no en la integridad referencial.
"""

import pytest
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, SQLModel, create_engine, select

from sgca.core.database import crear_esquema
from sgca.models import AlertaAgente, EstadoAlerta


@pytest.fixture
def motor(tmp_path) -> Engine:
    """Motor SQLite sobre archivo temporal con el esquema e índice ya creados."""
    eng = create_engine(f"sqlite:///{tmp_path / 'test.db'}")
    crear_esquema(eng)
    return eng


def _alerta(dedup_hash: str, status: EstadoAlerta) -> AlertaAgente:
    """Construye una alerta con datos dummy explícitos (campos obligatorios)."""
    return AlertaAgente(
        rule_id=1,
        log_source_id=1,
        rule_type="sigma",
        severity="high",
        raw_match="evidencia",
        summary="resumen",
        dedup_hash=dedup_hash,
        status=status,
    )


def test_se_crean_las_15_tablas(motor: Engine) -> None:
    assert len(SQLModel.metadata.tables) == 15


def test_indice_parcial_rechaza_duplicado_en_new(motor: Engine) -> None:
    """Dos alertas ABIERTAS (new) con el mismo dedup_hash no pueden coexistir."""
    with Session(motor) as s:
        s.add(_alerta("X", EstadoAlerta.NEW))
        s.commit()
        s.add(_alerta("X", EstadoAlerta.NEW))
        with pytest.raises(IntegrityError):
            s.commit()


def test_indice_parcial_rechaza_duplicado_en_triaged(motor: Engine) -> None:
    """'triaged' también es estado abierto: igual rechaza el duplicado."""
    with Session(motor) as s:
        s.add(_alerta("Z", EstadoAlerta.NEW))
        s.commit()
        s.add(_alerta("Z", EstadoAlerta.TRIAGED))
        with pytest.raises(IntegrityError):
            s.commit()


def test_hash_reutilizable_si_la_previa_esta_dismissed(motor: Engine) -> None:
    """Si la alerta previa pasa a 'dismissed', el hash puede volver a usarse."""
    with Session(motor) as s:
        a = _alerta("Y", EstadoAlerta.NEW)
        s.add(a)
        s.commit()
        a.status = EstadoAlerta.DISMISSED  # se cierra -> sale del índice parcial
        s.add(a)
        s.commit()
        s.add(_alerta("Y", EstadoAlerta.NEW))
        s.commit()  # NO debe lanzar: solo hay una alerta abierta con hash 'Y'

        abiertas = s.exec(
            select(AlertaAgente).where(
                AlertaAgente.dedup_hash == "Y",
                AlertaAgente.status == EstadoAlerta.NEW,
            )
        ).all()
        assert len(abiertas) == 1
