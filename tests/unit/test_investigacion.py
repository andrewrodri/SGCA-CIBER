"""Pruebas del puente alerta → incidente → agente.

Criterios de aceptación (con dobles del LLM/RAG, sin Ollama ni Chroma):
- Desde una alerta ``new``: ``investigar`` crea el incidente heredando severidad,
  fuente y fecha, y marca la alerta ``triaged`` con ``reviewed_by``/``incident_id``.
- Recorrido completo alerta → incidente → plan ``suggested`` SIN errores de FK
  (los pasos nacen anclados al ``incident_id`` del incidente recién creado).
- "Falso positivo" deja la alerta ``dismissed`` y el incidente cerrado coherente.
- Transiciones condicionales idempotentes (doble clic rechazado sin efecto).
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlmodel import Session, select

from scripts.sembrar_base import sembrar
from sgca.agent.triaje import PasoSugerido, Plan, Procedimiento, Triaje
from sgca.core.config import config
from sgca.core.database import crear_engine, crear_esquema
from sgca.models import (
    AlertaAgente,
    FuenteLog,
    Incidente,
    RegistroAuditoria,
    ReglaDeteccion,
    Usuario,
)
from sgca.models.enums import EstadoAlerta, EstadoMitigacion
from sgca.services.auditoria import Accion
from sgca.services.consola import analizar_incidente
from sgca.services.incidentes import ESTADO_CERRADO
from sgca.services.investigacion import (
    TransicionAlertaInvalida,
    confirmar_incidente,
    descartar_falso_positivo,
    investigar,
)


@pytest.fixture
def session(tmp_path: Path) -> Iterator[Session]:
    eng = crear_engine(tmp_path / "investigacion.db")
    crear_esquema(eng)
    with Session(eng) as s:
        sembrar(s)  # usuarios de sistema (admin, agent) y catálogo base
        # Filas padre para las FK de AGENT_ALERTS.
        s.add(ReglaDeteccion(name="r", type="sigma", rule_ref="x", severity="high"))
        s.add(FuenteLog(name="f", path="/x", format="json"))
        s.commit()
        yield s


@pytest.fixture
def analista_id(session: Session) -> int:
    usuario = session.exec(
        select(Usuario).where(Usuario.username == config.admin_username)
    ).one()
    assert usuario.id is not None
    return usuario.id


def _alerta(
    session: Session, *, status: EstadoAlerta = EstadoAlerta.NEW
) -> AlertaAgente:
    a = AlertaAgente(
        rule_id=1,
        log_source_id=1,
        rule_type="sigma",
        severity="high",
        raw_match='{"msg": "cifrado masivo de archivos"}',
        summary="Posible ransomware en host-01",
        status=status,
        dedup_hash="h1",
    )
    session.add(a)
    session.commit()
    session.refresh(a)
    return a


def _plan_falso() -> Plan:
    return Plan(
        triaje=Triaje(severidad="high", puntuacion=7.5, recomendacion="programada"),
        pasos=(
            PasoSugerido(1, "Aislar el equipo.", "[Fuente: IR-01, §3]"),
            PasoSugerido(2, "Preservar evidencia.", "[Fuente: IR-02, §1]"),
        ),
        razonamiento="El caso parece ransomware.",
    )


# --------------------------------------------------------------------------- #
# Puente: crear incidente + marcar alerta triaged.
# --------------------------------------------------------------------------- #
def test_investigar_crea_incidente_y_marca_triaged(
    session: Session, analista_id: int
) -> None:
    alerta = _alerta(session)
    assert alerta.id is not None

    incidente = investigar(session, alerta_id=alerta.id, analista_id=analista_id)
    session.commit()

    # Incidente creado heredando de la alerta; título desde el summary (no raw_match).
    assert incidente.id is not None
    assert incidente.title == "Posible ransomware en host-01"
    assert incidente.severity == "high"
    assert incidente.source == "vigilante"
    assert incidente.detected_at == alerta.created_at
    assert incidente.description == alerta.raw_match

    # Alerta marcada triaged, con revisor e incidente enlazado.
    session.refresh(alerta)
    assert alerta.status == EstadoAlerta.TRIAGED
    assert alerta.reviewed_by == analista_id
    assert alerta.incident_id == incidente.id

    # Auditoría del puente.
    acciones = [r.action for r in session.exec(select(RegistroAuditoria)).all()]
    assert Accion.ALERTA_INVESTIGADA in acciones


def test_recorrido_alerta_a_plan_suggested_sin_fk(
    session: Session, analista_id: int
) -> None:
    """Recorrido de la tesis: alerta → incidente → plan suggested, sin fallo de FK."""
    alerta = _alerta(session)
    assert alerta.id is not None

    incidente = investigar(session, alerta_id=alerta.id, analista_id=analista_id)
    assert incidente.id is not None
    resultado = analizar_incidente(
        session,
        incidente_id=incidente.id,
        descripcion=incidente.description,
        severidad_base=incidente.severity,
        recuperar_fn=lambda s, c: (Procedimiento("Proc", "[Fuente: X, §1]"),),
        generar_fn=lambda **_: _plan_falso(),
    )
    session.commit()

    assert len(resultado.pasos) == 2
    assert all(p.status == EstadoMitigacion.SUGGESTED for p in resultado.pasos)
    assert all(p.incident_id == incidente.id for p in resultado.pasos)


def test_investigar_vincula_a_incidente_existente(
    session: Session, analista_id: int
) -> None:
    # Un incidente abierto previo al que vincular la alerta.
    from sgca.services.incidentes import crear_incidente

    previo = crear_incidente(
        session,
        actor_id=analista_id,
        title="Caso en curso",
        description="",
        severity="medium",
        category="deteccion",
        source="manual",
    )
    session.commit()
    alerta = _alerta(session)
    assert alerta.id is not None and previo.id is not None

    incidente = investigar(
        session,
        alerta_id=alerta.id,
        analista_id=analista_id,
        incidente_existente_id=previo.id,
    )
    session.commit()

    assert incidente.id == previo.id
    session.refresh(alerta)
    assert alerta.incident_id == previo.id
    # No se creó un incidente nuevo: solo existe el previo.
    assert len(session.exec(select(Incidente)).all()) == 1


def test_investigar_doble_clic_idempotente(session: Session, analista_id: int) -> None:
    alerta = _alerta(session)
    assert alerta.id is not None

    investigar(session, alerta_id=alerta.id, analista_id=analista_id)
    session.commit()

    # Segundo intento: la alerta ya no está 'new' → rechazado sin efecto.
    with pytest.raises(TransicionAlertaInvalida):
        investigar(session, alerta_id=alerta.id, analista_id=analista_id)
    session.rollback()  # como haría get_session ante la excepción

    # Solo un incidente: el segundo intento no dejó un huérfano.
    assert len(session.exec(select(Incidente)).all()) == 1


# --------------------------------------------------------------------------- #
# Cierres del triaje.
# --------------------------------------------------------------------------- #
def test_confirmar_escala_alerta(session: Session, analista_id: int) -> None:
    alerta = _alerta(session)
    assert alerta.id is not None
    incidente = investigar(session, alerta_id=alerta.id, analista_id=analista_id)
    session.commit()

    confirmar_incidente(session, alerta_id=alerta.id, analista_id=analista_id)
    session.commit()

    session.refresh(alerta)
    assert alerta.status == EstadoAlerta.ESCALATED
    # El incidente sigue abierto para trabajarlo.
    assert incidente.id is not None
    assert session.get(Incidente, incidente.id).status != ESTADO_CERRADO  # type: ignore[union-attr]


def test_falso_positivo_descarta_y_cierra(session: Session, analista_id: int) -> None:
    alerta = _alerta(session)
    assert alerta.id is not None
    incidente = investigar(session, alerta_id=alerta.id, analista_id=analista_id)
    session.commit()

    descartar_falso_positivo(session, alerta_id=alerta.id, analista_id=analista_id)
    session.commit()

    session.refresh(alerta)
    assert alerta.status == EstadoAlerta.DISMISSED
    # Incidente cerrado con causa raíz (alimenta la métrica de la 7.1).
    assert incidente.id is not None
    cerrado = session.get(Incidente, incidente.id)
    assert cerrado is not None
    assert cerrado.status == ESTADO_CERRADO
    assert cerrado.root_cause


def test_confirmar_sin_triaje_rechazado(session: Session, analista_id: int) -> None:
    alerta = _alerta(session)  # sigue 'new', no se investigó
    assert alerta.id is not None
    with pytest.raises(TransicionAlertaInvalida):
        confirmar_incidente(session, alerta_id=alerta.id, analista_id=analista_id)
