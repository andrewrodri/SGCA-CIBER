"""Pruebas de las métricas del tablero.

Escenario sintético del Maestro (3 alertas: 1 escalada y cerrada, 1 descartada,
1 nueva) con timestamps controlados, de modo que cada métrica tiene un valor
calculado A MANO que la prueba verifica exactamente. Sin Reflex, sin red.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlmodel import Session, select

from scripts.sembrar_base import sembrar
from sgca.core.config import config
from sgca.core.database import crear_engine, crear_esquema
from sgca.models import (
    AlertaAgente,
    DocumentoConocimiento,
    FuenteLog,
    Incidente,
    MensajeChat,
    RegistroAuditoria,
    ReglaDeteccion,
    SesionChat,
    Usuario,
)
from sgca.models.enums import EstadoAlerta
from sgca.services import metricas

# Instante base y ayudante para construir marcas de tiempo legibles.
T0 = datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC)


def _h(horas: float) -> datetime:
    return T0 + timedelta(hours=horas)


@pytest.fixture
def session(tmp_path: Path) -> Iterator[Session]:
    eng = crear_engine(tmp_path / "metricas.db")
    crear_esquema(eng)
    with Session(eng) as s:
        sembrar(s)
        # Dos reglas (para la tasa de FP por regla) y una fuente de log.
        s.add(ReglaDeteccion(name="r1", type="sigma", rule_ref="a", severity="high"))
        s.add(ReglaDeteccion(name="r2", type="yara", rule_ref="b", severity="medium"))
        s.add(FuenteLog(name="f", path="/x", format="json"))
        s.commit()
        yield s


@pytest.fixture
def actor_id(session: Session) -> int:
    usuario = session.exec(
        select(Usuario).where(Usuario.username == config.admin_username)
    ).one()
    assert usuario.id is not None
    return usuario.id


def _incidente_cerrado(session: Session, actor_id: int, closed: datetime) -> int:
    inc = Incidente(
        title="inc",
        description="d",
        severity="high",
        status="closed",
        category="deteccion",
        created_by=actor_id,
        source="vigilante",
        closed_at=closed,
    )
    session.add(inc)
    session.commit()
    session.refresh(inc)
    assert inc.id is not None
    return inc.id


def _alerta(
    session: Session,
    *,
    rule_id: int,
    status: EstadoAlerta,
    count: int,
    dedup: str,
    incident_id: int | None = None,
) -> int:
    a = AlertaAgente(
        rule_id=rule_id,
        log_source_id=1,
        rule_type="sigma",
        severity="high",
        raw_match="{}",
        summary="s",
        status=status,
        dedup_hash=dedup,
        count=count,
        created_at=T0,
        incident_id=incident_id,
    )
    session.add(a)
    session.commit()
    session.refresh(a)
    assert a.id is not None
    return a.id


def _auditar(
    session: Session,
    actor_id: int,
    *,
    accion: str,
    entidad: str,
    entidad_id: int,
    cuando: datetime,
) -> None:
    session.add(
        RegistroAuditoria(
            user_id=actor_id,
            action=accion,
            entity_type=entidad,
            entity_id=entidad_id,
            created_at=cuando,
        )
    )
    session.commit()


@pytest.fixture
def escenario(session: Session, actor_id: int) -> Session:
    """Monta el escenario de 3 alertas con timestamps conocidos."""
    # Alerta 1: escalada, incidente cerrado a +10 h, triada a +2 h. count=3.
    inc1 = _incidente_cerrado(session, actor_id, _h(10))
    a1 = _alerta(
        session,
        rule_id=1,
        status=EstadoAlerta.ESCALATED,
        count=3,
        dedup="h1",
        incident_id=inc1,
    )
    _auditar(
        session,
        actor_id,
        accion="alerta_investigada",
        entidad="alerta",
        entidad_id=a1,
        cuando=_h(2),
    )

    # Alerta 2: descartada (FP), incidente cerrado a +5 h, triada a +4 h. count=1.
    inc2 = _incidente_cerrado(session, actor_id, _h(5))
    a2 = _alerta(
        session,
        rule_id=1,
        status=EstadoAlerta.DISMISSED,
        count=1,
        dedup="h2",
        incident_id=inc2,
    )
    _auditar(
        session,
        actor_id,
        accion="alerta_investigada",
        entidad="alerta",
        entidad_id=a2,
        cuando=_h(4),
    )

    # Alerta 3: nueva, sin triaje ni incidente. count=2, regla 2.
    _alerta(session, rule_id=2, status=EstadoAlerta.NEW, count=2, dedup="h3")

    # Pasos de mitigación (solo su rastro de auditoría, sin FK):
    # 100 aprobado sin edición, 101 aprobado con edición, 102 solo sugerido.
    for pid in (100, 101, 102):
        _auditar(
            session,
            actor_id,
            accion="paso_sugerido",
            entidad="paso_mitigacion",
            entidad_id=pid,
            cuando=_h(1),
        )
    for pid in (100, 101):
        _auditar(
            session,
            actor_id,
            accion="mitigacion_aprobada",
            entidad="paso_mitigacion",
            entidad_id=pid,
            cuando=_h(3),
        )
    _auditar(
        session,
        actor_id,
        accion="paso_editado",
        entidad="paso_mitigacion",
        entidad_id=101,
        cuando=_h(2),
    )
    return session


def test_mtta(escenario: Session) -> None:
    # Triadas: alerta 1 a +2 h (7200 s) y alerta 2 a +4 h (14400 s) → media 10800 s.
    assert metricas.mtta_segundos(escenario) == pytest.approx(10800.0)


def test_mttr_excluye_falsos_positivos(escenario: Session) -> None:
    # Solo la alerta 1 (escalada, no descartada, incidente cerrado a +10 h).
    # La alerta 2 está descartada: se excluye aunque su incidente esté cerrado.
    assert metricas.mttr_segundos(escenario) == pytest.approx(36000.0)


def test_tasa_fp_por_regla(escenario: Session) -> None:
    tasas = {t.rule_id: t for t in metricas.tasa_falsos_positivos_por_regla(escenario)}
    assert tasas[1].total == 2 and tasas[1].descartadas == 1
    assert tasas[1].tasa == pytest.approx(0.5)  # regla 1: 1 de 2 descartada
    assert tasas[2].total == 1 and tasas[2].tasa == pytest.approx(0.0)  # regla 2


def test_factor_deduplicacion(escenario: Session) -> None:
    # SUM(count)=3+1+2=6, COUNT=3 → 2.0.
    assert metricas.factor_deduplicacion(escenario) == pytest.approx(2.0)


def test_tasa_aprobacion_sin_edicion(escenario: Session) -> None:
    # 3 sugeridos; solo el 100 se aprobó sin edición (el 101 tiene paso_editado).
    assert metricas.tasa_aprobacion_sin_edicion(escenario) == pytest.approx(1 / 3)


def test_consultas_por_modulo(session: Session, actor_id: int) -> None:
    # 2 consultas en 'analista_tecnico', 1 en 'educativo'; los mensajes del
    # asistente (role='assistant') no cuentan como consulta.
    s1 = SesionChat(user_id=actor_id, module="analista_tecnico")
    s2 = SesionChat(user_id=actor_id, module="educativo")
    session.add(s1)
    session.add(s2)
    session.commit()
    session.refresh(s1)
    session.refresh(s2)
    session.add(MensajeChat(session_id=s1.id, role="user", content="a"))
    session.add(MensajeChat(session_id=s1.id, role="assistant", content="b"))
    session.add(MensajeChat(session_id=s1.id, role="user", content="c"))
    session.add(MensajeChat(session_id=s2.id, role="user", content="d"))
    session.commit()

    consultas = {c.modulo: c.total for c in metricas.consultas_por_modulo(session)}
    assert consultas == {"analista_tecnico": 2, "educativo": 1}


def test_incidentes_por_categoria(session: Session, actor_id: int) -> None:
    for categoria in ("deteccion", "deteccion", "phishing"):
        session.add(
            Incidente(
                title="i",
                description="d",
                severity="high",
                status="open",
                category=categoria,
                created_by=actor_id,
                source="vigilante",
            )
        )
    session.commit()

    categorias = {
        c.categoria: c.total for c in metricas.incidentes_por_categoria(session)
    }
    assert categorias == {"deteccion": 2, "phishing": 1}


def test_evolucion_conocimiento(session: Session) -> None:
    # 2 documentos en enero, 1 en febrero: acumulado 2 y luego 3.
    session.add(
        DocumentoConocimiento(
            title="d1",
            doc_type="pdf",
            source_path="/a",
            version="1",
            checksum="c1",
            role_scope="todos",
            tlp="clear",
            ingested_at=datetime(2026, 1, 5, tzinfo=UTC),
        )
    )
    session.add(
        DocumentoConocimiento(
            title="d2",
            doc_type="pdf",
            source_path="/b",
            version="1",
            checksum="c2",
            role_scope="todos",
            tlp="clear",
            ingested_at=datetime(2026, 1, 20, tzinfo=UTC),
        )
    )
    session.add(
        DocumentoConocimiento(
            title="d3",
            doc_type="pdf",
            source_path="/c",
            version="1",
            checksum="c3",
            role_scope="todos",
            tlp="clear",
            ingested_at=datetime(2026, 2, 10, tzinfo=UTC),
        )
    )
    session.commit()

    puntos = metricas.evolucion_conocimiento(session)
    assert [(p.mes, p.total, p.acumulado) for p in puntos] == [
        ("2026-01", 2, 2),
        ("2026-02", 1, 3),
    ]


def test_resumen_reune_las_cinco(escenario: Session) -> None:
    r = metricas.resumen(escenario)
    assert r.mtta_segundos == pytest.approx(10800.0)
    assert r.mttr_segundos == pytest.approx(36000.0)
    assert r.factor_deduplicacion == pytest.approx(2.0)
    assert r.tasa_aprobacion_sin_edicion == pytest.approx(1 / 3)
    assert len(r.fp_por_regla) == 2
    # Los tres gráficos adicionales están presentes en el resumen (aunque el
    # escenario no siembra chat ni conocimiento, la lista existe y no rompe).
    assert r.consultas_por_modulo == []
    assert r.incidentes_por_categoria == [
        metricas.IncidentePorCategoria(categoria="deteccion", total=2)
    ]
    assert r.evolucion_conocimiento == []


def test_sin_datos_no_rompe(session: Session) -> None:
    # Base recién sembrada, sin alertas: escalares en 0 y medias en None.
    assert metricas.mtta_segundos(session) is None
    assert metricas.mttr_segundos(session) is None
    assert metricas.factor_deduplicacion(session) == 0.0
    assert metricas.tasa_aprobacion_sin_edicion(session) == 0.0
    assert metricas.tasa_falsos_positivos_por_regla(session) == []
    assert metricas.consultas_por_modulo(session) == []
    assert metricas.incidentes_por_categoria(session) == []
    assert metricas.evolucion_conocimiento(session) == []
