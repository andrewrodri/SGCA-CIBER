"""Pruebas del resumen del Panel del analista (``services.panel``).

Verifican los tres contadores agregados (incidentes abiertos, alertas sin triar,
pasos por ejecutar) y que las últimas filas se devuelven en orden descendente y
filtradas (solo alertas abiertas). SQLite real con la base sembrada (para el
usuario actor de los FK) y filas insertadas a mano.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlmodel import Session, select

from scripts.sembrar_base import sembrar
from sgca.core.config import config
from sgca.core.database import crear_engine, crear_esquema
from sgca.models import (
    AlertaAgente,
    FuenteLog,
    Incidente,
    PasoMitigacion,
    ReglaDeteccion,
    Usuario,
)
from sgca.models.enums import EstadoAlerta, EstadoMitigacion
from sgca.services.panel import resumen_panel


@pytest.fixture
def session(tmp_path: Path) -> Iterator[Session]:
    eng = crear_engine(tmp_path / "panel.db")
    crear_esquema(eng)
    with Session(eng) as s:
        sembrar(s)
        s.add(ReglaDeteccion(name="r", type="sigma", rule_ref="x", severity="high"))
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


def _incidente(session: Session, actor_id: int, *, status: str) -> Incidente:
    inc = Incidente(
        title=f"caso {status}",
        description="d",
        severity="high",
        status=status,
        category="intrusion",
        created_by=actor_id,
        source="siem",
    )
    session.add(inc)
    session.commit()
    return inc


def _alerta(session: Session, resumen: str, *, status: EstadoAlerta) -> None:
    session.add(
        AlertaAgente(
            rule_id=1,
            log_source_id=1,
            rule_type="sigma",
            severity="high",
            raw_match="{}",
            summary=resumen,
            status=status,
            dedup_hash=resumen,
        )
    )
    session.commit()


def _paso(session: Session, incidente_id: int, *, status: EstadoMitigacion) -> None:
    session.add(
        PasoMitigacion(
            incident_id=incidente_id,
            step_order=1,
            description="paso",
            status=status,
        )
    )
    session.commit()


def test_contadores_agregados(session: Session, actor_id: int) -> None:
    """Cuenta abiertos (open+escalated), alertas new y pasos approved."""
    abierto = _incidente(session, actor_id, status="open")
    _incidente(session, actor_id, status="escalated")
    _incidente(session, actor_id, status="closed")  # no cuenta
    _alerta(session, "a1", status=EstadoAlerta.NEW)
    _alerta(session, "a2", status=EstadoAlerta.NEW)
    _alerta(session, "a3", status=EstadoAlerta.TRIAGED)  # no cuenta (ya triada)
    assert abierto.id is not None
    _paso(session, abierto.id, status=EstadoMitigacion.APPROVED)
    _paso(session, abierto.id, status=EstadoMitigacion.SUGGESTED)  # no cuenta

    resumen = resumen_panel(session)

    assert resumen.incidentes_abiertos == 2
    assert resumen.alertas_sin_triar == 2
    assert resumen.pasos_por_ejecutar == 1


def test_ultimas_filas_orden_y_filtro(session: Session, actor_id: int) -> None:
    """Últimos incidentes en orden desc; alertas solo abiertas (new/triaged)."""
    _incidente(session, actor_id, status="open")
    ultimo = _incidente(session, actor_id, status="open")
    _alerta(session, "abierta", status=EstadoAlerta.NEW)
    _alerta(session, "descartada", status=EstadoAlerta.DISMISSED)

    resumen = resumen_panel(session)

    assert resumen.ultimos_incidentes[0].id == ultimo.id
    resumenes = {a.summary for a in resumen.ultimas_alertas}
    assert "abierta" in resumenes
    assert "descartada" not in resumenes


def test_limite_recorta(session: Session, actor_id: int) -> None:
    """El parámetro ``limite`` recorta las listas de últimas filas."""
    for _ in range(5):
        _incidente(session, actor_id, status="open")

    resumen = resumen_panel(session, limite=3)

    assert len(resumen.ultimos_incidentes) == 3
