"""Pruebas de la evidencia y la adjunción de IoCs desde logs (detalle de incidente).

Verifican:
- ``listar_alertas_incidente`` devuelve solo las alertas vinculadas al incidente;
- ``adjuntar_iocs_desde_logs`` extrae los IoCs del lote y los ancla al incidente
  (Regla de Oro), es idempotente (omite valores ya presentes) y los audita.
SQLite real con la base sembrada (usuario actor + reglas para los FK).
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
    RegistroAuditoria,
    ReglaDeteccion,
    Usuario,
)
from sgca.services.incidentes import (
    adjuntar_iocs_desde_logs,
    crear_incidente,
    listar_alertas_incidente,
    listar_iocs,
)


@pytest.fixture
def session(tmp_path: Path) -> Iterator[Session]:
    eng = crear_engine(tmp_path / "inc_logs.db")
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


def _incidente(session: Session, actor_id: int) -> Incidente:
    return crear_incidente(
        session,
        actor_id=actor_id,
        title="Caso",
        description="d",
        severity="high",
        category="intrusion",
        source="consola",
    )


def _alerta(session: Session, incident_id: int | None, resumen: str) -> None:
    session.add(
        AlertaAgente(
            rule_id=1,
            log_source_id=1,
            rule_type="sigma",
            severity="high",
            raw_match='{"CommandLine": "x"}',
            summary=resumen,
            dedup_hash=resumen,
            incident_id=incident_id,
        )
    )
    session.commit()


def test_listar_alertas_incidente_solo_vinculadas(
    session: Session, actor_id: int
) -> None:
    """Devuelve solo las alertas cuyo incident_id coincide."""
    inc = _incidente(session, actor_id)
    session.commit()
    assert inc.id is not None
    _alerta(session, inc.id, "vinculada")
    _alerta(session, None, "suelta")

    alertas = listar_alertas_incidente(session, inc.id)

    assert [a.summary for a in alertas] == ["vinculada"]
    assert alertas[0].raw_match  # trae el fragmento de log


def test_adjuntar_iocs_extrae_y_ancla(session: Session, actor_id: int) -> None:
    """Extrae IP + URL del lote y los ancla al incidente (Regla de Oro)."""
    inc = _incidente(session, actor_id)
    session.commit()
    assert inc.id is not None
    texto = '{"CommandLine": "curl http://evil.test/x 203.0.113.7"}'

    resultado = adjuntar_iocs_desde_logs(
        session, inc.id, actor_id=actor_id, texto=texto
    )

    assert resultado.adjuntados >= 2
    valores = {i.value for i in listar_iocs(session, inc.id)}
    assert "203.0.113.7" in valores
    assert "http://evil.test/x" in valores
    # Cada IoC queda auditado como creado.
    creados = session.exec(
        select(RegistroAuditoria).where(RegistroAuditoria.action == "ioc_creado")
    ).all()
    assert len(creados) >= 2


def test_adjuntar_iocs_idempotente(session: Session, actor_id: int) -> None:
    """Relanzar el mismo lote no duplica: los valores ya presentes se omiten."""
    inc = _incidente(session, actor_id)
    session.commit()
    assert inc.id is not None
    texto = '{"CommandLine": "curl http://evil.test/x 203.0.113.7"}'

    primero = adjuntar_iocs_desde_logs(session, inc.id, actor_id=actor_id, texto=texto)
    segundo = adjuntar_iocs_desde_logs(session, inc.id, actor_id=actor_id, texto=texto)

    assert segundo.adjuntados == 0
    assert segundo.omitidos >= primero.adjuntados
