"""Pruebas de la siembra inicial.

Verifica que la siembra es idempotente (dos ejecuciones dejan los mismos
conteos) y que el usuario de sistema 'agent' existe con is_system=True (y, como
refuerzo del contrato, is_active=False).
"""

from collections.abc import Iterator

import pytest
from sqlmodel import Session, func, select

from scripts.sembrar_base import sembrar
from sgca.core.database import crear_engine, crear_esquema
from sgca.models import Permiso, Rol, RolPermiso, Usuario


@pytest.fixture
def session(tmp_path) -> Iterator[Session]:
    eng = crear_engine(tmp_path / "siembra.db")
    crear_esquema(eng)
    with Session(eng) as s:
        yield s


def _conteos(s: Session) -> dict[str, int]:
    return {
        "roles": s.exec(select(func.count()).select_from(Rol)).one(),
        "permisos": s.exec(select(func.count()).select_from(Permiso)).one(),
        "rol_permisos": s.exec(select(func.count()).select_from(RolPermiso)).one(),
        "usuarios": s.exec(select(func.count()).select_from(Usuario)).one(),
    }


def test_sembrado_es_idempotente(session: Session) -> None:
    sembrar(session)
    session.commit()
    primera = _conteos(session)

    sembrar(session)
    session.commit()
    segunda = _conteos(session)

    assert primera == segunda, f"la siembra no es idempotente: {primera} != {segunda}"
    # Conteos esperados de la definición declarativa.
    assert primera["roles"] == 3
    assert primera["usuarios"] == 2  # admin + agent


def test_usuario_agent_es_de_sistema(session: Session) -> None:
    sembrar(session)
    session.commit()
    agent = session.exec(select(Usuario).where(Usuario.username == "agent")).one()
    assert agent.is_system is True
    assert agent.is_active is False
