"""Pruebas del servicio de auditoría.

- La fila queda con todos los campos.
- Acción y auditoría comparten transacción: si la acción hace rollback, la
  auditoría también desaparece.
- El autor es obligatorio (FK).
- Se rechazan claves sensibles en el detalle.
"""

import json
from collections.abc import Iterator

import pytest
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, select

from sgca.core.database import crear_engine, crear_esquema
from sgca.models import RegistroAuditoria, Rol, Usuario
from sgca.services.auditoria import Accion, registrar


@pytest.fixture
def session(tmp_path) -> Iterator[Session]:
    eng = crear_engine(tmp_path / "auditoria.db")
    crear_esquema(eng)
    with Session(eng) as s:
        yield s


def _usuario(session: Session) -> Usuario:
    rol = Rol(name="rol", description="d")
    session.add(rol)
    session.flush()
    assert rol.id is not None
    user = Usuario(
        username="u", email="u@sgca.local", password_hash="x", role_id=rol.id
    )
    session.add(user)
    session.flush()
    return user


def test_fila_con_todos_los_campos(session: Session) -> None:
    user = _usuario(session)
    assert user.id is not None

    entrada = registrar(
        session,
        actor_id=user.id,
        accion=Accion.LOGIN,
        entidad="session",
        entidad_id=user.id,
        detalle={"resultado": "ok"},
        ip="127.0.0.1",
    )
    session.commit()

    leido = session.exec(
        select(RegistroAuditoria).where(RegistroAuditoria.id == entrada.id)
    ).one()
    assert leido.user_id == user.id
    assert leido.action == Accion.LOGIN
    assert leido.entity_type == "session"
    assert leido.entity_id == user.id
    assert leido.ip == "127.0.0.1"
    assert leido.detail_json is not None
    assert json.loads(leido.detail_json) == {"resultado": "ok"}
    assert leido.created_at is not None


def test_accion_y_auditoria_comparten_transaccion(session: Session) -> None:
    """Si la transacción hace rollback, la auditoría desaparece con la acción."""
    user = _usuario(session)
    session.commit()  # el actor se persiste en su propia transacción
    assert user.id is not None

    # Acción (crear un rol) + su auditoría en la MISMA transacción.
    session.add(Rol(name="temporal", description="x"))
    registrar(session, actor_id=user.id, accion=Accion.USUARIO_CREADO, entidad="rol")
    session.rollback()

    # Nada de la transacción abortada sobrevive.
    assert session.exec(select(RegistroAuditoria)).all() == []
    assert session.exec(select(Rol).where(Rol.name == "temporal")).all() == []


def test_autor_debe_existir(session: Session) -> None:
    """El autor es obligatorio: un actor_id inexistente viola la FK."""
    with pytest.raises(IntegrityError):
        registrar(session, actor_id=99999, accion=Accion.LOGIN, entidad="session")


def test_rechaza_claves_sensibles_en_detalle(session: Session) -> None:
    user = _usuario(session)
    assert user.id is not None
    for detalle in ({"password": "x"}, {"password_hash": "x"}, {"api_token": "x"}):
        with pytest.raises(ValueError):
            registrar(
                session,
                actor_id=user.id,
                accion=Accion.LOGIN,
                entidad="session",
                detalle=detalle,
            )
