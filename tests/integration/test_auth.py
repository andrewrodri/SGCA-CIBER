"""Pruebas de autenticación y guarda por rol.

Cubren: credenciales válidas/inválidas, intento con la cuenta de sistema
'agent' (rechazado y auditado) y la decisión de la guarda ante acceso por URL
de un rol al área de otro.
"""

from collections.abc import Iterator

import pytest
from sqlmodel import Session, select

from scripts.sembrar_base import sembrar
from sgca.core.config import config
from sgca.core.database import crear_engine, crear_esquema
from sgca.models import RegistroAuditoria, Usuario
from sgca.services.auditoria import Accion
from sgca.services.auth import MotivoFallo, autenticar, ruta_redireccion_guarda


@pytest.fixture
def session(tmp_path) -> Iterator[Session]:
    eng = crear_engine(tmp_path / "auth.db")
    crear_esquema(eng)
    with Session(eng) as s:
        sembrar(s)
        s.commit()
        yield s


def test_credenciales_validas(session: Session) -> None:
    resultado = autenticar(session, config.admin_username, config.admin_password)
    assert resultado.ok
    assert resultado.rol == "administrador"
    session.commit()

    logins = session.exec(
        select(RegistroAuditoria).where(RegistroAuditoria.action == Accion.LOGIN)
    ).all()
    assert len(logins) == 1  # se auditó el éxito


def test_credenciales_invalidas(session: Session) -> None:
    mala = autenticar(session, config.admin_username, "contraseña-mala")
    assert not mala.ok
    assert mala.motivo == MotivoFallo.CONTRASENA

    inexistente = autenticar(session, "no_existe", "x")
    assert not inexistente.ok
    assert inexistente.motivo == MotivoFallo.NO_EXISTE


def test_agent_rechazado_y_auditado(session: Session) -> None:
    resultado = autenticar(session, "agent", "cualquier-cosa")
    assert not resultado.ok
    assert resultado.motivo == MotivoFallo.ES_SISTEMA
    session.commit()

    agent = session.exec(select(Usuario).where(Usuario.username == "agent")).one()
    fallos = session.exec(
        select(RegistroAuditoria).where(
            RegistroAuditoria.action == Accion.LOGIN_FALLIDO
        )
    ).all()
    assert len(fallos) == 1
    assert fallos[0].user_id == agent.id  # el actor auditado es el propio 'agent'


def test_guarda_redirige_acceso_cross_rol(session: Session) -> None:
    # Un analista entrando por URL al área de administrador -> al login.
    assert ruta_redireccion_guarda("analista", "administrador") == "/login"
    # No autenticado -> al login.
    assert ruta_redireccion_guarda(None, "administrador") == "/login"
    # Rol correcto -> acceso permitido.
    assert ruta_redireccion_guarda("administrador", "administrador") is None
