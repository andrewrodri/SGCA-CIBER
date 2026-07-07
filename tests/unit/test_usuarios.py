"""Pruebas de la gestión de usuarios, a nivel SERVICIO.

El criterio del Maestro es que la barrera vive en el servicio (no en botones
ocultos): cada operación sobre la cuenta de sistema 'agent' se rechaza y se
audita; las mismas sobre humanos funcionan. El reset de contraseña no filtra el
secreto a la auditoría.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlmodel import Session, select

from scripts.sembrar_base import sembrar
from sgca.core.config import config
from sgca.core.database import crear_engine, crear_esquema
from sgca.core.security import verify_password
from sgca.models import Incidente, RegistroAuditoria, Usuario
from sgca.services.usuarios import (
    OperacionNoPermitida,
    UsuarioNoEncontrado,
    cambiar_rol,
    crear_usuario,
    desactivar_usuario,
    eliminar_usuario,
    listar_usuarios,
    reactivar_usuario,
    restablecer_password,
)


@pytest.fixture
def session(tmp_path: Path) -> Iterator[Session]:
    eng = crear_engine(tmp_path / "usuarios.db")
    crear_esquema(eng)
    with Session(eng) as s:
        sembrar(s)  # crea admin (humano) y agent (is_system)
        s.commit()
        yield s


def _id(session: Session, username: str) -> int:
    usuario = session.exec(select(Usuario).where(Usuario.username == username)).one()
    assert usuario.id is not None
    return usuario.id


def _cuenta_audit(session: Session, accion: str) -> int:
    filas = session.exec(
        select(RegistroAuditoria).where(RegistroAuditoria.action == accion)
    ).all()
    return len(filas)


# --------------------------------------------------------------------------- #
# CRUD humano.
# --------------------------------------------------------------------------- #
def test_crear_usuario_humano_y_audita(session: Session) -> None:
    admin = _id(session, config.admin_username)
    u = crear_usuario(
        session,
        actor_id=admin,
        username="ana",
        email="ana@sgca.local",
        rol_nombre="analista",
        password="secreta12345",  # pragma: allowlist secret
    )
    assert u.id is not None
    assert u.is_active is True and u.is_system is False
    assert _cuenta_audit(session, "usuario_creado") == 1


def test_crear_duplicado_o_rol_invalido_falla(session: Session) -> None:
    admin = _id(session, config.admin_username)
    crear_usuario(
        session,
        actor_id=admin,
        username="ana",
        email="a@x.io",
        rol_nombre="analista",
        password="secreta12345",  # pragma: allowlist secret
    )
    with pytest.raises(ValueError):
        crear_usuario(
            session,
            actor_id=admin,
            username="ana",
            email="b@x.io",
            rol_nombre="analista",
            password="secreta12345",  # pragma: allowlist secret
        )
    with pytest.raises(ValueError):
        crear_usuario(
            session,
            actor_id=admin,
            username="otra",
            email="c@x.io",
            rol_nombre="inexistente",
            password="secreta12345",  # pragma: allowlist secret
        )


def test_cambiar_rol_humano(session: Session) -> None:
    admin = _id(session, config.admin_username)
    u = crear_usuario(
        session,
        actor_id=admin,
        username="ana",
        email="a@x.io",
        rol_nombre="analista",
        password="secreta12345",  # pragma: allowlist secret
    )
    assert u.id is not None
    cambiar_rol(session, actor_id=admin, usuario_id=u.id, rol_nombre="administrador")
    assert _cuenta_audit(session, "usuario_rol_cambiado") == 1


def test_desactivar_y_reactivar_humano(session: Session) -> None:
    admin = _id(session, config.admin_username)
    u = crear_usuario(
        session,
        actor_id=admin,
        username="ana",
        email="a@x.io",
        rol_nombre="analista",
        password="secreta12345",  # pragma: allowlist secret
    )
    assert u.id is not None
    assert (
        desactivar_usuario(session, actor_id=admin, usuario_id=u.id).is_active is False
    )
    assert reactivar_usuario(session, actor_id=admin, usuario_id=u.id).is_active is True
    assert _cuenta_audit(session, "usuario_desactivado") == 1
    assert _cuenta_audit(session, "usuario_reactivado") == 1


def test_eliminar_usuario_virgen(session: Session) -> None:
    """Un usuario sin actividad asociada se borra de verdad y queda auditado."""
    admin = _id(session, config.admin_username)
    u = crear_usuario(
        session,
        actor_id=admin,
        username="ana",
        email="a@x.io",
        rol_nombre="analista",
        password="secreta12345",  # pragma: allowlist secret
    )
    assert u.id is not None
    eliminar_usuario(session, actor_id=admin, usuario_id=u.id)
    assert session.get(Usuario, u.id) is None
    assert "ana" not in {x.username for x in listar_usuarios(session)}
    assert _cuenta_audit(session, "usuario_eliminado") == 1


def test_eliminar_usuario_con_actividad_falla(session: Session) -> None:
    """Con FKs vivas (p. ej. un incidente creado), el borrado se rechaza sin
    romper la fila ni la integridad; se sugiere desactivar."""
    admin = _id(session, config.admin_username)
    u = crear_usuario(
        session,
        actor_id=admin,
        username="ana",
        email="a@x.io",
        rol_nombre="analista",
        password="secreta12345",  # pragma: allowlist secret
    )
    assert u.id is not None
    session.add(
        Incidente(
            title="i",
            description="d",
            severity="high",
            status="open",
            category="deteccion",
            created_by=u.id,
            source="vigilante",
        )
    )
    session.commit()

    with pytest.raises(OperacionNoPermitida):
        eliminar_usuario(session, actor_id=admin, usuario_id=u.id)

    # El usuario sigue existiendo y el rechazo quedó auditado.
    assert session.get(Usuario, u.id) is not None
    assert _cuenta_audit(session, "usuario_mutacion_rechazada") == 1


def test_reset_password_no_filtra_secreto(session: Session) -> None:
    admin = _id(session, config.admin_username)
    u = crear_usuario(
        session,
        actor_id=admin,
        username="ana",
        email="a@x.io",
        rol_nombre="analista",
        password="viejaclave123",  # pragma: allowlist secret
    )
    assert u.id is not None
    secreto = "nuevaclave456"  # pragma: allowlist secret
    restablecer_password(
        session, actor_id=admin, usuario_id=u.id, nueva_password=secreto
    )
    assert verify_password(secreto, u.password_hash)
    assert _cuenta_audit(session, "usuario_password_reset") == 1
    # Ninguna entrada de auditoría contiene la contraseña en claro.
    todas = session.exec(select(RegistroAuditoria)).all()
    assert all(secreto not in (e.detail_json or "") for e in todas)


# --------------------------------------------------------------------------- #
# Barrera: la cuenta de sistema 'agent' es inmutable (rechazo auditado).
# --------------------------------------------------------------------------- #
def test_cada_operacion_sobre_agent_es_rechazada_y_auditada(session: Session) -> None:
    admin = _id(session, config.admin_username)
    agent = _id(session, "agent")

    with pytest.raises(OperacionNoPermitida):
        cambiar_rol(session, actor_id=admin, usuario_id=agent, rol_nombre="analista")
    with pytest.raises(OperacionNoPermitida):
        desactivar_usuario(session, actor_id=admin, usuario_id=agent)
    with pytest.raises(OperacionNoPermitida):
        reactivar_usuario(session, actor_id=admin, usuario_id=agent)
    with pytest.raises(OperacionNoPermitida):
        restablecer_password(
            session, actor_id=admin, usuario_id=agent, nueva_password="loquesea123"
        )
    with pytest.raises(OperacionNoPermitida):
        eliminar_usuario(session, actor_id=admin, usuario_id=agent)

    # Los 5 intentos quedaron auditados y el agent sigue intacto.
    assert _cuenta_audit(session, "usuario_mutacion_rechazada") == 5
    agente = session.get(Usuario, agent)
    assert agente is not None and agente.is_system is True


def test_usuario_inexistente(session: Session) -> None:
    admin = _id(session, config.admin_username)
    with pytest.raises(UsuarioNoEncontrado):
        desactivar_usuario(session, actor_id=admin, usuario_id=999999)


def test_listar_incluye_la_cuenta_de_sistema(session: Session) -> None:
    usuarios = listar_usuarios(session)
    nombres = {u.username for u in usuarios}
    assert "agent" in nombres  # visible (transparencia)
    assert config.admin_username in nombres
    assert any(u.is_system for u in usuarios)
