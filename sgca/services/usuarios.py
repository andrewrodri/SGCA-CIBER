"""Gestión de usuarios del administrador.

La BARRERA vive aquí, no en la interfaz: cualquier mutación sobre una cuenta de
sistema (``is_system=True``, p. ej. 'agent') se rechaza y se AUDITA, aunque la
llamada llegue por fuera de la UI (esconder botones no protege nada). Las cuentas
de sistema son visibles (transparencia) pero inmutables.

Todas las operaciones se auditan. Patrón transaccional (igual que los demás
servicios): reciben la sesión y NO confirman; la acción y su auditoría quedan en
la misma transacción (atomicidad). El reset de contraseña NUNCA registra la
contraseña ni su hash en la auditoría (higiene de secretos).
"""

from __future__ import annotations

from collections.abc import Sequence

from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, select

from sgca.core.security import hash_password
from sgca.models import Rol, Usuario
from sgca.services.auditoria import Accion, registrar


class UsuarioNoEncontrado(LookupError):
    """No existe un usuario con ese identificador."""


class OperacionNoPermitida(RuntimeError):
    """La operación viola una barrera (cuenta de sistema inmutable)."""


def listar_usuarios(session: Session) -> Sequence[Usuario]:
    """Devuelve todos los usuarios (incluidas las cuentas de sistema, visibles)."""
    return session.exec(select(Usuario).order_by(Usuario.username)).all()


def crear_usuario(
    session: Session,
    *,
    actor_id: int,
    username: str,
    email: str,
    rol_nombre: str,
    password: str,
) -> Usuario:
    """Crea un usuario HUMANO (``is_system=False``) con su rol y audita el alta."""
    username = username.strip()
    if not username:
        raise ValueError("el nombre de usuario es obligatorio")
    if not email.strip():
        raise ValueError("el correo es obligatorio")
    if session.exec(select(Usuario).where(Usuario.username == username)).first():
        raise ValueError(f"el usuario '{username}' ya existe")

    rol = _rol_por_nombre(session, rol_nombre)
    usuario = Usuario(
        username=username,
        email=email.strip(),
        password_hash=hash_password(password),  # valida el límite de bcrypt
        role_id=rol.id,  # type: ignore[arg-type]  # rol persistido tiene id
        is_active=True,
        is_system=False,
    )
    session.add(usuario)
    session.flush()
    assert usuario.id is not None
    registrar(
        session,
        actor_id=actor_id,
        accion=Accion.USUARIO_CREADO,
        entidad="usuario",
        entidad_id=usuario.id,
        detalle={"username": username, "rol": rol_nombre},
    )
    return usuario


def cambiar_rol(
    session: Session, *, actor_id: int, usuario_id: int, rol_nombre: str
) -> Usuario:
    """Cambia el rol de un usuario humano y lo audita."""
    usuario = _verificar_mutable(
        session, actor_id=actor_id, usuario_id=usuario_id, operacion="cambiar_rol"
    )
    rol = _rol_por_nombre(session, rol_nombre)
    usuario.role_id = rol.id  # type: ignore[assignment]  # rol persistido tiene id
    session.add(usuario)
    session.flush()
    registrar(
        session,
        actor_id=actor_id,
        accion=Accion.USUARIO_ROL_CAMBIADO,
        entidad="usuario",
        entidad_id=usuario_id,
        detalle={"rol": rol_nombre},
    )
    return usuario


def desactivar_usuario(session: Session, *, actor_id: int, usuario_id: int) -> Usuario:
    """Desactiva (``is_active=False``) un usuario humano y lo audita."""
    return _cambiar_actividad(
        session,
        actor_id=actor_id,
        usuario_id=usuario_id,
        activo=False,
        accion=Accion.USUARIO_DESACTIVADO,
        operacion="desactivar",
    )


def reactivar_usuario(session: Session, *, actor_id: int, usuario_id: int) -> Usuario:
    """Reactiva (``is_active=True``) un usuario humano y lo audita."""
    return _cambiar_actividad(
        session,
        actor_id=actor_id,
        usuario_id=usuario_id,
        activo=True,
        accion=Accion.USUARIO_REACTIVADO,
        operacion="reactivar",
    )


def eliminar_usuario(session: Session, *, actor_id: int, usuario_id: int) -> None:
    """Elimina (DELETE) un usuario humano SIN actividad asociada, y lo audita.

    Con ``foreign_keys=ON`` (ADR de concurrencia), borrar un usuario que ya
    generó incidentes, sesiones de chat, pasos de mitigación o entradas de
    auditoría viola sus FKs: SQLite lo rechaza. Se traduce ese rechazo en un
    mensaje claro que sugiere desactivar en su lugar (reversible), en vez de
    dejar escapar el error de integridad. La barrera de cuentas de sistema
    aplica igual que en el resto de mutaciones.
    """
    usuario = _verificar_mutable(
        session, actor_id=actor_id, usuario_id=usuario_id, operacion="eliminar"
    )
    username = usuario.username
    session.delete(usuario)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        registrar(
            session,
            actor_id=actor_id,
            accion=Accion.USUARIO_MUTACION_RECHAZADA,
            entidad="usuario",
            entidad_id=usuario_id,
            detalle={"operacion": "eliminar", "motivo": "tiene actividad asociada"},
        )
        # Igual que la barrera de cuentas de sistema: se confirma aquí para que
        # el rastro del intento rechazado SOBREVIVA al `raise` (de otro modo el
        # rollback de `get_session`, disparado por la excepción, lo borraría).
        session.commit()
        raise OperacionNoPermitida(
            f"no se puede eliminar a '{username}': tiene actividad asociada "
            "(incidentes, chats, mitigaciones o auditoría); desactívalo en su lugar"
        ) from None
    registrar(
        session,
        actor_id=actor_id,
        accion=Accion.USUARIO_ELIMINADO,
        entidad="usuario",
        entidad_id=usuario_id,
        detalle={"username": username},
    )


def restablecer_password(
    session: Session, *, actor_id: int, usuario_id: int, nueva_password: str
) -> Usuario:
    """Fija una contraseña nueva a un usuario humano; audita SIN la contraseña."""
    usuario = _verificar_mutable(
        session, actor_id=actor_id, usuario_id=usuario_id, operacion="reset_password"
    )
    usuario.password_hash = hash_password(nueva_password)  # valida bcrypt
    session.add(usuario)
    session.flush()
    # El detalle NO lleva la contraseña ni el hash (higiene de secretos).
    registrar(
        session,
        actor_id=actor_id,
        accion=Accion.USUARIO_PASSWORD_RESET,
        entidad="usuario",
        entidad_id=usuario_id,
    )
    return usuario


# --------------------------------------------------------------------------- #
# Barrera y utilidades internas.
# --------------------------------------------------------------------------- #
def _cambiar_actividad(
    session: Session,
    *,
    actor_id: int,
    usuario_id: int,
    activo: bool,
    accion: str,
    operacion: str,
) -> Usuario:
    """Cambia ``is_active`` de un usuario mutable y lo audita."""
    usuario = _verificar_mutable(
        session, actor_id=actor_id, usuario_id=usuario_id, operacion=operacion
    )
    usuario.is_active = activo
    session.add(usuario)
    session.flush()
    registrar(
        session,
        actor_id=actor_id,
        accion=accion,
        entidad="usuario",
        entidad_id=usuario_id,
    )
    return usuario


def _verificar_mutable(
    session: Session, *, actor_id: int, usuario_id: int, operacion: str
) -> Usuario:
    """Carga el usuario y garantiza que es mutable (no es cuenta de sistema).

    Si es de sistema, AUDITA el intento rechazado y lanza ``OperacionNoPermitida``:
    la barrera actúa aunque la llamada no venga de la UI.
    """
    usuario = session.get(Usuario, usuario_id)
    if usuario is None:
        raise UsuarioNoEncontrado(f"no existe el usuario {usuario_id}")
    if usuario.is_system:
        registrar(
            session,
            actor_id=actor_id,
            accion=Accion.USUARIO_MUTACION_RECHAZADA,
            entidad="usuario",
            entidad_id=usuario_id,
            detalle={"operacion": operacion, "motivo": "cuenta de sistema"},
        )
        # La barrera se comprueba ANTES de cualquier mutación, así que lo único
        # pendiente en la sesión es esta auditoría del rechazo. Se confirma aquí
        # para que SOBREVIVA al ``raise``: de otro modo el rollback de
        # ``get_session`` (que dispara la excepción) borraría el rastro y el
        # intento quedaría sin auditar.
        session.commit()
        raise OperacionNoPermitida(
            f"la cuenta de sistema '{usuario.username}' es inmutable"
        )
    return usuario


def _rol_por_nombre(session: Session, rol_nombre: str) -> Rol:
    """Devuelve el rol por su nombre o lanza ``ValueError`` si no existe."""
    rol = session.exec(select(Rol).where(Rol.name == rol_nombre)).first()
    if rol is None:
        raise ValueError(f"rol desconocido: {rol_nombre!r}")
    return rol
