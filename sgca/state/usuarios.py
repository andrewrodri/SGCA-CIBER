"""Estado de la gestión de usuarios del administrador.

Capa delgada de Reflex: orquesta ``sgca.services.usuarios`` (donde vive la
barrera) y traduce filas a vistas serializables. Las mutaciones toman el
``actor_id`` del usuario autenticado (``AuthState``) y corren dentro de
``get_session`` (acción + auditoría en la misma transacción). Los errores del
servicio —incluida la barrera de cuenta de sistema— se muestran, no rompen.
"""

from __future__ import annotations

import dataclasses
import logging

import reflex as rx
from sqlmodel import select

from sgca.core.database import get_session
from sgca.models import Rol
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
from sgca.state.auth import AuthState

log = logging.getLogger(__name__)


@dataclasses.dataclass
class UsuarioVista:
    """Proyección serializable de un usuario para la tabla."""

    id: int
    username: str
    email: str
    rol: str
    activo: bool
    sistema: bool


class UsuariosState(rx.State):
    """Estado de la página de gestión de usuarios."""

    usuarios: list[UsuarioVista] = []
    roles: list[str] = []
    error: str = ""
    aviso: str = ""
    # Confirmación de borrado en dos pasos (id armado por "Eliminar"; 0 = ninguna).
    confirmar_eliminar_id: int = 0

    def _recargar(self) -> None:
        with get_session() as db:
            mapa_roles = {r.id: r.name for r in db.exec(select(Rol)).all()}
            self.usuarios = [
                UsuarioVista(
                    id=u.id,  # type: ignore[arg-type]  # persistido: id no es None
                    username=u.username,
                    email=u.email,
                    rol=mapa_roles.get(u.role_id, ""),
                    activo=u.is_active,
                    sistema=u.is_system,
                )
                for u in listar_usuarios(db)
            ]
            self.roles = sorted(mapa_roles.values())

    @rx.event
    def cargar(self) -> None:
        """on_load: carga usuarios y roles."""
        self.error = ""
        self.aviso = ""
        self.confirmar_eliminar_id = 0
        self._recargar()

    @rx.event
    async def crear(self, form_data: dict) -> None:
        """Alta de un usuario humano desde el formulario."""
        actor = await self._actor_id()
        if actor is None:
            return
        try:
            with get_session() as db:
                crear_usuario(
                    db,
                    actor_id=actor,
                    username=form_data.get("username", ""),
                    email=form_data.get("email", ""),
                    rol_nombre=form_data.get("rol", ""),
                    password=form_data.get("password", ""),
                )
            self.aviso = "Usuario creado."
        except ValueError as exc:
            self.error = str(exc)
            return
        self._recargar()

    @rx.event
    async def desactivar(self, usuario_id: int) -> None:
        await self._mutar(
            lambda db, actor: desactivar_usuario(
                db, actor_id=actor, usuario_id=usuario_id
            )
        )

    @rx.event
    async def reactivar(self, usuario_id: int) -> None:
        await self._mutar(
            lambda db, actor: reactivar_usuario(
                db, actor_id=actor, usuario_id=usuario_id
            )
        )

    @rx.event
    def armar_eliminar(self, usuario_id: int) -> None:
        """Arma la confirmación de borrado para una fila (paso 1 de 2)."""
        self.confirmar_eliminar_id = usuario_id

    @rx.event
    def cancelar_eliminar(self) -> None:
        """Cancela la confirmación de borrado sin tocar la base."""
        self.confirmar_eliminar_id = 0

    @rx.event
    async def eliminar(self, usuario_id: int) -> None:
        """Borra el usuario (paso 2 de 2); falla con un aviso si tiene actividad."""
        self.confirmar_eliminar_id = 0
        await self._mutar(
            lambda db, actor: eliminar_usuario(
                db, actor_id=actor, usuario_id=usuario_id
            ),
            aviso="Usuario eliminado.",
        )

    @rx.event
    async def cambiar_rol_submit(self, form_data: dict) -> None:
        """Cambia el rol del usuario indicado en el formulario de la fila."""
        usuario_id = int(form_data.get("usuario_id", "0"))
        rol = form_data.get("rol", "")
        await self._mutar(
            lambda db, actor: cambiar_rol(
                db, actor_id=actor, usuario_id=usuario_id, rol_nombre=rol
            )
        )

    @rx.event
    async def reset_submit(self, form_data: dict) -> None:
        """Restablece la contraseña del usuario indicado en el formulario de la fila."""
        usuario_id = int(form_data.get("usuario_id", "0"))
        await self._mutar(
            lambda db, actor: restablecer_password(
                db,
                actor_id=actor,
                usuario_id=usuario_id,
                nueva_password=form_data.get("password", ""),
            ),
            aviso="Contraseña restablecida.",
        )

    # --- Utilidades internas ---
    async def _actor_id(self) -> int | None:
        """Devuelve el id del admin autenticado o fija el error de sesión."""
        self.error = ""
        self.aviso = ""
        auth = await self.get_state(AuthState)
        if auth.user_id is None:
            self.error = "Sesión no válida."
            return None
        return auth.user_id

    async def _mutar(self, operacion, *, aviso: str = "Cambio aplicado.") -> None:  # type: ignore[no-untyped-def]
        """Ejecuta una mutación protegida: sesión + actor + manejo de errores.

        La barrera del servicio (``OperacionNoPermitida``) y las validaciones se
        traducen a un mensaje; nunca rompen la página. El rechazo ya quedó
        auditado dentro del servicio.
        """
        actor = await self._actor_id()
        if actor is None:
            return
        try:
            with get_session() as db:
                operacion(db, actor)
            self.aviso = aviso
        except OperacionNoPermitida as exc:
            self.error = str(exc)
        except (UsuarioNoEncontrado, ValueError) as exc:
            self.error = str(exc)
        self._recargar()
