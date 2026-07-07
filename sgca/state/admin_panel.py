"""Estado del Panel (tablero de inicio) del administrador.

Mismo patrón que ``state.panel`` (analista): contadores agregados + últimas filas
para saltar directo a Usuarios/Auditoría. Reutiliza los servicios de solo lectura
ya existentes (``listar_usuarios``, ``consultar_auditoria``); no hay lógica de
negocio nueva aquí, solo la agregación y proyección a vistas serializables.
"""

from __future__ import annotations

import dataclasses

import reflex as rx
from sqlmodel import select

from sgca.core.database import get_session
from sgca.models import Rol
from sgca.services.auditoria import consultar_auditoria
from sgca.services.usuarios import listar_usuarios

_LIMITE = 6


@dataclasses.dataclass
class UsuarioResumen:
    """Fila compacta de un usuario reciente para el Panel."""

    id: int
    username: str
    rol: str
    activo: bool


@dataclasses.dataclass
class AuditoriaResumen:
    """Fila compacta de una entrada de auditoría reciente para el Panel."""

    fecha: str
    accion: str
    entidad: str


class AdminPanelState(rx.State):
    """Contadores y últimas filas del tablero del administrador."""

    usuarios_activos: int = 0
    usuarios_inactivos: int = 0
    total_auditoria: int = 0
    ultimos_usuarios: list[UsuarioResumen] = []
    ultima_auditoria: list[AuditoriaResumen] = []

    @rx.event
    def cargar(self) -> None:
        """on_load del Panel: agrega usuarios y auditoría, proyecta a vistas."""
        with get_session() as db:
            mapa_roles = {r.id: r.name for r in db.exec(select(Rol)).all()}
            usuarios = list(listar_usuarios(db))
            self.usuarios_activos = sum(1 for u in usuarios if u.is_active)
            self.usuarios_inactivos = sum(1 for u in usuarios if not u.is_active)
            # ``listar_usuarios`` ordena alfabéticamente (para la tabla de gestión);
            # aquí interesa el alta más reciente, por id descendente.
            recientes = sorted(usuarios, key=lambda u: u.id or 0, reverse=True)
            self.ultimos_usuarios = [
                UsuarioResumen(
                    id=u.id or 0,
                    username=u.username,
                    rol=mapa_roles.get(u.role_id, ""),
                    activo=u.is_active,
                )
                for u in recientes[:_LIMITE]
            ]
            entradas, total = consultar_auditoria(db, pagina=0, tamano=_LIMITE)
            self.total_auditoria = total
            self.ultima_auditoria = [
                AuditoriaResumen(
                    fecha=e.created_at.strftime("%Y-%m-%d %H:%M"),
                    accion=e.action,
                    entidad=e.entity_type,
                )
                for e in entradas
            ]
