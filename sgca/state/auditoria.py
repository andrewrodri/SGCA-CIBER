"""Estado de la consulta de auditoría del administrador.

Capa delgada de Reflex sobre ``sgca.services.auditoria`` (funciones de SOLO
lectura). Orquesta filtros (actor/acción/entidad/rango de fechas), paginación y
el detalle expandible del ``detail_json``. No existe ningún evento de mutación:
la auditoría no se edita ni se borra desde la aplicación.
"""

from __future__ import annotations

import dataclasses
import json
import logging
from datetime import date

import reflex as rx
from sqlmodel import select

from sgca.core.database import get_session
from sgca.models import Usuario
from sgca.services.auditoria import consultar_auditoria, opciones_filtro

log = logging.getLogger(__name__)

_TAMANO = 50


@dataclasses.dataclass
class AuditoriaVista:
    """Proyección serializable de una entrada de auditoría para la tabla."""

    id: int
    fecha: str
    actor: str
    accion: str
    entidad: str
    entidad_id: str
    ip: str
    detalle: str


def _fecha(valor: str) -> date | None:
    """Convierte una cadena ``YYYY-MM-DD`` del formulario a ``date`` (o ``None``)."""
    if not valor:
        return None
    try:
        return date.fromisoformat(valor)
    except ValueError:
        return None


def _detalle_legible(detail_json: str | None) -> str:
    """Re-serializa el ``detail_json`` con sangría; si no es JSON, lo deja tal cual."""
    if not detail_json:
        return ""
    try:
        return json.dumps(json.loads(detail_json), ensure_ascii=False, indent=2)
    except (ValueError, TypeError):
        return detail_json


class AuditoriaState(rx.State):
    """Estado de la página de consulta de auditoría (solo lectura)."""

    filas: list[AuditoriaVista] = []
    # Opciones de los desplegables de filtro.
    actores: list[str] = []
    acciones: list[str] = []
    entidades: list[str] = []
    # Filtros seleccionados (cadena vacía = sin filtro).
    f_actor: str = ""
    f_accion: str = ""
    f_entidad: str = ""
    f_desde: str = ""
    f_hasta: str = ""
    # Paginación y detalle expandible.
    pagina: int = 0
    total: int = 0
    hay_siguiente: bool = False
    etiqueta_pagina: str = ""
    expandido: int = -1
    error: str = ""

    def _recargar(self) -> None:
        with get_session() as db:
            actores = {u.username: u.id for u in db.exec(select(Usuario)).all()}
            actor_id = actores.get(self.f_actor)
            filas, total = consultar_auditoria(
                db,
                actor_id=actor_id,
                accion=self.f_accion or None,
                entidad=self.f_entidad or None,
                desde=_fecha(self.f_desde),
                hasta=_fecha(self.f_hasta),
                pagina=self.pagina,
                tamano=_TAMANO,
            )
            id_a_nombre = {v: k for k, v in actores.items()}
            self.filas = [
                AuditoriaVista(
                    id=r.id,  # type: ignore[arg-type]  # persistido: id no es None
                    fecha=r.created_at.strftime("%Y-%m-%d %H:%M:%S"),
                    actor=id_a_nombre.get(r.user_id, f"#{r.user_id}"),
                    accion=r.action,
                    entidad=r.entity_type,
                    entidad_id=str(r.entity_id) if r.entity_id is not None else "—",
                    ip=r.ip or "—",
                    detalle=_detalle_legible(r.detail_json),
                )
                for r in filas
            ]
        self.total = total
        self.hay_siguiente = (self.pagina + 1) * _TAMANO < total
        paginas = max((total + _TAMANO - 1) // _TAMANO, 1)
        self.etiqueta_pagina = f"página {self.pagina + 1} de {paginas}"

    @rx.event
    def cargar(self) -> None:
        """on_load: carga opciones de filtro y la primera página."""
        self.error = ""
        try:
            with get_session() as db:
                self.acciones, self.entidades = opciones_filtro(db)
                self.actores = sorted(
                    u.username for u in db.exec(select(Usuario)).all()
                )
            self._recargar()
        except Exception:
            log.exception("auditoría: fallo al cargar la consulta")
            self.error = "No se pudo cargar la auditoría."

    @rx.event
    def filtrar(self, form_data: dict) -> None:
        """Aplica los filtros del formulario y vuelve a la primera página."""
        self.f_actor = form_data.get("actor", "")
        self.f_accion = form_data.get("accion", "")
        self.f_entidad = form_data.get("entidad", "")
        self.f_desde = form_data.get("desde", "")
        self.f_hasta = form_data.get("hasta", "")
        self.pagina = 0
        self.expandido = -1
        self._recargar()

    @rx.event
    def limpiar(self) -> None:
        """Quita todos los filtros y recarga desde el principio."""
        self.f_actor = self.f_accion = self.f_entidad = ""
        self.f_desde = self.f_hasta = ""
        self.pagina = 0
        self.expandido = -1
        self._recargar()

    @rx.event
    def siguiente(self) -> None:
        if self.hay_siguiente:
            self.pagina += 1
            self.expandido = -1
            self._recargar()

    @rx.event
    def anterior(self) -> None:
        if self.pagina > 0:
            self.pagina -= 1
            self.expandido = -1
            self._recargar()

    @rx.event
    def alternar(self, fila_id: int) -> None:
        """Abre/cierra el detalle de una fila (uno a la vez)."""
        self.expandido = -1 if self.expandido == fila_id else fila_id
