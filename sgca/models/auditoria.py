"""Dominio de auditoría: AUDIT_LOG.

Mapea la clave foránea del ER v1.1:
- AUDIT_LOG.user_id -> USERS.id   (OBLIGATORIO: el actor siempre existe)

El actor (user_id) nunca es nulo: para las acciones de la IA, el actor es el
usuario de sistema 'agent'. Así el rastro de auditoría no tiene huecos ni FKs
nulas y se distingue lo que propuso la IA de lo que decidió un humano.
"""

from datetime import datetime

from sqlmodel import Field, SQLModel

from sgca.models.base import ahora_utc


class RegistroAuditoria(SQLModel, table=True):
    """Entrada de auditoría: autor, acción, entidad afectada y fecha."""

    __tablename__ = "audit_log"

    id: int | None = Field(default=None, primary_key=True)
    user_id: int = Field(foreign_key="users.id")
    action: str
    entity_type: str
    # entity_id es nulo en acciones sin entidad concreta (p. ej. inicio de sesión).
    entity_id: int | None = Field(default=None)
    detail_json: str | None = Field(default=None)
    ip: str | None = Field(default=None)
    created_at: datetime = Field(default_factory=ahora_utc)
