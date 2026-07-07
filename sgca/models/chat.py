"""Dominio de chat: CHAT_SESSIONS y CHAT_MESSAGES.

Mapea las claves foráneas del ER v1.1:
- CHAT_SESSIONS.user_id    -> USERS.id
- CHAT_MESSAGES.session_id -> CHAT_SESSIONS.id

v1.1: CHAT_MESSAGES.retrieved_context_ids guarda qué fragmentos del RAG citó
cada respuesta (auditoría de la IA y evidencia de precisión).
"""

from datetime import datetime

from sqlmodel import Field, SQLModel

from sgca.models.base import ahora_utc


class SesionChat(SQLModel, table=True):
    """Sesión de chat de un usuario en un módulo de la interfaz."""

    __tablename__ = "chat_sessions"

    id: int | None = Field(default=None, primary_key=True)
    user_id: int = Field(foreign_key="users.id")
    module: str
    created_at: datetime = Field(default_factory=ahora_utc)


class MensajeChat(SQLModel, table=True):
    """Mensaje dentro de una sesión de chat (usuario o asistente)."""

    __tablename__ = "chat_messages"

    id: int | None = Field(default=None, primary_key=True)
    session_id: int = Field(foreign_key="chat_sessions.id")
    role: str  # 'user' | 'assistant' (rol del mensaje, no el rol RBAC)
    content: str
    created_at: datetime = Field(default_factory=ahora_utc)
    # IDs de fragmentos citados por la respuesta (JSON); nulo en mensajes de usuario.
    retrieved_context_ids: str | None = Field(default=None)
    # Marca de degradación: True si el mensaje del asistente es la
    # respuesta amable producida porque el LLM/recuperador falló.
    is_degraded: bool = Field(default=False)
