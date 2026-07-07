"""Dominio de seguridad: RBAC y usuarios.

Entidades del ER v1.1: ROLES, PERMISSIONS, ROLE_PERMISSIONS y USERS. Mapea
exactamente las claves foráneas del diagrama:
- USERS.role_id            -> ROLES.id
- ROLE_PERMISSIONS.role_id -> ROLES.id
- ROLE_PERMISSIONS.permission_id -> PERMISSIONS.id

Nota v1.1 sobre USERS.is_system: marca cuentas NO humanas (p. ej. el usuario
'agent'), jamás autenticables ni editables desde la gestión de usuarios; se
distingue de is_active ("humano deshabilitado por el administrador").
"""

from datetime import datetime

from sqlmodel import Field, SQLModel

from sgca.models.base import ahora_utc


class Rol(SQLModel, table=True):
    """Rol del sistema (Administrador, Analista, Usuario Final)."""

    __tablename__ = "roles"

    id: int | None = Field(default=None, primary_key=True)
    name: str = Field(index=True, unique=True)
    description: str | None = Field(default=None)


class Permiso(SQLModel, table=True):
    """Permiso atómico referido por código (p. ej. 'incidents.approve')."""

    __tablename__ = "permissions"

    id: int | None = Field(default=None, primary_key=True)
    code: str = Field(index=True, unique=True)
    description: str | None = Field(default=None)


class RolPermiso(SQLModel, table=True):
    """Tabla puente N:M entre ROLES y PERMISSIONS (clave primaria compuesta)."""

    __tablename__ = "role_permissions"

    role_id: int = Field(foreign_key="roles.id", primary_key=True)
    permission_id: int = Field(foreign_key="permissions.id", primary_key=True)


class Usuario(SQLModel, table=True):
    """Usuario del sistema. Cada uno pertenece a un rol (role_id)."""

    __tablename__ = "users"

    id: int | None = Field(default=None, primary_key=True)
    username: str = Field(index=True, unique=True)
    email: str
    password_hash: str
    role_id: int = Field(foreign_key="roles.id")
    is_active: bool = Field(default=True)
    # v1.1: actor no humano (p. ej. 'agent'); jamás autenticable.
    is_system: bool = Field(default=False)
    created_at: datetime = Field(default_factory=ahora_utc)
    last_login: datetime | None = Field(default=None)
