"""Siembra idempotente de datos iniciales.

Crea (si faltan) los 3 roles, el catálogo de permisos y su matriz por rol, el
administrador inicial (credenciales desde .env, contraseña hasheada) y el
usuario de sistema 'agent' (is_system=True, is_active=False, hash inutilizable).

Idempotente: cada entidad se crea con un patrón "obtener o crear" por su clave
natural (nombre de rol, código de permiso, nombre de usuario), de modo que
re-ejecutar no duplica filas.

Uso (dentro del contenedor):
    docker compose run --rm app python -m scripts.sembrar_base
"""

from collections.abc import Callable

from sqlmodel import Session, select

from sgca.core.config import config
from sgca.core.database import get_session, init_db
from sgca.core.security import hash_inutilizable, hash_password
from sgca.models import Permiso, Rol, RolPermiso, Usuario

# --- Definición declarativa (única fuente de verdad de la siembra) ---

ROLES: dict[str, str] = {
    "administrador": "Acceso total: gestión de usuarios, configuración y auditoría.",
    "analista": "Investiga alertas e incidentes; aprueba y ejecuta mitigaciones.",
    "usuario_final": "Consulta el chat de conocimiento; sin acceso operativo.",
}

PERMISOS: dict[str, str] = {
    "usuarios.gestionar": "Crear, editar y desactivar usuarios y roles.",
    "incidentes.ver": "Ver incidentes y su detalle.",
    "alertas.investigar": "Investigar alertas (crea o vincula un incidente).",
    "mitigaciones.aprobar": "Aprobar o rechazar pasos de mitigación.",
    "mitigaciones.ejecutar": "Marcar pasos de mitigación como ejecutados.",
    "conocimiento.gestionar": "Ingerir y administrar documentos del RAG.",
    "auditoria.ver": "Consultar el registro de auditoría.",
    "chat.usar": "Usar el chat de conocimiento.",
}

# Matriz rol -> permisos. El administrador recibe todos.
MATRIZ: dict[str, list[str]] = {
    "administrador": list(PERMISOS),
    "analista": [
        "incidentes.ver",
        "alertas.investigar",
        "mitigaciones.aprobar",
        "mitigaciones.ejecutar",
        "conocimiento.gestionar",
        "auditoria.ver",
        "chat.usar",
    ],
    "usuario_final": ["chat.usar"],
}


def _obtener_o_crear_rol(session: Session, name: str, description: str) -> Rol:
    rol = session.exec(select(Rol).where(Rol.name == name)).first()
    if rol is None:
        rol = Rol(name=name, description=description)
        session.add(rol)
        session.flush()
    return rol


def _obtener_o_crear_permiso(session: Session, code: str, description: str) -> Permiso:
    permiso = session.exec(select(Permiso).where(Permiso.code == code)).first()
    if permiso is None:
        permiso = Permiso(code=code, description=description)
        session.add(permiso)
        session.flush()
    return permiso


def _vincular(session: Session, rol: Rol, permiso: Permiso) -> None:
    assert rol.id is not None and permiso.id is not None
    existe = session.exec(
        select(RolPermiso).where(
            RolPermiso.role_id == rol.id,
            RolPermiso.permission_id == permiso.id,
        )
    ).first()
    if existe is None:
        session.add(RolPermiso(role_id=rol.id, permission_id=permiso.id))


def _crear_usuario_si_falta(
    session: Session,
    *,
    username: str,
    email: str,
    role_id: int,
    is_active: bool,
    is_system: bool,
    password_hash_factory: Callable[[], str],
) -> None:
    # La contraseña solo se hashea si hay que crear el usuario (idempotencia barata).
    existe = session.exec(select(Usuario).where(Usuario.username == username)).first()
    if existe is None:
        session.add(
            Usuario(
                username=username,
                email=email,
                password_hash=password_hash_factory(),
                role_id=role_id,
                is_active=is_active,
                is_system=is_system,
            )
        )


def sembrar(session: Session) -> None:
    """Aplica la siembra idempotente sobre la sesión dada (no confirma)."""
    roles = {n: _obtener_o_crear_rol(session, n, d) for n, d in ROLES.items()}
    permisos = {c: _obtener_o_crear_permiso(session, c, d) for c, d in PERMISOS.items()}

    for rol_name, codes in MATRIZ.items():
        for code in codes:
            _vincular(session, roles[rol_name], permisos[code])

    id_admin = roles["administrador"].id
    id_analista = roles["analista"].id
    assert id_admin is not None and id_analista is not None

    # Administrador inicial: humano, activo, contraseña desde .env.
    _crear_usuario_si_falta(
        session,
        username=config.admin_username,
        email=config.admin_email,
        role_id=id_admin,
        is_active=True,
        is_system=False,
        password_hash_factory=lambda: hash_password(config.admin_password),
    )

    # Usuario de sistema 'agent': no humano, jamás autenticable.
    _crear_usuario_si_falta(
        session,
        username="agent",
        email="agent@sgca.local",
        role_id=id_analista,
        is_active=False,
        is_system=True,
        password_hash_factory=hash_inutilizable,
    )

    session.flush()


def main() -> None:
    init_db()
    with get_session() as session:
        sembrar(session)
    print("siembra completada")


if __name__ == "__main__":
    main()
