"""Lógica de autenticación y autorización, independiente de la UI.

Aquí vive el ORDEN EXACTO del login (testeable contra una base sembrada) y los
helpers puros de enrutado por rol y de la guarda. La capa Reflex
(``sgca/state/auth.py``) es delgada y solo orquesta estas funciones.

Orden del login: existe -> is_system (rechaza y audita) -> is_active ->
verificar hash -> auditar éxito -> (el llamador redirige por rol).
"""

from dataclasses import dataclass
from enum import StrEnum

from sqlmodel import Session, select

from sgca.core.security import verify_password
from sgca.models import Rol, Usuario
from sgca.services.auditoria import Accion, registrar

# Mensaje de error ÚNICO y genérico: no revela si falló el usuario, el estado o
# la contraseña (evita enumeración de cuentas).
MENSAJE_ERROR_GENERICO = "Usuario o contraseña incorrectos."

# Ruta del tablero de cada rol (los tableros se construyen en la ).
RUTAS_POR_ROL: dict[str, str] = {
    "administrador": "/admin",
    "analista": "/analista",
    "usuario_final": "/usuario",
}


class MotivoFallo(StrEnum):
    """Por qué falló la autenticación (para auditoría/registro, no para la UI)."""

    NO_EXISTE = "no_existe"
    ES_SISTEMA = "es_sistema"
    INACTIVO = "inactivo"
    CONTRASENA = "contrasena"  # pragma: allowlist secret  (es un enum, no un secreto)


@dataclass
class ResultadoAuth:
    """Resultado de ``autenticar``: éxito con rol, o fallo con su motivo."""

    ok: bool
    user_id: int | None = None
    rol: str | None = None
    motivo: MotivoFallo | None = None


def autenticar(session: Session, username: str, password: str) -> ResultadoAuth:
    """Aplica el orden exacto del login. No confirma (lo hace el llamador)."""
    user = session.exec(select(Usuario).where(Usuario.username == username)).first()

    # 1. Existe.
    if user is None:
        return ResultadoAuth(ok=False, motivo=MotivoFallo.NO_EXISTE)

    assert user.id is not None

    # 2. Cuenta de sistema (p. ej. 'agent'): se rechaza SIEMPRE y SE AUDITA.
    if user.is_system:
        registrar(
            session,
            actor_id=user.id,
            accion=Accion.LOGIN_FALLIDO,
            entidad="usuario",
            entidad_id=user.id,
            detalle={"motivo": MotivoFallo.ES_SISTEMA.value},
        )
        return ResultadoAuth(ok=False, motivo=MotivoFallo.ES_SISTEMA)

    # 3. Activa.
    if not user.is_active:
        return ResultadoAuth(ok=False, motivo=MotivoFallo.INACTIVO)

    # 4. Verificar contraseña.
    if not verify_password(password, user.password_hash):
        return ResultadoAuth(ok=False, motivo=MotivoFallo.CONTRASENA)

    # 5. Auditar éxito.
    rol = session.get(Rol, user.role_id)
    registrar(
        session,
        actor_id=user.id,
        accion=Accion.LOGIN,
        entidad="usuario",
        entidad_id=user.id,
    )

    # 6. Devolver el rol; el llamador redirige.
    return ResultadoAuth(
        ok=True, user_id=user.id, rol=rol.name if rol is not None else None
    )


def ruta_por_rol(rol: str | None) -> str:
    """Ruta del tablero según el rol; al login si el rol es desconocido."""
    if rol is None:
        return "/login"
    return RUTAS_POR_ROL.get(rol, "/login")


def ruta_redireccion_guarda(rol_actual: str | None, rol_requerido: str) -> str | None:
    """Decisión de la guarda: ruta de redirección si el rol no corresponde.

    Devuelve "/login" si el usuario no está autenticado o su rol no es el
    requerido; ``None`` si el acceso está permitido.
    """
    if rol_actual != rol_requerido:
        return "/login"
    return None
