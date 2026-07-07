"""Estado de autenticación de la interfaz.

Capa delgada de Reflex: orquesta la lógica de ``sgca.services.auth`` y traduce
sus resultados a mutaciones de estado y redirecciones. El orden exacto del
login y los helpers de ruta/guarda viven (y se testean) en el servicio.
"""

import reflex as rx

from sgca.core.database import get_session
from sgca.services.auditoria import Accion, registrar
from sgca.services.auth import (
    MENSAJE_ERROR_GENERICO,
    autenticar,
    ruta_por_rol,
    ruta_redireccion_guarda,
)


class AuthState(rx.State):
    """Estado de sesión del usuario autenticado."""

    user_id: int | None = None
    username: str = ""
    rol: str | None = None
    error: str = ""

    @rx.var
    def ruta_actual(self) -> str:
        """Ruta de la página actual (para resaltar el enlace activo del menú)."""
        return self.router.url.path

    @rx.event
    def login(self, form_data: dict):
        """Procesa el formulario de login y redirige por rol, o muestra error."""
        self.error = ""
        username = form_data.get("username", "")
        password = form_data.get("password", "")

        with get_session() as session:
            resultado = autenticar(session, username, password)

        if not resultado.ok:
            # Mensaje genérico único: no se revela el motivo real del fallo.
            self.error = MENSAJE_ERROR_GENERICO
            return None

        self.user_id = resultado.user_id
        self.username = username
        self.rol = resultado.rol
        return rx.redirect(ruta_por_rol(resultado.rol))

    @rx.event
    def logout(self):
        """Audita el cierre de sesión y limpia el estado."""
        if self.user_id is not None:
            with get_session() as session:
                registrar(
                    session,
                    actor_id=self.user_id,
                    accion=Accion.LOGOUT,
                    entidad="usuario",
                    entidad_id=self.user_id,
                )
        self.user_id = None
        self.username = ""
        self.rol = None
        return rx.redirect("/login")

    @rx.event
    def requiere_rol(self, rol_requerido: str):
        """Guarda para ``on_load``: redirige al login si el rol no corresponde."""
        destino = ruta_redireccion_guarda(self.rol, rol_requerido)
        if destino is not None:
            return rx.redirect(destino)
        return None
