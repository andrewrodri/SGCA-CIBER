"""Matriz de autorización rol×recurso — STRIDE #2 y #5.

Formaliza la barrera de autorización construida en fases previas:
- **RBAC del RAG** (STRIDE #2, fuga de incidentes al Usuario Final): el alcance
  de recuperación de cada rol se aplica en la consulta a la base vectorial; el
  ``usuario_final`` jamás alcanza fragmentos ``analista`` ni reservados.
- **Guarda por rol de las rutas** (STRIDE #5): un rol solo entra a su tablero.
- **Orden del login** (STRIDE #5): las cuentas de sistema se rechazan y auditan;
  el mensaje de error es único (anti-enumeración de cuentas).
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlmodel import Session, select

from scripts.sembrar_base import sembrar
from sgca.core.config import config
from sgca.core.database import crear_engine, crear_esquema
from sgca.models import RegistroAuditoria, Usuario
from sgca.rag.recuperador import _alcances_de_rol, _filtros_rbac
from sgca.services.auth import (
    MENSAJE_ERROR_GENERICO,
    MotivoFallo,
    autenticar,
    ruta_redireccion_guarda,
)


@pytest.fixture
def session(tmp_path: Path) -> Iterator[Session]:
    eng = crear_engine(tmp_path / "autorizacion.db")
    crear_esquema(eng)
    with Session(eng) as s:
        sembrar(s)
        s.commit()
        yield s


# --------------------------------------------------------------------------- #
# STRIDE #2 — RBAC del recuperador (fuga de conocimiento reservado).
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    ("rol", "alcances_esperados"),
    [
        ("usuario_final", ["publico"]),
        ("analista", ["publico", "analista"]),
        ("administrador", None),  # None = sin restricción (ve todo el corpus)
        ("Usuario Final", ["publico"]),  # alias de presentación se normaliza
        ("Admin", None),
    ],
)
def test_alcance_por_rol(rol: str, alcances_esperados: list[str] | None) -> None:
    assert _alcances_de_rol(rol) == alcances_esperados


def test_usuario_final_no_alcanza_lo_reservado() -> None:
    # El corazón de STRIDE #2: el filtro del usuario final excluye 'analista'.
    filtro = _filtros_rbac("usuario_final")
    assert filtro == {"role_scope": {"$in": ["publico"]}}
    permitidos = filtro["role_scope"]["$in"]
    assert "analista" not in permitidos
    assert "reservado" not in permitidos


def test_administrador_sin_filtro() -> None:
    # El administrador no lleva filtro (None): ve todo el corpus.
    assert _filtros_rbac("administrador") is None


def test_rol_desconocido_falla_cerrado() -> None:
    # Fail-closed: un rol no reconocido no obtiene un alcance permisivo.
    with pytest.raises(ValueError, match="rol desconocido"):
        _alcances_de_rol("intruso")


# --------------------------------------------------------------------------- #
# STRIDE #5 — Guarda por rol de las rutas.
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    ("rol_actual", "rol_requerido", "redireccion"),
    [
        ("administrador", "administrador", None),  # acceso permitido
        ("analista", "analista", None),
        ("usuario_final", "usuario_final", None),
        ("analista", "administrador", "/login"),  # rol insuficiente
        ("usuario_final", "administrador", "/login"),
        ("usuario_final", "analista", "/login"),
        (None, "administrador", "/login"),  # no autenticado
    ],
)
def test_guarda_por_rol(
    rol_actual: str | None, rol_requerido: str, redireccion: str | None
) -> None:
    assert ruta_redireccion_guarda(rol_actual, rol_requerido) == redireccion


# --------------------------------------------------------------------------- #
# STRIDE #5 — Orden del login (spoofing / elevación por credenciales).
# --------------------------------------------------------------------------- #
def test_cuenta_de_sistema_se_rechaza_y_audita(session: Session) -> None:
    # La cuenta 'agent' es is_system: nunca inicia sesión, y el intento se audita.
    resultado = autenticar(session, "agent", "lo-que-sea")  # pragma: allowlist secret
    assert resultado.ok is False
    assert resultado.motivo is MotivoFallo.ES_SISTEMA
    fallos = session.exec(
        select(RegistroAuditoria).where(RegistroAuditoria.action == "login_fallido")
    ).all()
    assert any(r.entity_type == "usuario" for r in fallos)


def test_usuario_inexistente_no_revela_causa(session: Session) -> None:
    # Anti-enumeración: mismo motivo genérico hacia la UI, sin distinguir la causa.
    resultado = autenticar(session, "nadie", "x")  # pragma: allowlist secret
    assert resultado.ok is False
    assert resultado.motivo is MotivoFallo.NO_EXISTE
    assert "incorrectos" in MENSAJE_ERROR_GENERICO.lower()


def test_contrasena_incorrecta_del_admin(session: Session) -> None:
    resultado = autenticar(
        session,
        config.admin_username,
        "clave-mala",  # pragma: allowlist secret
    )
    assert resultado.ok is False
    assert resultado.motivo is MotivoFallo.CONTRASENA


def test_admin_valido_inicia_sesion(session: Session) -> None:
    resultado = autenticar(session, config.admin_username, config.admin_password)
    assert resultado.ok is True
    assert resultado.rol == "administrador"
    usuario = session.exec(
        select(Usuario).where(Usuario.username == config.admin_username)
    ).one()
    assert usuario.id == resultado.user_id
