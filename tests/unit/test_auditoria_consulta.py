"""Pruebas de la consulta de auditoría, a nivel SERVICIO.

Verifica que los filtros (actor/acción/entidad/rango de fechas), la paginación y
el orden (más recientes primero) devuelven lo esperado sobre un fixture poblado,
y que el servicio de auditoría NO expone ninguna función de mutación/borrado
(solo lectura absoluta).
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import date, datetime, timedelta
from pathlib import Path

import pytest
from sqlmodel import Session

from sgca.core.database import crear_engine, crear_esquema
from sgca.models import RegistroAuditoria, Rol, Usuario
from sgca.services import auditoria
from sgca.services.auditoria import Accion, consultar_auditoria, opciones_filtro


@pytest.fixture
def session(tmp_path: Path) -> Iterator[Session]:
    eng = crear_engine(tmp_path / "auditoria.db")
    crear_esquema(eng)
    with Session(eng) as s:
        rol = Rol(name="administrador", description="")
        s.add(rol)
        s.flush()
        ana = Usuario(
            username="ana",
            email="ana@x",
            password_hash="x",
            role_id=rol.id,  # type: ignore[arg-type]
        )
        beto = Usuario(
            username="beto",
            email="beto@x",
            password_hash="x",
            role_id=rol.id,  # type: ignore[arg-type]
        )
        s.add(ana)
        s.add(beto)
        s.flush()
        # 5 entradas con fechas controladas (la fecha manda el orden).
        base = datetime(2026, 1, 10, 12, 0, 0)
        filas = [
            (ana, Accion.LOGIN, "sesion", None, base),
            (ana, Accion.USUARIO_CREADO, "usuario", 3, base + timedelta(days=1)),
            (beto, Accion.LOGIN, "sesion", None, base + timedelta(days=2)),
            (beto, Accion.INCIDENTE_CREADO, "incidente", 7, base + timedelta(days=3)),
            (ana, Accion.INCIDENTE_CREADO, "incidente", 8, base + timedelta(days=4)),
        ]
        for actor, accion, entidad, eid, cuando in filas:
            s.add(
                RegistroAuditoria(
                    user_id=actor.id,  # type: ignore[arg-type]
                    action=accion,
                    entity_type=entidad,
                    entity_id=eid,
                    created_at=cuando,
                )
            )
        s.commit()
        yield s


def _actor_id(session: Session, username: str) -> int:
    from sqlmodel import select

    u = session.exec(select(Usuario).where(Usuario.username == username)).one()
    assert u.id is not None
    return u.id


def test_orden_mas_reciente_primero(session: Session) -> None:
    filas, total = consultar_auditoria(session)
    assert total == 5
    fechas = [f.created_at for f in filas]
    assert fechas == sorted(fechas, reverse=True)


def test_filtro_por_actor(session: Session) -> None:
    ana = _actor_id(session, "ana")
    filas, total = consultar_auditoria(session, actor_id=ana)
    assert total == 3
    assert all(f.user_id == ana for f in filas)


def test_filtro_por_accion(session: Session) -> None:
    filas, total = consultar_auditoria(session, accion=Accion.LOGIN)
    assert total == 2
    assert all(f.action == Accion.LOGIN for f in filas)


def test_filtro_por_entidad(session: Session) -> None:
    filas, total = consultar_auditoria(session, entidad="incidente")
    assert total == 2
    assert all(f.entity_type == "incidente" for f in filas)


def test_filtro_rango_fechas_inclusive(session: Session) -> None:
    # [11, 12] de enero: las entradas de esos dos días (inclusive el fin del 12).
    filas, total = consultar_auditoria(
        session, desde=date(2026, 1, 11), hasta=date(2026, 1, 12)
    )
    assert total == 2


def test_filtro_por_entidad_id(session: Session) -> None:
    """Filtra la entrada de UN incidente concreto (p. ej. su análisis del agente)."""
    filas, total = consultar_auditoria(session, entidad="incidente", entidad_id=8)
    assert total == 1
    assert filas[0].entity_id == 8


def test_filtros_combinados(session: Session) -> None:
    ana = _actor_id(session, "ana")
    filas, total = consultar_auditoria(session, actor_id=ana, entidad="incidente")
    assert total == 1
    assert filas[0].entity_type == "incidente"


def test_paginacion(session: Session) -> None:
    pag0, total = consultar_auditoria(session, pagina=0, tamano=2)
    pag1, _ = consultar_auditoria(session, pagina=1, tamano=2)
    pag2, _ = consultar_auditoria(session, pagina=2, tamano=2)
    assert total == 5
    assert (len(pag0), len(pag1), len(pag2)) == (2, 2, 1)
    ids = {f.id for f in pag0} | {f.id for f in pag1} | {f.id for f in pag2}
    assert len(ids) == 5  # sin solapes


def test_opciones_filtro_distintas(session: Session) -> None:
    acciones, entidades = opciones_filtro(session)
    assert acciones == sorted(set(acciones))
    assert set(acciones) == {
        Accion.LOGIN,
        Accion.USUARIO_CREADO,
        Accion.INCIDENTE_CREADO,
    }
    assert set(entidades) == {"sesion", "usuario", "incidente"}


def test_servicio_sin_funciones_de_mutacion() -> None:
    # Solo lectura absoluta: nada de borrar/eliminar/actualizar/editar en el módulo.
    prohibidas = ("borrar", "eliminar", "delete", "actualizar", "editar", "modificar")
    nombres = [n for n in dir(auditoria) if not n.startswith("_")]
    assert not [n for n in nombres if any(p in n.lower() for p in prohibidas)]
