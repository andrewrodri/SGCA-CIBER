"""Pruebas del servicio de incidentes e IoCs.

Usan SQLite real (fichero temporal) con la base sembrada para disponer de un
usuario actor (FK ``created_by`` con ``foreign_keys=ON``). Verifican:
- alta, edición, listado con filtros y cierre de incidentes;
- el RECHAZO de cierre sin causa raíz (criterio de aceptación clave);
- la Regla de Oro (un IoC nace con un incidente válido);
- que cada mutación deja su registro en AUDIT_LOG.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlmodel import Session, select

from scripts.sembrar_base import sembrar
from sgca.core.config import config
from sgca.core.database import crear_engine, crear_esquema
from sgca.models import Incidente, RegistroAuditoria, Usuario
from sgca.services.auditoria import Accion
from sgca.services.incidentes import (
    ESTADO_ABIERTO,
    ESTADO_ARCHIVADO,
    ESTADO_CERRADO,
    ESTADO_ESCALADO,
    IncidenteNoEncontrado,
    archivar_incidente,
    cerrar_incidente,
    crear_incidente,
    crear_ioc,
    editar_incidente,
    editar_ioc,
    escalar_incidente,
    listar_incidentes,
    listar_iocs,
    restaurar_incidente,
)


@pytest.fixture
def session(tmp_path: Path) -> Iterator[Session]:
    eng = crear_engine(tmp_path / "incidentes.db")
    crear_esquema(eng)
    with Session(eng) as s:
        sembrar(s)
        s.commit()
        yield s


@pytest.fixture
def actor_id(session: Session) -> int:
    usuario = session.exec(
        select(Usuario).where(Usuario.username == config.admin_username)
    ).one()
    assert usuario.id is not None
    return usuario.id


def _crear(session: Session, actor_id: int, **extra: object) -> Incidente:
    datos: dict[str, object] = {
        "title": "Acceso sospechoso",
        "description": "Múltiples logins fallidos",
        "severity": "alta",
        "category": "intrusion",
        "source": "siem",
    }
    datos.update(extra)
    return crear_incidente(session, actor_id=actor_id, **datos)  # type: ignore[arg-type]


def test_crear_incidente_abierto_y_auditado(session: Session, actor_id: int) -> None:
    inc = _crear(session, actor_id)

    assert inc.id is not None
    assert inc.status == ESTADO_ABIERTO
    assert inc.created_by == actor_id
    assert inc.closed_at is None

    auditoria = session.exec(
        select(RegistroAuditoria).where(
            RegistroAuditoria.action == Accion.INCIDENTE_CREADO
        )
    ).all()
    assert len(auditoria) == 1
    assert auditoria[0].entity_id == inc.id


def test_crear_incidente_titulo_vacio_rechazado(
    session: Session, actor_id: int
) -> None:
    with pytest.raises(ValueError, match="título"):
        _crear(session, actor_id, title="   ")


def test_escalar_incidente_marca_critico_y_audita(
    session: Session, actor_id: int
) -> None:
    inc = _crear(session, actor_id, severity="medium")
    assert inc.id is not None

    escalado = escalar_incidente(session, inc.id, actor_id=actor_id)

    assert escalado.status == ESTADO_ESCALADO
    assert escalado.severity == "critical"
    auditoria = session.exec(
        select(RegistroAuditoria).where(
            RegistroAuditoria.action == Accion.INCIDENTE_ESCALADO
        )
    ).all()
    assert len(auditoria) == 1
    assert auditoria[0].entity_id == inc.id


def test_escalar_incidente_cerrado_rechazado(session: Session, actor_id: int) -> None:
    inc = _crear(session, actor_id)
    assert inc.id is not None
    cerrar_incidente(session, inc.id, actor_id=actor_id, root_cause="contenido")

    with pytest.raises(ValueError, match="abierto"):
        escalar_incidente(session, inc.id, actor_id=actor_id)


def test_escalar_incidente_inexistente_rechazado(
    session: Session, actor_id: int
) -> None:
    with pytest.raises(IncidenteNoEncontrado):
        escalar_incidente(session, 99999, actor_id=actor_id)


def test_listar_con_filtros(session: Session, actor_id: int) -> None:
    _crear(session, actor_id, severity="alta")
    _crear(session, actor_id, severity="baja")
    cerrado = _crear(session, actor_id, severity="alta")
    cerrar_incidente(
        session, cerrado.id, actor_id=actor_id, root_cause="contenido y erradicado"
    )

    assert len(listar_incidentes(session)) == 3
    assert len(listar_incidentes(session, severidad="alta")) == 2
    assert len(listar_incidentes(session, estado=ESTADO_ABIERTO)) == 2
    assert len(listar_incidentes(session, estado=ESTADO_CERRADO)) == 1
    # Filtros combinados (AND): abierta Y de severidad alta.
    combinado = listar_incidentes(session, estado=ESTADO_ABIERTO, severidad="alta")
    assert len(combinado) == 1


def test_editar_incidente_audita(session: Session, actor_id: int) -> None:
    inc = _crear(session, actor_id)
    editado = editar_incidente(
        session, inc.id, actor_id=actor_id, severity="critica", title="Otro título"
    )
    assert editado.severity == "critica"
    assert editado.title == "Otro título"

    auditoria = session.exec(
        select(RegistroAuditoria).where(
            RegistroAuditoria.action == Accion.INCIDENTE_EDITADO
        )
    ).one()
    assert auditoria.entity_id == inc.id


def test_editar_sin_campos_rechazado(session: Session, actor_id: int) -> None:
    inc = _crear(session, actor_id)
    with pytest.raises(ValueError, match="ningún campo"):
        editar_incidente(session, inc.id, actor_id=actor_id)


def test_cerrar_sin_causa_raiz_rechazado(session: Session, actor_id: int) -> None:
    """Criterio de aceptación clave: no se cierra sin causa raíz."""
    inc = _crear(session, actor_id)

    with pytest.raises(ValueError, match="causa raíz"):
        cerrar_incidente(session, inc.id, actor_id=actor_id, root_cause="   ")

    # El incidente sigue abierto y no se auditó ningún cierre.
    refrescado = session.get(Incidente, inc.id)
    assert refrescado is not None
    assert refrescado.status == ESTADO_ABIERTO
    cierres = session.exec(
        select(RegistroAuditoria).where(
            RegistroAuditoria.action == Accion.INCIDENTE_CERRADO
        )
    ).all()
    assert cierres == []


def test_cerrar_con_causa_raiz_ok_y_auditado(session: Session, actor_id: int) -> None:
    inc = _crear(session, actor_id)
    cerrado = cerrar_incidente(
        session,
        inc.id,
        actor_id=actor_id,
        root_cause="credencial comprometida rotada",
        lessons_learned="forzar MFA",
    )
    assert cerrado.status == ESTADO_CERRADO
    assert cerrado.closed_at is not None
    assert cerrado.root_cause == "credencial comprometida rotada"

    cierre = session.exec(
        select(RegistroAuditoria).where(
            RegistroAuditoria.action == Accion.INCIDENTE_CERRADO
        )
    ).one()
    assert cierre.entity_id == inc.id


def test_cerrar_dos_veces_rechazado(session: Session, actor_id: int) -> None:
    """Transición condicional: cerrar uno ya cerrado se rechaza sin efecto."""
    inc = _crear(session, actor_id)
    cerrar_incidente(session, inc.id, actor_id=actor_id, root_cause="erradicado")

    with pytest.raises(ValueError, match="no está abierto"):
        cerrar_incidente(session, inc.id, actor_id=actor_id, root_cause="otra vez")


def test_editar_incidente_cerrado_rechazado(session: Session, actor_id: int) -> None:
    inc = _crear(session, actor_id)
    cerrar_incidente(session, inc.id, actor_id=actor_id, root_cause="cerrado")
    with pytest.raises(ValueError, match="cerrado"):
        editar_incidente(session, inc.id, actor_id=actor_id, severity="baja")


def test_crear_ioc_regla_de_oro(session: Session, actor_id: int) -> None:
    inc = _crear(session, actor_id)
    ioc = crear_ioc(
        session,
        inc.id,
        actor_id=actor_id,
        type="ip",
        value="203.0.113.7",
        tlp="amber",
        source="siem",
    )
    assert ioc.id is not None
    assert ioc.incident_id == inc.id

    assert [c.id for c in listar_iocs(session, inc.id)] == [ioc.id]
    auditoria = session.exec(
        select(RegistroAuditoria).where(RegistroAuditoria.action == Accion.IOC_CREADO)
    ).one()
    assert auditoria.entity_id == ioc.id


def test_crear_ioc_sin_incidente_rechazado(session: Session, actor_id: int) -> None:
    """La Regla de Oro impide un IoC con ancla colgada."""
    with pytest.raises(IncidenteNoEncontrado):
        crear_ioc(
            session,
            999999,
            actor_id=actor_id,
            type="ip",
            value="203.0.113.7",
            tlp="amber",
            source="siem",
        )


def test_archivar_incidente_lo_saca_de_la_lista_por_defecto(
    session: Session, actor_id: int
) -> None:
    """ "Eliminar" en la interfaz = archivar: desaparece de la lista de trabajo
    por defecto pero NO se borra (queda accesible filtrando por su estado)."""
    abierto = _crear(session, actor_id)
    cerrado = _crear(session, actor_id)
    cerrar_incidente(session, cerrado.id, actor_id=actor_id, root_cause="contenido")

    archivar_incidente(session, abierto.id, actor_id=actor_id)
    archivar_incidente(session, cerrado.id, actor_id=actor_id)

    assert listar_incidentes(session) == []
    archivados = listar_incidentes(session, estado=ESTADO_ARCHIVADO)
    assert {i.id for i in archivados} == {abierto.id, cerrado.id}

    auditoria = session.exec(
        select(RegistroAuditoria).where(
            RegistroAuditoria.action == Accion.INCIDENTE_ARCHIVADO
        )
    ).all()
    assert {a.entity_id for a in auditoria} == {abierto.id, cerrado.id}


def test_archivar_dos_veces_rechazado(session: Session, actor_id: int) -> None:
    """Transición condicional: archivar uno ya archivado se rechaza sin efecto."""
    inc = _crear(session, actor_id)
    archivar_incidente(session, inc.id, actor_id=actor_id)

    with pytest.raises(ValueError, match="ya está archivado"):
        archivar_incidente(session, inc.id, actor_id=actor_id)


def test_restaurar_incidente_lo_vuelve_a_la_lista(
    session: Session, actor_id: int
) -> None:
    inc = _crear(session, actor_id)
    archivar_incidente(session, inc.id, actor_id=actor_id)

    restaurado = restaurar_incidente(session, inc.id, actor_id=actor_id)

    assert restaurado.status == ESTADO_ABIERTO
    assert inc.id in {i.id for i in listar_incidentes(session)}
    auditoria = session.exec(
        select(RegistroAuditoria).where(
            RegistroAuditoria.action == Accion.INCIDENTE_RESTAURADO
        )
    ).one()
    assert auditoria.entity_id == inc.id


def test_restaurar_incidente_no_archivado_rechazado(
    session: Session, actor_id: int
) -> None:
    inc = _crear(session, actor_id)
    with pytest.raises(ValueError, match="no está archivado"):
        restaurar_incidente(session, inc.id, actor_id=actor_id)


def test_editar_ioc_audita(session: Session, actor_id: int) -> None:
    inc = _crear(session, actor_id)
    ioc = crear_ioc(
        session,
        inc.id,
        actor_id=actor_id,
        type="ip",
        value="203.0.113.7",
        tlp="amber",
        source="siem",
    )
    editado = editar_ioc(
        session, ioc.id, actor_id=actor_id, is_malicious=True, tlp="red"
    )
    assert editado.is_malicious is True
    assert editado.tlp == "red"

    auditoria = session.exec(
        select(RegistroAuditoria).where(RegistroAuditoria.action == Accion.IOC_EDITADO)
    ).one()
    assert auditoria.entity_id == ioc.id
