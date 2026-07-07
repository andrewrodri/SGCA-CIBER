"""Pruebas del flujo de aprobación de mitigaciones.

Usan SQLite real (fichero temporal) sembrado (da el usuario 'agent' y un actor
humano). Verifican el criterio de aceptación:
- el analista aprueba un paso y el cambio queda auditado;
- un doble clic / repetición tras reconexión NO genera una segunda aprobación
  ni un estado inconsistente (transición condicional atómica e idempotente);
- nada se ejecuta de forma automática (todo nace 'suggested').
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlmodel import Session, select

from scripts.sembrar_base import sembrar
from sgca.agent.triaje import PasoSugerido
from sgca.core.config import config
from sgca.core.database import crear_engine, crear_esquema
from sgca.models import PasoMitigacion, RegistroAuditoria, Usuario
from sgca.models.enums import EstadoMitigacion
from sgca.services.auditoria import Accion
from sgca.services.incidentes import IncidenteNoEncontrado, crear_incidente
from sgca.services.mitigaciones import (
    PasoNoEncontrado,
    TransicionInvalida,
    aprobar_paso,
    cargar_pasos,
    editar_paso,
    obtener_usuario_agente,
    persistir_plan,
    rechazar_paso,
)


@pytest.fixture
def session(tmp_path: Path) -> Iterator[Session]:
    eng = crear_engine(tmp_path / "mitig.db")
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


@pytest.fixture
def incidente_id(session: Session, actor_id: int) -> int:
    inc = crear_incidente(
        session,
        actor_id=actor_id,
        title="Ransomware en servidor",
        description="Cifrado de archivos detectado",
        severity="high",
        category="malware",
        source="edr",
    )
    assert inc.id is not None
    return inc.id


_PASOS = (
    PasoSugerido(
        orden=1, descripcion="Aislar el equipo de la red.", cita="[Fuente: IR-01, §3]"
    ),
    PasoSugerido(
        orden=2, descripcion="Preservar la evidencia.", cita="[Fuente: IR-02, §1]"
    ),
)


# --------------------------------------------------------------------------- #
# Persistencia: pasos nacen 'suggested', creados por 'agent', auditados.
# --------------------------------------------------------------------------- #
def test_persistir_plan_crea_pasos_suggested(
    session: Session, incidente_id: int
) -> None:
    creados = persistir_plan(session, incidente_id, _PASOS)

    assert len(creados) == 2
    assert all(p.status == EstadoMitigacion.SUGGESTED for p in creados)
    assert all(p.incident_id == incidente_id for p in creados)
    assert "IR-01" in creados[0].description  # conserva la cita
    assert all(p.approved_by is None and p.executed_at is None for p in creados)
    # Pasos genéricos (sin indicador concreto) NO reciben acción del catálogo.
    assert all(p.command_suggested is None for p in creados)


def test_persistir_plan_auto_mapea_accion_b(
    session: Session, incidente_id: int
) -> None:
    """Un paso que cita un indicador concreto nace con su acción de Opción B mapeada
    de forma determinista (el agente mapea; el humano aún aprueba)."""
    import json

    pasos = (
        PasoSugerido(
            orden=1,
            descripcion="Bloquear en el firewall la IP de origen 203.0.113.7.",
            cita="[Fuente: IR-01, §3]",
        ),
    )
    creado = persistir_plan(session, incidente_id, pasos)[0]

    assert creado.command_suggested is not None
    datos = json.loads(creado.command_suggested)
    assert datos["accion"] == "block_ip"
    assert datos["parametros"] == {"ip": "203.0.113.7"}


def test_persistir_plan_audita_como_agente(session: Session, incidente_id: int) -> None:
    agente = obtener_usuario_agente(session)
    persistir_plan(session, incidente_id, _PASOS)

    registros = session.exec(
        select(RegistroAuditoria).where(
            RegistroAuditoria.action == Accion.PASO_SUGERIDO
        )
    ).all()
    assert len(registros) == 2
    assert all(r.user_id == agente.id for r in registros)


def test_persistir_plan_incidente_inexistente(session: Session) -> None:
    with pytest.raises(IncidenteNoEncontrado):
        persistir_plan(session, 9999, _PASOS)


# --------------------------------------------------------------------------- #
# Aprobación: transición atómica, auditada, idempotente.
# --------------------------------------------------------------------------- #
def test_aprobar_paso_transiciona_y_audita(
    session: Session, incidente_id: int, actor_id: int
) -> None:
    paso = persistir_plan(session, incidente_id, _PASOS)[0]
    assert paso.id is not None

    aprobado = aprobar_paso(session, paso.id, actor_id=actor_id)

    assert aprobado.status == EstadoMitigacion.APPROVED
    assert aprobado.approved_by == actor_id
    registro = session.exec(
        select(RegistroAuditoria).where(
            RegistroAuditoria.action == Accion.MITIGACION_APROBADA,
            RegistroAuditoria.entity_id == paso.id,
        )
    ).one()
    assert registro.user_id == actor_id


def test_doble_aprobacion_es_idempotente(
    session: Session, incidente_id: int, actor_id: int
) -> None:
    """Criterio de aceptación: un doble clic no genera una segunda aprobación."""
    paso = persistir_plan(session, incidente_id, _PASOS)[0]
    assert paso.id is not None

    aprobar_paso(session, paso.id, actor_id=actor_id)
    with pytest.raises(TransicionInvalida):
        aprobar_paso(session, paso.id, actor_id=actor_id)

    # El estado sigue 'approved' y solo hay UNA entrada de auditoría de aprobación.
    actual = session.get(PasoMitigacion, paso.id)
    assert actual is not None and actual.status == EstadoMitigacion.APPROVED
    aprobaciones = session.exec(
        select(RegistroAuditoria).where(
            RegistroAuditoria.action == Accion.MITIGACION_APROBADA,
            RegistroAuditoria.entity_id == paso.id,
        )
    ).all()
    assert len(aprobaciones) == 1


def test_aprobacion_tras_reconexion_recarga_y_rechaza(
    session: Session, incidente_id: int, actor_id: int
) -> None:
    """Tras reconexión la pantalla recarga desde BD; reaprobar no tiene efecto."""
    paso = persistir_plan(session, incidente_id, _PASOS)[0]
    assert paso.id is not None
    aprobar_paso(session, paso.id, actor_id=actor_id)

    # La UI se reconecta y recarga el estado DESDE LA BASE (no desde memoria).
    recargados = cargar_pasos(session, incidente_id)
    objetivo = next(p for p in recargados if p.id == paso.id)
    assert objetivo.status == EstadoMitigacion.APPROVED

    # Un reintento de aprobación tras la recarga se rechaza sin efecto.
    with pytest.raises(TransicionInvalida):
        aprobar_paso(session, paso.id, actor_id=actor_id)


def test_rechazar_paso(session: Session, incidente_id: int, actor_id: int) -> None:
    paso = persistir_plan(session, incidente_id, _PASOS)[0]
    assert paso.id is not None

    rechazado = rechazar_paso(session, paso.id, actor_id=actor_id)
    assert rechazado.status == EstadoMitigacion.REJECTED


def test_no_se_aprueba_un_paso_ya_rechazado(
    session: Session, incidente_id: int, actor_id: int
) -> None:
    paso = persistir_plan(session, incidente_id, _PASOS)[0]
    assert paso.id is not None
    rechazar_paso(session, paso.id, actor_id=actor_id)

    with pytest.raises(TransicionInvalida):
        aprobar_paso(session, paso.id, actor_id=actor_id)


def test_aprobar_paso_inexistente(session: Session, actor_id: int) -> None:
    with pytest.raises(PasoNoEncontrado):
        aprobar_paso(session, 9999, actor_id=actor_id)


# --------------------------------------------------------------------------- #
# Edición: solo mientras sigue 'suggested'.
# --------------------------------------------------------------------------- #
def test_editar_paso_en_suggested(
    session: Session, incidente_id: int, actor_id: int
) -> None:
    paso = persistir_plan(session, incidente_id, _PASOS)[0]
    assert paso.id is not None

    editado = editar_paso(
        session, paso.id, actor_id=actor_id, descripcion="Aislar y notificar al CSIRT."
    )
    assert editado.description == "Aislar y notificar al CSIRT."


def test_no_editar_paso_ya_aprobado(
    session: Session, incidente_id: int, actor_id: int
) -> None:
    paso = persistir_plan(session, incidente_id, _PASOS)[0]
    assert paso.id is not None
    aprobar_paso(session, paso.id, actor_id=actor_id)

    with pytest.raises(TransicionInvalida):
        editar_paso(session, paso.id, actor_id=actor_id, descripcion="cambio tardío")


# --------------------------------------------------------------------------- #
# Recarga desde BD y "nada se ejecuta solo".
# --------------------------------------------------------------------------- #
def test_cargar_pasos_ordenados(session: Session, incidente_id: int) -> None:
    persistir_plan(session, incidente_id, _PASOS)
    pasos = cargar_pasos(session, incidente_id)
    assert [p.step_order for p in pasos] == [1, 2]


def test_nada_se_ejecuta_automaticamente(session: Session, incidente_id: int) -> None:
    """Persistir un plan jamás deja un paso 'approved' ni 'executed'."""
    persistir_plan(session, incidente_id, _PASOS)
    pasos = cargar_pasos(session, incidente_id)
    assert all(p.status == EstadoMitigacion.SUGGESTED for p in pasos)
    assert all(p.executed_at is None for p in pasos)
