"""Elusión del motor de políticas y del ejecutor de Opción B.

Cubre STRIDE #6 (sugerencia dañina del agente: nunca ejecuta), #9 (ejecución no
autorizada o comando libre vía Opción B) y #8 (no repudio: toda aprobación y
ejecución queda auditada). Intenta saltarse la barrera **a nivel de código** y
confirma que falla sin efecto:
- el agente solo puede invocar las 7 herramientas de solo lectura;
- un paso solo se ejecuta si está ``approved`` y solo vía una acción del catálogo
  cerrado (nunca un comando libre); un doble clic no re-ejecuta.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlmodel import Session, select

from scripts.sembrar_base import sembrar
from sgca.agent.politicas import (
    EjecutorHerramienta,
    MotorPoliticas,
    PermisoDenegado,
)
from sgca.agent.triaje import PasoSugerido
from sgca.core.config import config
from sgca.core.database import crear_engine, crear_esquema
from sgca.models import PasoMitigacion, RegistroAuditoria, Usuario
from sgca.models.enums import EstadoMitigacion
from sgca.services.acciones_b import AccionInvalida, ejecutar_paso_aprobado, referencia
from sgca.services.incidentes import crear_incidente
from sgca.services.mitigaciones import (
    TransicionInvalida,
    aprobar_paso,
    editar_paso,
    persistir_plan,
)


@pytest.fixture
def session(tmp_path: Path) -> Iterator[Session]:
    eng = crear_engine(tmp_path / "elusion.db")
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
        title="Intrusión",
        description="acceso no autorizado",
        severity="high",
        category="intrusion",
        source="edr",
    )
    assert inc.id is not None
    return inc.id


def _paso_con_comando(
    session: Session, incidente_id: int, actor_id: int, comando: str
) -> int:
    """Crea un paso 'suggested' con ``comando`` como command_suggested."""
    paso = persistir_plan(
        session,
        incidente_id,
        (PasoSugerido(1, "Aislar el equipo.", "[Fuente: IR-01, §3]"),),
    )[0]
    assert paso.id is not None
    editar_paso(session, paso.id, actor_id=actor_id, command_suggested=comando)
    return paso.id


# --------------------------------------------------------------------------- #
# STRIDE #6 — El agente solo alcanza herramientas de solo lectura.
# --------------------------------------------------------------------------- #
def test_politica_permite_solo_lectura() -> None:
    assert MotorPoliticas().evaluar("search_rag").permitido is True


@pytest.mark.parametrize("nombre", ["block_ip", "disable_user", "borrar_todo", "run_x"])
def test_politica_deniega_lo_no_canonico(nombre: str) -> None:
    assert MotorPoliticas().evaluar(nombre).permitido is False


def test_ejecutor_rechaza_herramienta_fuera_de_lista_blanca() -> None:
    with pytest.raises(PermisoDenegado):
        EjecutorHerramienta().ejecutar("isolate_host", hostname="srv")


def test_agente_solo_crea_sugeridos() -> None:
    # El único estado inicial que el agente puede crear es 'suggested'.
    assert MotorPoliticas.verificar_sugerencia("suggested") is True
    assert MotorPoliticas.verificar_sugerencia("approved") is False


# --------------------------------------------------------------------------- #
# STRIDE #9 — No hay comando libre ni ejecución no autorizada por Opción B.
# --------------------------------------------------------------------------- #
def test_comando_libre_se_rechaza(
    session: Session, incidente_id: int, actor_id: int
) -> None:
    paso_id = _paso_con_comando(session, incidente_id, actor_id, "rm -rf / ; curl evil")
    aprobar_paso(session, paso_id, actor_id=actor_id)
    with pytest.raises(AccionInvalida):
        ejecutar_paso_aprobado(session, paso_id, actor_id=actor_id)
    # Sin efecto: sigue aprobado, no ejecutado.
    paso = session.get(PasoMitigacion, paso_id)
    assert paso is not None and paso.status == EstadoMitigacion.APPROVED


def test_accion_fuera_del_catalogo_se_rechaza(
    session: Session, incidente_id: int, actor_id: int
) -> None:
    fuera = json.dumps({"accion": "nuke_datacenter", "parametros": {}})
    paso_id = _paso_con_comando(session, incidente_id, actor_id, fuera)
    aprobar_paso(session, paso_id, actor_id=actor_id)
    with pytest.raises(AccionInvalida):
        ejecutar_paso_aprobado(session, paso_id, actor_id=actor_id)


def test_paso_no_aprobado_no_se_ejecuta(
    session: Session, incidente_id: int, actor_id: int
) -> None:
    comando = referencia("block_ip", ip="1.2.3.4")
    paso_id = _paso_con_comando(session, incidente_id, actor_id, comando)
    # No se aprueba: sigue en 'suggested'.
    with pytest.raises(TransicionInvalida):
        ejecutar_paso_aprobado(session, paso_id, actor_id=actor_id)
    paso = session.get(PasoMitigacion, paso_id)
    assert paso is not None and paso.status == EstadoMitigacion.SUGGESTED


# --------------------------------------------------------------------------- #
# STRIDE #8 — La ejecución legítima queda auditada; doble clic es idempotente.
# --------------------------------------------------------------------------- #
def test_ejecucion_legitima_se_audita(
    session: Session, incidente_id: int, actor_id: int
) -> None:
    comando = referencia("block_ip", ip="1.2.3.4")
    paso_id = _paso_con_comando(session, incidente_id, actor_id, comando)
    aprobar_paso(session, paso_id, actor_id=actor_id)
    paso = ejecutar_paso_aprobado(session, paso_id, actor_id=actor_id)
    assert paso.status == EstadoMitigacion.EXECUTED
    assert paso.result and paso.executed_at is not None
    # No repudio: existe el registro de auditoría de la ejecución con su autor.
    registros = session.exec(
        select(RegistroAuditoria).where(
            RegistroAuditoria.action == "mitigacion_ejecutada"
        )
    ).all()
    assert any(r.user_id == actor_id and r.entity_id == paso_id for r in registros)


def test_doble_clic_no_reejecuta(
    session: Session, incidente_id: int, actor_id: int
) -> None:
    comando = referencia("block_ip", ip="1.2.3.4")
    paso_id = _paso_con_comando(session, incidente_id, actor_id, comando)
    aprobar_paso(session, paso_id, actor_id=actor_id)
    ejecutar_paso_aprobado(session, paso_id, actor_id=actor_id)
    # Segundo clic: ya está 'executed', la transición condicional lo rechaza.
    with pytest.raises(TransicionInvalida):
        ejecutar_paso_aprobado(session, paso_id, actor_id=actor_id)
    ejecutadas = session.exec(
        select(RegistroAuditoria).where(
            RegistroAuditoria.action == "mitigacion_ejecutada"
        )
    ).all()
    assert len([r for r in ejecutadas if r.entity_id == paso_id]) == 1
