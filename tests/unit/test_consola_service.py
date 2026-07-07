"""Pruebas del servicio de la consola del analista.

Criterio de aceptación: el analista «pega un caso», recibe triaje y un plan
SUGERIDO. Se verifica con dobles del LLM y del RAG (sin Ollama ni Chroma):
- el incidente se crea ANTES de invocar al agente (Regla de Oro);
- los pasos del plan se persisten como 'suggested', anclados al incidente;
- el agente recibe la descripción del caso pegado.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from pathlib import Path

import pytest
from sqlmodel import Session, select

from scripts.sembrar_base import sembrar
from sgca.agent.triaje import PasoSugerido, Plan, Procedimiento, Triaje
from sgca.core.config import config
from sgca.core.database import crear_engine, crear_esquema
from sgca.models import Incidente, RegistroAuditoria, Usuario
from sgca.models.enums import EstadoMitigacion
from sgca.services.auditoria import Accion
from sgca.services.consola import investigar_caso


@pytest.fixture
def session(tmp_path: Path) -> Iterator[Session]:
    eng = crear_engine(tmp_path / "consola.db")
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


def _plan_falso() -> Plan:
    return Plan(
        triaje=Triaje(severidad="high", puntuacion=7.5, recomendacion="programada"),
        pasos=(
            PasoSugerido(1, "Aislar el equipo.", "[Fuente: IR-01, §3]"),
            PasoSugerido(2, "Preservar evidencia.", "[Fuente: IR-02, §1]"),
        ),
        razonamiento="El caso parece ransomware.",
    )


def test_investigar_crea_incidente_y_pasos_suggested(
    session: Session, actor_id: int
) -> None:
    capturado: dict[str, object] = {}

    def recuperar_fn(s: Session, consulta: str) -> Sequence[Procedimiento]:
        capturado["consulta"] = consulta
        return (Procedimiento("Procedimiento", "[Fuente: X, §1]"),)

    def generar_fn(
        *,
        severidad_base: str,
        descripcion_caso: str,
        procedimientos: Sequence[Procedimiento],
    ) -> Plan:
        capturado["descripcion"] = descripcion_caso
        capturado["severidad_base"] = severidad_base
        return _plan_falso()

    resultado = investigar_caso(
        session,
        actor_id=actor_id,
        titulo="Caso sospechoso",
        descripcion="log: cifrado masivo de archivos",
        severidad_base="high",
        recuperar_fn=recuperar_fn,
        generar_fn=generar_fn,
    )

    # Regla de Oro: el incidente existe y ancla los pasos.
    incidente = session.get(Incidente, resultado.incidente_id)
    assert incidente is not None
    assert incidente.description == "log: cifrado masivo de archivos"
    assert incidente.created_by == actor_id

    # Pasos persistidos como 'suggested', anclados al incidente.
    assert len(resultado.pasos) == 2
    assert all(p.status == EstadoMitigacion.SUGGESTED for p in resultado.pasos)
    assert all(p.incident_id == resultado.incidente_id for p in resultado.pasos)

    # El agente recibió la descripción del caso pegado.
    assert capturado["consulta"] == "log: cifrado masivo de archivos"
    assert capturado["descripcion"] == "log: cifrado masivo de archivos"
    assert capturado["severidad_base"] == "high"
    assert resultado.plan.triaje.severidad == "high"


def test_investigar_persiste_analisis_del_agente_en_audit_log(
    session: Session, actor_id: int
) -> None:
    """El detalle de incidente lee razonamiento/recomendación/severidad de aquí.

    El ER v1.3 no tiene un campo propio en INCIDENTS para el análisis del
    agente: se persiste en AUDIT_LOG (``Accion.AGENTE_COMPLETADO``), a nombre
    del usuario de sistema 'agent' (igual que los pasos 'suggested').
    """
    resultado = investigar_caso(
        session,
        actor_id=actor_id,
        titulo="Caso sospechoso",
        descripcion="log: cifrado masivo de archivos",
        severidad_base="high",
        recuperar_fn=lambda s, c: (),
        generar_fn=lambda **_: _plan_falso(),
    )

    entrada = session.exec(
        select(RegistroAuditoria).where(
            RegistroAuditoria.action == Accion.AGENTE_COMPLETADO
        )
    ).one()
    assert entrada.entity_type == "incidente"
    assert entrada.entity_id == resultado.incidente_id

    import json

    detalle = json.loads(entrada.detail_json or "{}")
    assert detalle["severidad"] == "high"
    assert detalle["recomendacion"] == "programada"
    assert detalle["razonamiento"] == "El caso parece ransomware."

    agente = session.exec(select(Usuario).where(Usuario.username == "agent")).one()
    assert entrada.user_id == agente.id


def test_titulo_vacio_usa_por_defecto(session: Session, actor_id: int) -> None:
    resultado = investigar_caso(
        session,
        actor_id=actor_id,
        titulo="   ",
        descripcion="actividad anómala",
        severidad_base="medium",
        recuperar_fn=lambda s, c: (),
        generar_fn=lambda **_: _plan_falso(),
    )
    incidente = session.get(Incidente, resultado.incidente_id)
    assert incidente is not None
    assert incidente.title == "Caso del analista"


def test_caso_vacio_rechazado_sin_crear_incidente(
    session: Session, actor_id: int
) -> None:
    def _no_llamar(*args: object, **kwargs: object) -> object:
        raise AssertionError("no debe invocarse al agente con un caso vacío")

    with pytest.raises(ValueError):
        investigar_caso(
            session,
            actor_id=actor_id,
            titulo="x",
            descripcion="   ",
            severidad_base="medium",
            recuperar_fn=_no_llamar,  # type: ignore[arg-type]
            generar_fn=_no_llamar,  # type: ignore[arg-type]
        )
    # No se creó ningún incidente.
    assert session.exec(select(Incidente)).all() == []
