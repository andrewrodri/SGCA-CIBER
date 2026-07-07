"""Orquestación de la consola del analista.

Integra el flujo «pegar un caso -> triaje + plan sugerido»: crea el incidente,
recupera procedimientos del RAG, genera el plan y lo persiste como
pasos 'suggested'. La aprobación/rechazo posterior usa el servicio
de mitigaciones directamente.

Regla de Oro v1.1 (codificada aquí): la investigación crea o vincula el
INCIDENTS **antes** de invocar al agente, de modo que los MITIGATION_STEPS nacen
siempre con un ``incident_id`` válido.

Lógica de dominio FUERA del estado de Reflex (testeable sin UI). La generación
(LLM) y la recuperación (RAG) se **inyectan** como funciones: el estado pasa las
reales; las pruebas pasan dobles, sin depender de Ollama ni Chroma.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

from sqlmodel import Session

from sgca.agent.triaje import Plan, Procedimiento
from sgca.models import PasoMitigacion
from sgca.services.auditoria import Accion, registrar
from sgca.services.incidentes import crear_incidente
from sgca.services.mitigaciones import obtener_usuario_agente, persistir_plan

# Metadatos del incidente creado desde la consola (no vienen del caso pegado).
_CATEGORIA_CONSOLA = "triaje"
_FUENTE_CONSOLA = "consola"
_TITULO_POR_DEFECTO = "Caso del analista"


class RecuperarProcedimientos(Protocol):
    """Recupera procedimientos del RAG para fundamentar el plan (inyectable)."""

    def __call__(self, session: Session, consulta: str) -> Sequence[Procedimiento]: ...


class GenerarPlan(Protocol):
    """Genera el plan de mitigación a partir del caso (inyectable)."""

    def __call__(
        self,
        *,
        severidad_base: str,
        descripcion_caso: str,
        procedimientos: Sequence[Procedimiento],
    ) -> Plan: ...


@dataclass
class ResultadoInvestigacion:
    """Salida de una investigación: incidente creado, plan y pasos persistidos."""

    incidente_id: int
    plan: Plan
    pasos: list[PasoMitigacion]


def analizar_incidente(
    session: Session,
    *,
    incidente_id: int,
    descripcion: str,
    severidad_base: str,
    recuperar_fn: RecuperarProcedimientos,
    generar_fn: GenerarPlan,
) -> ResultadoInvestigacion:
    """Corre el agente sobre un incidente YA existente: RAG + plan + persistencia.

    Es la mitad "agente" del flujo, sin crear el incidente: la usa la consola
    (tras ``crear_incidente``) y el puente de la 5.7 (tras ``investigar``, cuando
    el incidente ya nació de una alerta). Nada se ejecuta: los pasos nacen
    'suggested' para aprobación humana. ``descripcion`` entra al prompt del agente
    delimitada como DATO NO CONFIABLE dentro del generador.
    """
    if not descripcion.strip():
        raise ValueError("el caso a investigar no puede estar vacío")

    procedimientos = recuperar_fn(session, descripcion)
    plan = generar_fn(
        severidad_base=severidad_base,
        descripcion_caso=descripcion,
        procedimientos=procedimientos,
    )
    pasos = persistir_plan(session, incidente_id, plan.pasos)

    # Persiste el resultado del análisis (severidad, recomendación, razonamiento)
    # en AUDIT_LOG: el ER v1.3 no tiene un campo propio para ello en INCIDENTS, y
    # AUDIT_LOG ya existe para dejar rastro de acciones del agente. Así el
    # «Detalle de incidente» puede mostrar lo que dijo el análisis sin ampliar el
    # esquema. Actor: el usuario de sistema 'agent' (igual que los pasos 'suggested').
    agente = obtener_usuario_agente(session)
    assert agente.id is not None
    registrar(
        session,
        actor_id=agente.id,
        accion=Accion.AGENTE_COMPLETADO,
        entidad="incidente",
        entidad_id=incidente_id,
        detalle={
            "severidad": plan.triaje.severidad,
            "recomendacion": plan.triaje.recomendacion,
            "razonamiento": plan.razonamiento,
        },
    )

    return ResultadoInvestigacion(incidente_id=incidente_id, plan=plan, pasos=pasos)


def investigar_caso(
    session: Session,
    *,
    actor_id: int,
    titulo: str,
    descripcion: str,
    severidad_base: str,
    recuperar_fn: RecuperarProcedimientos,
    generar_fn: GenerarPlan,
) -> ResultadoInvestigacion:
    """Crea el incidente, genera el plan y lo persiste como pasos 'suggested'.

    Orden (Regla de Oro): primero el incidente (lo crea el analista), luego el
    agente razona. ``recuperar_fn``/``generar_fn`` se inyectan para no acoplar el
    dominio al LLM ni a la base vectorial.
    """
    if not descripcion.strip():
        raise ValueError("el caso a investigar no puede estar vacío")

    incidente = crear_incidente(
        session,
        actor_id=actor_id,
        title=titulo.strip() or _TITULO_POR_DEFECTO,
        description=descripcion,
        severity=severidad_base,
        category=_CATEGORIA_CONSOLA,
        source=_FUENTE_CONSOLA,
    )
    assert incidente.id is not None

    return analizar_incidente(
        session,
        incidente_id=incidente.id,
        descripcion=descripcion,
        severidad_base=severidad_base,
        recuperar_fn=recuperar_fn,
        generar_fn=generar_fn,
    )
