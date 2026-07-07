"""Resumen del tablero (Panel) del analista.

Agrega en SQL lo que el analista necesita ver al entrar: cuántos incidentes
siguen abiertos, cuántas alertas del Vigilante están sin triar y cuántos pasos de
mitigación aprobados esperan ejecución, más las últimas filas de cada cosa para
enlazar directo. Sin lógica de negocio ni mutaciones: solo lectura para pintar.
"""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import func
from sqlmodel import Session, col, select

from sgca.models import AlertaAgente, Incidente, PasoMitigacion
from sgca.models.enums import (
    ESTADOS_ALERTA_ABIERTOS,
    EstadoAlerta,
    EstadoMitigacion,
)

# Estados de incidente considerados "en curso" para el contador del Panel.
_ESTADOS_INCIDENTE_ABIERTO: tuple[str, ...] = ("open", "escalated")


@dataclass
class ResumenPanel:
    """Instantánea del Panel: contadores + últimas filas para enlazar."""

    incidentes_abiertos: int
    alertas_sin_triar: int
    pasos_por_ejecutar: int
    ultimos_incidentes: list[Incidente]
    ultimas_alertas: list[AlertaAgente]


def resumen_panel(session: Session, *, limite: int = 6) -> ResumenPanel:
    """Calcula el resumen del Panel en una sola pasada (contadores agregados)."""
    incidentes_abiertos = session.exec(
        select(func.count())
        .select_from(Incidente)
        .where(col(Incidente.status).in_(_ESTADOS_INCIDENTE_ABIERTO))
    ).one()
    alertas_sin_triar = session.exec(
        select(func.count())
        .select_from(AlertaAgente)
        .where(AlertaAgente.status == EstadoAlerta.NEW)
    ).one()
    pasos_por_ejecutar = session.exec(
        select(func.count())
        .select_from(PasoMitigacion)
        .where(PasoMitigacion.status == EstadoMitigacion.APPROVED)
    ).one()

    ultimos_incidentes = list(
        session.exec(
            select(Incidente).order_by(col(Incidente.id).desc()).limit(limite)
        ).all()
    )
    ultimas_alertas = list(
        session.exec(
            select(AlertaAgente)
            .where(col(AlertaAgente.status).in_(ESTADOS_ALERTA_ABIERTOS))
            .order_by(col(AlertaAgente.id).desc())
            .limit(limite)
        ).all()
    )
    return ResumenPanel(
        incidentes_abiertos=incidentes_abiertos,
        alertas_sin_triar=alertas_sin_triar,
        pasos_por_ejecutar=pasos_por_ejecutar,
        ultimos_incidentes=ultimos_incidentes,
        ultimas_alertas=ultimas_alertas,
    )
