"""Métricas del tablero del Administrador.

Las cinco métricas de respuesta del Maestro, **agregadas en SQL** (nunca
paseando la tabla en Python: el tablero debe abrir rápido con miles de
alertas):

1. **MTTA** — tiempo medio hasta el triaje (``alerta.created_at`` → momento en que
   pasó a ``triaged``, tomado de la auditoría ``alerta_investigada``).
2. **MTTR** — tiempo medio de resolución (``alerta.created_at`` → ``incidente
   .closed_at``), **excluyendo los falsos positivos** (``dismissed``): son su
   propia métrica, no "resueltos".
3. **Tasa de falsos positivos por regla** — ``dismissed/total`` por ``rule_id``.
4. **Factor de deduplicación** — ``SUM(count)/COUNT(*)`` sobre las alertas.
5. **Tasa de aprobación sin edición** — pasos aprobados SIN una auditoría
   ``paso_editado`` / total de pasos sugeridos (interpretación A: el rastro de
   auditoría es la evidencia de que hubo edición).

Más los tres gráficos adicionales que pide la  del Maestro:

6. **Frecuencia de consultas por tipo** — mensajes de usuario (``chat_messages
   .role = 'user'``) agrupados por módulo de chat (``chat_sessions.module``).
7. **Categorías de incidentes** — distribución de ``incidents.category``.
8. **Evolución del repositorio de conocimiento** — documentos ingeridos por
   mes y su acumulado, sobre ``knowledge_documents.ingested_at``.

Notas de agregación:
- Las diferencias de tiempo usan ``julianday`` de SQLite (los datetimes se guardan
  naive-UTC, así que ``julianday`` los parsea sin la zona) × 86400 = segundos.
- ``AVG`` sobre un conjunto vacío devuelve ``NULL`` → ``None`` (sin datos aún).
- El acumulado de la evolución del conocimiento usa ``SUM() OVER`` (función de
  ventana de SQLite), no un bucle en Python.
"""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import text
from sqlmodel import Session

# --- Consultas SQL (una por métrica) --------------------------------------- #
_SQL_MTTA = text(
    """
    SELECT AVG((julianday(a.created_at) - julianday(al.created_at)) * 86400.0)
    FROM agent_alerts al
    JOIN audit_log a
      ON a.action = 'alerta_investigada'
     AND a.entity_type = 'alerta'
     AND a.entity_id = al.id
    """
)

_SQL_MTTR = text(
    """
    SELECT AVG((julianday(i.closed_at) - julianday(al.created_at)) * 86400.0)
    FROM agent_alerts al
    JOIN incidents i ON i.id = al.incident_id
    WHERE i.closed_at IS NOT NULL
      AND al.status != 'dismissed'
    """
)

_SQL_FP_POR_REGLA = text(
    """
    SELECT rule_id,
           COUNT(*) AS total,
           SUM(CASE WHEN status = 'dismissed' THEN 1 ELSE 0 END) AS descartadas
    FROM agent_alerts
    GROUP BY rule_id
    ORDER BY rule_id
    """
)

_SQL_DEDUP = text(
    """
    SELECT CAST(SUM(count) AS FLOAT) / COUNT(*)
    FROM agent_alerts
    """
)

# Numerador: pasos con 'mitigacion_aprobada' y SIN 'paso_editado'.
# Denominador: pasos con 'paso_sugerido' (total sugeridos, por el Maestro).
_SQL_APROBACION_SIN_EDICION = text(
    """
    SELECT
      (SELECT COUNT(DISTINCT ap.entity_id)
         FROM audit_log ap
        WHERE ap.action = 'mitigacion_aprobada'
          AND ap.entity_type = 'paso_mitigacion'
          AND NOT EXISTS (
              SELECT 1 FROM audit_log ed
               WHERE ed.action = 'paso_editado'
                 AND ed.entity_type = 'paso_mitigacion'
                 AND ed.entity_id = ap.entity_id)),
      (SELECT COUNT(DISTINCT su.entity_id)
         FROM audit_log su
        WHERE su.action = 'paso_sugerido'
          AND su.entity_type = 'paso_mitigacion')
    """
)

_SQL_CONSULTAS_POR_MODULO = text(
    """
    SELECT cs.module, COUNT(*) AS total
    FROM chat_messages cm
    JOIN chat_sessions cs ON cs.id = cm.session_id
    WHERE cm.role = 'user'
    GROUP BY cs.module
    ORDER BY total DESC
    """
)

_SQL_INCIDENTES_POR_CATEGORIA = text(
    """
    SELECT category, COUNT(*) AS total
    FROM incidents
    GROUP BY category
    ORDER BY total DESC
    """
)

_SQL_EVOLUCION_CONOCIMIENTO = text(
    """
    SELECT mes, total, SUM(total) OVER (ORDER BY mes) AS acumulado
    FROM (
        SELECT strftime('%Y-%m', ingested_at) AS mes, COUNT(*) AS total
        FROM knowledge_documents
        GROUP BY mes
    )
    ORDER BY mes
    """
)


@dataclass(frozen=True)
class TasaRegla:
    """Tasa de falsos positivos de una regla de detección."""

    rule_id: int
    total: int
    descartadas: int
    tasa: float


@dataclass(frozen=True)
class ConsultaPorModulo:
    """Cuántas consultas de usuario recibió cada módulo de chat."""

    modulo: str
    total: int


@dataclass(frozen=True)
class IncidentePorCategoria:
    """Cuántos incidentes hay por categoría."""

    categoria: str
    total: int


@dataclass(frozen=True)
class PuntoEvolucionConocimiento:
    """Documentos de conocimiento ingeridos en un mes, y el acumulado hasta él."""

    mes: str
    total: int
    acumulado: int


@dataclass(frozen=True)
class Metricas:
    """Instantánea de las métricas del tablero, lista para el render."""

    mtta_segundos: float | None
    mttr_segundos: float | None
    factor_deduplicacion: float
    tasa_aprobacion_sin_edicion: float
    fp_por_regla: list[TasaRegla]
    consultas_por_modulo: list[ConsultaPorModulo]
    incidentes_por_categoria: list[IncidentePorCategoria]
    evolucion_conocimiento: list[PuntoEvolucionConocimiento]


def mtta_segundos(session: Session) -> float | None:
    """Tiempo medio (segundos) desde que nace la alerta hasta su triaje."""
    return session.execute(_SQL_MTTA).one()[0]


def mttr_segundos(session: Session) -> float | None:
    """Tiempo medio (segundos) de resolución, excluyendo falsos positivos."""
    return session.execute(_SQL_MTTR).one()[0]


def tasa_falsos_positivos_por_regla(session: Session) -> list[TasaRegla]:
    """Tasa de descartes (``dismissed/total``) por regla, ordenada por ``rule_id``."""
    filas = session.execute(_SQL_FP_POR_REGLA).all()
    return [
        TasaRegla(
            rule_id=int(f[0]),
            total=int(f[1]),
            descartadas=int(f[2]),
            tasa=(f[2] / f[1]) if f[1] else 0.0,
        )
        for f in filas
    ]


def factor_deduplicacion(session: Session) -> float:
    """``SUM(count)/COUNT(*)``: cuántas señales colapsa en promedio cada alerta."""
    valor = session.execute(_SQL_DEDUP).one()[0]
    return float(valor) if valor is not None else 0.0


def tasa_aprobacion_sin_edicion(session: Session) -> float:
    """Fracción de pasos sugeridos que se aprobaron sin edición (interpretación A)."""
    sin_edicion, total = session.execute(_SQL_APROBACION_SIN_EDICION).one()
    return (sin_edicion / total) if total else 0.0


def consultas_por_modulo(session: Session) -> list[ConsultaPorModulo]:
    """Frecuencia de consultas de usuario por módulo de chat, de mayor a menor."""
    filas = session.execute(_SQL_CONSULTAS_POR_MODULO).all()
    return [ConsultaPorModulo(modulo=f[0], total=int(f[1])) for f in filas]


def incidentes_por_categoria(session: Session) -> list[IncidentePorCategoria]:
    """Distribución de incidentes por categoría, de mayor a menor."""
    filas = session.execute(_SQL_INCIDENTES_POR_CATEGORIA).all()
    return [IncidentePorCategoria(categoria=f[0], total=int(f[1])) for f in filas]


def evolucion_conocimiento(session: Session) -> list[PuntoEvolucionConocimiento]:
    """Documentos de conocimiento ingeridos por mes, con su acumulado."""
    filas = session.execute(_SQL_EVOLUCION_CONOCIMIENTO).all()
    return [
        PuntoEvolucionConocimiento(mes=f[0], total=int(f[1]), acumulado=int(f[2]))
        for f in filas
    ]


def resumen(session: Session) -> Metricas:
    """Calcula todas las métricas de una vez (para la página ``/admin/metricas``)."""
    return Metricas(
        mtta_segundos=mtta_segundos(session),
        mttr_segundos=mttr_segundos(session),
        factor_deduplicacion=factor_deduplicacion(session),
        tasa_aprobacion_sin_edicion=tasa_aprobacion_sin_edicion(session),
        fp_por_regla=tasa_falsos_positivos_por_regla(session),
        consultas_por_modulo=consultas_por_modulo(session),
        incidentes_por_categoria=incidentes_por_categoria(session),
        evolucion_conocimiento=evolucion_conocimiento(session),
    )
