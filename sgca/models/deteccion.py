"""Dominio de detección: reglas, fuentes de log y alertas del Vigilante.

Entidades del ER v1.1: DETECTION_RULES, LOG_SOURCES y AGENT_ALERTS. Mapea
exactamente las claves foráneas del diagrama:
- AGENT_ALERTS.rule_id        -> DETECTION_RULES.id
- AGENT_ALERTS.log_source_id  -> LOG_SOURCES.id
- AGENT_ALERTS.reviewed_by    -> USERS.id            (nulo hasta "Investigar")
- AGENT_ALERTS.incident_id    -> INCIDENTS.id        (nulo hasta escalar)

NOTA DE ORDEN: el FK incident_id apunta a INCIDENTS, que se define en
sgca/models/incidentes.py (dominio aún no creado). Esto es válido: SQLAlchemy
resuelve los FK por nombre de tabla en el momento de `create_all`, que solo se
ejecuta cuando existan las 15 entidades (Escalón 3). Importar este módulo no
dispara esa resolución.
"""

from datetime import datetime

from sqlmodel import Field, SQLModel

from sgca.models.base import ahora_utc, columna_estado
from sgca.models.enums import EstadoAlerta


class ReglaDeteccion(SQLModel, table=True):
    """Regla de detección curada (Sigma o YARA), etiquetada con MITRE ATT&CK."""

    __tablename__ = "detection_rules"

    id: int | None = Field(default=None, primary_key=True)
    name: str = Field(index=True)
    type: str  # 'sigma' | 'yara' (cadena canónica del ER)
    rule_ref: str  # ruta/referencia al archivo de regla curada
    enabled: bool = Field(default=True)
    severity: str
    # v1.1: técnica MITRE ATT&CK (vacía si la regla no la trae).
    mitre_attack: str = Field(default="")
    description: str | None = Field(default=None)


class FuenteLog(SQLModel, table=True):
    """Fuente de log vigilada; last_offset permite lectura incremental."""

    __tablename__ = "log_sources"

    id: int | None = Field(default=None, primary_key=True)
    name: str = Field(index=True)
    path: str
    format: str
    enabled: bool = Field(default=True)
    last_offset: int = Field(default=0)


class AlertaAgente(SQLModel, table=True):
    """Alerta generada por el Vigilante (señal determinista, no incidente).

    Campos v1.1 de deduplicación: la unicidad de dedup_hash es CONDICIONAL (solo
    alertas abiertas) y se impone con un índice único PARCIAL creado en
    sgca/core/database.py (Escalón 3), no con unique=True.
    """

    __tablename__ = "agent_alerts"

    id: int | None = Field(default=None, primary_key=True)
    rule_id: int = Field(foreign_key="detection_rules.id")
    log_source_id: int = Field(foreign_key="log_sources.id")
    rule_type: str  # 'sigma' | 'yara' (denormalizado para la consola)
    severity: str
    raw_match: str  # fragmento que coincidió (truncado por el watcher en Fase 5)
    summary: str
    status: EstadoAlerta = Field(
        default=EstadoAlerta.NEW, sa_column=columna_estado(EstadoAlerta)
    )
    # v1.1: deduplicación (regla + fuente + clave normalizada de la coincidencia).
    dedup_hash: str = Field(index=True)
    count: int = Field(default=1)
    last_seen: datetime = Field(default_factory=ahora_utc)
    created_at: datetime = Field(default_factory=ahora_utc)
    reviewed_by: int | None = Field(default=None, foreign_key="users.id")
    incident_id: int | None = Field(default=None, foreign_key="incidents.id")
