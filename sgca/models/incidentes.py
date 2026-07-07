"""Dominio de incidentes: INCIDENTS, IOCS y MITIGATION_STEPS.

Mapea exactamente las claves foráneas del ER v1.1:
- INCIDENTS.created_by        -> USERS.id
- INCIDENTS.assigned_to       -> USERS.id        (nulo hasta asignar)
- IOCS.incident_id            -> INCIDENTS.id    (OBLIGATORIO, Regla de Oro)
- MITIGATION_STEPS.incident_id-> INCIDENTS.id    (OBLIGATORIO, Regla de Oro)
- MITIGATION_STEPS.approved_by-> USERS.id        (nulo hasta aprobar)

Regla de propiedad de transiciones (Sección 2): MITIGATION_STEPS.status nace
en 'suggested' creado SOLO por el usuario de sistema 'agent'; las transiciones
suggested→approved|rejected y approved→executed son humanas y auditadas.
"""

from datetime import datetime

from sqlmodel import Field, SQLModel

from sgca.models.base import ahora_utc, columna_estado
from sgca.models.enums import EstadoMitigacion


class Incidente(SQLModel, table=True):
    """Incidente de seguridad. Ancla de IOCs y pasos de mitigación."""

    __tablename__ = "incidents"

    id: int | None = Field(default=None, primary_key=True)
    title: str
    description: str
    severity: str
    status: str  # no es un enum del contrato (a diferencia de alertas/mitigaciones)
    category: str
    detected_at: datetime = Field(default_factory=ahora_utc)
    created_by: int = Field(foreign_key="users.id")
    assigned_to: int | None = Field(default=None, foreign_key="users.id")
    # Campos de cierre/lección: nulos durante el ciclo de vida hasta cerrarse.
    closed_at: datetime | None = Field(default=None)
    root_cause: str | None = Field(default=None)
    lessons_learned: str | None = Field(default=None)
    source: str


class Ioc(SQLModel, table=True):
    """Indicador de compromiso. Nace SIEMPRE con un incident_id válido."""

    __tablename__ = "iocs"

    id: int | None = Field(default=None, primary_key=True)
    incident_id: int = Field(foreign_key="incidents.id")
    type: str  # ip | domain | hash | url ... (cadena del ER)
    value: str = Field(index=True)  # se consulta por valor (herramienta lookup_ioc)
    tlp: str
    confidence: str | None = Field(default=None)
    is_malicious: bool = Field(default=False)
    first_seen: datetime = Field(default_factory=ahora_utc)
    last_seen: datetime = Field(default_factory=ahora_utc)
    source: str
    enrichment_json: str | None = Field(default=None)  # datos de intel (JSON)


class PasoMitigacion(SQLModel, table=True):
    """Paso de mitigación. El agente solo crea filas en estado 'suggested'."""

    __tablename__ = "mitigation_steps"

    id: int | None = Field(default=None, primary_key=True)
    incident_id: int = Field(foreign_key="incidents.id")
    step_order: int
    description: str
    command_suggested: str | None = Field(default=None)
    status: EstadoMitigacion = Field(
        default=EstadoMitigacion.SUGGESTED, sa_column=columna_estado(EstadoMitigacion)
    )
    approved_by: int | None = Field(default=None, foreign_key="users.id")
    executed_at: datetime | None = Field(default=None)
    result: str | None = Field(default=None)
