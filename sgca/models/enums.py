"""Enumeraciones de estado y reglas de propiedad de transiciones (Sección 2).

Los **valores** de estos enums son CANÓNICOS del contrato (cadenas exactas que
viajan a la base de datos y a la lógica de máquinas de estado); no se cambian.

Propiedad de las transiciones (quién puede cambiar cada estado):
- MITIGATION_STEPS: el estado inicial 'suggested' lo crea ÚNICAMENTE el usuario
  de sistema 'agent'. El resto de transiciones (suggested→approved|rejected y
  approved→executed) son SIEMPRE humanas, condicionales y auditadas.
- AGENT_ALERTS: las transiciones (new→triaged→validated|dismissed|escalated) son
  humanas; nada cambia de estado de forma implícita.
"""

from enum import StrEnum


class EstadoMitigacion(StrEnum):
    """Estado de un paso de mitigación (MITIGATION_STEPS.status).

    Transiciones válidas: suggested→approved|rejected; approved→executed.
    """

    SUGGESTED = "suggested"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXECUTED = "executed"


class EstadoAlerta(StrEnum):
    """Estado de una alerta del agente (AGENT_ALERTS.status).

    Transiciones válidas: new→triaged→validated|dismissed|escalated.
    """

    NEW = "new"
    TRIAGED = "triaged"
    VALIDATED = "validated"
    DISMISSED = "dismissed"
    ESCALATED = "escalated"


# Estados "abiertos" de una alerta a efectos de deduplicación. DEBE mantenerse
# sincronizado con la cláusula WHERE del índice único parcial creado en
# sgca/core/database.py (Escalón 3): WHERE status IN ('new', 'triaged').
ESTADOS_ALERTA_ABIERTOS: tuple[EstadoAlerta, ...] = (
    EstadoAlerta.NEW,
    EstadoAlerta.TRIAGED,
)


if __name__ == "__main__":
    # ponytail: autocomprobación mínima de que los valores canónicos no se rompan.
    assert EstadoMitigacion.SUGGESTED == "suggested"
    assert EstadoAlerta.NEW == "new" and EstadoAlerta.TRIAGED == "triaged"
    assert set(ESTADOS_ALERTA_ABIERTOS) == {EstadoAlerta.NEW, EstadoAlerta.TRIAGED}
    print("enums OK")
