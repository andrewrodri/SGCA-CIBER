"""Puente alerta → incidente → agente: acción "Investigar".

Cierra el recorrido de la tesis: una alerta del Vigilante (Fase 5) se convierte
en un incidente trabajable por el analista, sobre el que el agente sugiere un
plan. Este módulo es la BISAGRA de dominio (sin UI, testeable):

- ``investigar``: **transacción única** que crea (o vincula) el INCIDENTS y marca
  la alerta ``triaged`` con ``reviewed_by``/``incident_id``. Codifica la Regla de
  Oro v1.1: el incidente existe ANTES de invocar al agente, de modo que los IOCs
  y MITIGATION_STEPS nacen siempre con un ``incident_id`` válido. El agente se
  invoca DESPUÉS, fuera de esta función (la consola, ).
- ``confirmar_incidente`` / ``descartar_falso_positivo``: cierres del triaje que
  llevan la alerta a ``escalated`` o ``dismissed`` (y cierran el incidente en el
  falso positivo, alimentando la métrica de la 7.1).

Transición condicional atómica (igual que ``mitigaciones``): cada cambio de
estado es un UPDATE con guarda en el WHERE; si el estado previo no coincide,
``rowcount == 0`` y se rechaza SIN efecto. Así un doble clic no crea dos
incidentes ni duplica la escalada. La atomicidad incidente+alerta la garantiza la
transacción de ``get_session`` (commit al salir, rollback ante excepción).

Patrón transaccional: las funciones reciben la sesión, hacen ``flush``/``execute``
pero NO confirman; la acción y su auditoría viven en la transacción de quien abre
la sesión.
"""

from __future__ import annotations

from sqlalchemy import update
from sqlmodel import Session, col

from sgca.models import AlertaAgente, Incidente
from sgca.models.enums import EstadoAlerta
from sgca.services.auditoria import Accion, registrar
from sgca.services.incidentes import (
    ESTADO_ABIERTO,
    IncidenteNoEncontrado,
    cerrar_incidente,
    crear_incidente,
)

# Metadatos del incidente nacido de una alerta (no vienen de la señal cruda).
_CATEGORIA_ALERTA = "deteccion"
_FUENTE_ALERTA = "vigilante"
# Causa raíz por defecto al cerrar un incidente como falso positivo (7.1).
_CAUSA_FALSO_POSITIVO = "Falso positivo confirmado por el analista"


class AlertaNoEncontrada(LookupError):
    """No existe una alerta con el identificador dado."""


class TransicionAlertaInvalida(RuntimeError):
    """La alerta no estaba en el estado previo esperado; la transición no procede."""


def _obtener_alerta(session: Session, alerta_id: int) -> AlertaAgente:
    """Devuelve la alerta o lanza ``AlertaNoEncontrada``."""
    alerta = session.get(AlertaAgente, alerta_id)
    if alerta is None:
        raise AlertaNoEncontrada(f"alerta {alerta_id} inexistente")
    return alerta


def _transicionar_alerta(
    session: Session,
    alerta_id: int,
    *,
    desde: EstadoAlerta,
    hacia: EstadoAlerta,
    valores_extra: dict[str, object] | None = None,
) -> AlertaAgente:
    """Transición condicional atómica ``desde`` → ``hacia`` de una alerta.

    UPDATE con guarda (``WHERE status = desde``): si el estado previo no coincide,
    ``rowcount == 0`` y se lanza ``TransicionAlertaInvalida`` sin efecto
    (idempotencia ante doble clic). ``valores_extra`` fija en el MISMO update
    otros campos (``reviewed_by``, ``incident_id``).
    """
    valores: dict[str, object] = {"status": hacia}
    if valores_extra:
        valores.update(valores_extra)

    sentencia = (
        update(AlertaAgente)
        .where(col(AlertaAgente.id) == alerta_id)
        .where(col(AlertaAgente.status) == desde)
        .values(**valores)
        .execution_options(synchronize_session=False)
    )
    resultado = session.execute(sentencia)
    if resultado.rowcount == 0:  # type: ignore[attr-defined]
        alerta = _obtener_alerta(session, alerta_id)
        raise TransicionAlertaInvalida(
            f"la alerta {alerta_id} no está en '{desde}' (está en '{alerta.status}'); "
            "transición rechazada sin efecto"
        )

    alerta = _obtener_alerta(session, alerta_id)
    session.refresh(alerta)  # el UPDATE no pasó por el ORM: refresca la instancia
    return alerta


def investigar(
    session: Session,
    *,
    alerta_id: int,
    analista_id: int,
    incidente_existente_id: int | None = None,
) -> Incidente:
    """Convierte una alerta ``new`` en incidente y la marca ``triaged``.

    Transacción única (Regla de Oro v1.1): primero crea o vincula el INCIDENTS,
    luego lleva la alerta a ``triaged`` fijando ``reviewed_by`` e ``incident_id``.
    El incidente hereda severidad, fecha de detección y fuente de la alerta; el
    título usa el ``summary`` (nunca el ``raw_match`` crudo). El agente se invoca
    DESPUÉS, fuera de aquí.

    ``incidente_existente_id`` vincula a un incidente ya abierto en vez de crear
    uno nuevo (agrupar señales del mismo caso).
    """
    alerta = _obtener_alerta(session, alerta_id)

    if incidente_existente_id is not None:
        incidente = session.get(Incidente, incidente_existente_id)
        if incidente is None:
            raise IncidenteNoEncontrado(
                f"incidente {incidente_existente_id} inexistente"
            )
        if incidente.status != ESTADO_ABIERTO:
            raise ValueError("no se puede vincular a un incidente cerrado")
    else:
        incidente = crear_incidente(
            session,
            actor_id=analista_id,
            title=alerta.summary.strip() or f"Alerta {alerta_id}",
            description=alerta.raw_match,
            severity=alerta.severity,
            category=_CATEGORIA_ALERTA,
            source=_FUENTE_ALERTA,
        )
        # Hereda la fecha de detección de la alerta (no el instante del alta).
        incidente.detected_at = alerta.created_at
        session.add(incidente)
        session.flush()

    assert incidente.id is not None
    _transicionar_alerta(
        session,
        alerta_id,
        desde=EstadoAlerta.NEW,
        hacia=EstadoAlerta.TRIAGED,
        valores_extra={"reviewed_by": analista_id, "incident_id": incidente.id},
    )
    registrar(
        session,
        actor_id=analista_id,
        accion=Accion.ALERTA_INVESTIGADA,
        entidad="alerta",
        entidad_id=alerta_id,
        detalle={
            "incident_id": incidente.id,
            "vinculada": incidente_existente_id is not None,
        },
    )
    return incidente


def confirmar_incidente(
    session: Session, *, alerta_id: int, analista_id: int
) -> AlertaAgente:
    """Confirma la alerta investigada como incidente real: ``triaged`` → ``escalated``.

    El incidente vinculado sigue abierto para trabajarlo; solo cambia el estado de
    la alerta y se audita.
    """
    alerta = _transicionar_alerta(
        session,
        alerta_id,
        desde=EstadoAlerta.TRIAGED,
        hacia=EstadoAlerta.ESCALATED,
    )
    registrar(
        session,
        actor_id=analista_id,
        accion=Accion.ALERTA_ESCALADA,
        entidad="alerta",
        entidad_id=alerta_id,
        detalle={"incident_id": alerta.incident_id},
    )
    return alerta


def descartar_falso_positivo(
    session: Session, *, alerta_id: int, analista_id: int
) -> AlertaAgente:
    """Descarta la alerta como falso positivo: ``triaged`` → ``dismissed``.

    Cierra también el incidente vinculado con causa "falso positivo" (categoría de
    la métrica de la 7.1). La transición de la alerta es condicional; el cierre del
    incidente reutiliza ``cerrar_incidente`` (idempotente si ya estaba cerrado).
    """
    alerta = _transicionar_alerta(
        session,
        alerta_id,
        desde=EstadoAlerta.TRIAGED,
        hacia=EstadoAlerta.DISMISSED,
    )
    if alerta.incident_id is not None:
        incidente = session.get(Incidente, alerta.incident_id)
        if incidente is not None and incidente.status == ESTADO_ABIERTO:
            cerrar_incidente(
                session,
                alerta.incident_id,
                actor_id=analista_id,
                root_cause=_CAUSA_FALSO_POSITIVO,
            )
    registrar(
        session,
        actor_id=analista_id,
        accion=Accion.ALERTA_DESCARTADA,
        entidad="alerta",
        entidad_id=alerta_id,
        detalle={"incident_id": alerta.incident_id, "motivo": "falso_positivo"},
    )
    return alerta
