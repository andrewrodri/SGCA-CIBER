"""Flujo de aprobación de mitigaciones — humano en el lazo.

Persiste los pasos del plan como MITIGATION_STEPS en estado
'suggested' (los crea SOLO el usuario de sistema 'agent') y construye las
acciones humanas de aprobar, editar y rechazar.

Patrón absorbido de ZAK (``zak/core/audit/events.py`` + ``llm_agent.py``,
Apache-2.0, ver NOTICE): los eventos ``HUMAN_APPROVAL_GRANTED/DENIED`` se mapean
a nuestro AUDIT_LOG (``MITIGACION_APROBADA/RECHAZADA``). El gate
``wait_for_approval`` de ZAK es un callback EN MEMORIA dentro del lazo del
agente; aquí la aprobación es una **transición de estado DURABLE en la base**,
fuera del lazo del LLM, que sobrevive a una desconexión del analista.

Transición condicional atómica (clave del contrato): cada cambio de estado es un
UPDATE con guarda en el WHERE (``... WHERE status = 'suggested'``). Si el estado
previo no coincide, ``rowcount == 0`` y la operación se rechaza SIN efecto. Esto
hace la aprobación idempotente: un doble clic o una repetición tras reconexión
no produce una segunda aprobación ni un estado inconsistente. La pantalla recarga
con ``cargar_pasos`` (desde la base, nunca desde la memoria de sesión).

Patrón transaccional (igual que ``incidentes`` y ``auditoria``): las funciones
reciben la sesión, hacen ``flush`` pero NO confirman; la acción y su auditoría
viven en la misma transacción que abre quien llama.
"""

from __future__ import annotations

from collections.abc import Iterable

from sqlalchemy import update
from sqlmodel import Session, col, select

from sgca.agent.triaje import PasoSugerido
from sgca.models import Incidente, PasoMitigacion, Usuario
from sgca.models.enums import EstadoMitigacion
from sgca.services.auditoria import Accion, registrar
from sgca.services.incidentes import IncidenteNoEncontrado

# Nombre del usuario de sistema que crea los pasos 'suggested' (sembrado en 1.3).
USERNAME_AGENTE = "agent"


class PasoNoEncontrado(LookupError):
    """No existe un paso de mitigación con el identificador dado."""


class TransicionInvalida(RuntimeError):
    """El paso no estaba en el estado previo esperado; la transición no procede."""


def obtener_usuario_agente(session: Session) -> Usuario:
    """Devuelve el usuario de sistema 'agent' (actor de los pasos sugeridos)."""
    agente = session.exec(
        select(Usuario).where(
            Usuario.username == USERNAME_AGENTE,
            Usuario.is_system == True,  # noqa: E712
        )
    ).first()
    if agente is None:
        raise LookupError("usuario de sistema 'agent' no sembrado")
    return agente


def persistir_plan(
    session: Session,
    incidente_id: int,
    pasos: Iterable[PasoSugerido],
    *,
    agente_id: int | None = None,
) -> list[PasoMitigacion]:
    """Persiste los pasos de un plan como MITIGATION_STEPS en estado 'suggested'.

    Regla de Oro: verifica que el incidente exista (los pasos nacen anclados a un
    ``incident_id`` válido). Actor de cada alta: el usuario de sistema 'agent'.
    Nada nace aprobado ni ejecutado: todo paso entra como 'suggested'.
    """
    if session.get(Incidente, incidente_id) is None:
        raise IncidenteNoEncontrado(f"incidente {incidente_id} inexistente")
    if agente_id is None:
        agente_id = obtener_usuario_agente(session).id
    assert agente_id is not None

    # Import perezoso: mapeo_b → acciones_b → este módulo (evita el ciclo al cargar).
    from sgca.agent.mapeo_b import sugerir_command_suggested

    creados: list[PasoMitigacion] = []
    for paso in pasos:
        # La cita del procedimiento se conserva en la descripción para el analista.
        descripcion = f"{paso.descripcion} {paso.cita}".strip()
        # Mapeo DETERMINISTA (no LLM) del paso a una acción reversible del catálogo
        # Opción B, si su verbo + indicador concreto casan; None si no hay relación
        # clara (nada genérico). El humano puede reasignarla antes de aprobar.
        command_suggested = sugerir_command_suggested(paso.descripcion)
        fila = PasoMitigacion(
            incident_id=incidente_id,
            step_order=paso.orden,
            description=descripcion,
            command_suggested=command_suggested,
            status=EstadoMitigacion.SUGGESTED,
        )
        session.add(fila)
        session.flush()  # asigna id para auditar
        assert fila.id is not None
        registrar(
            session,
            actor_id=agente_id,
            accion=Accion.PASO_SUGERIDO,
            entidad="paso_mitigacion",
            entidad_id=fila.id,
            detalle={
                "incident_id": incidente_id,
                "step_order": paso.orden,
                "accion_sugerida": command_suggested,
            },
        )
        creados.append(fila)
    return creados


def _obtener_paso(session: Session, paso_id: int) -> PasoMitigacion:
    """Recarga el paso desde la base o lanza ``PasoNoEncontrado``."""
    paso = session.get(PasoMitigacion, paso_id)
    if paso is None:
        raise PasoNoEncontrado(f"paso de mitigación {paso_id} inexistente")
    return paso


def _transicionar(
    session: Session,
    paso_id: int,
    *,
    actor_id: int,
    desde: EstadoMitigacion,
    hacia: EstadoMitigacion,
    accion: str,
    fijar_aprobador: bool,
) -> PasoMitigacion:
    """Transición condicional atómica ``desde`` -> ``hacia`` con auditoría.

    El cambio se hace con un UPDATE con guarda (``WHERE status = desde``): si el
    estado previo no coincide, ``rowcount == 0`` y se lanza ``TransicionInvalida``
    sin efecto. Garantiza idempotencia ante doble clic o repetición tras reconexión.
    """
    valores: dict[str, object] = {"status": hacia}
    if fijar_aprobador:
        valores["approved_by"] = actor_id

    sentencia = (
        update(PasoMitigacion)
        .where(col(PasoMitigacion.id) == paso_id)
        .where(col(PasoMitigacion.status) == desde)
        .values(**valores)
        .execution_options(synchronize_session=False)
    )
    resultado = session.execute(sentencia)

    if resultado.rowcount == 0:  # type: ignore[attr-defined]
        # Distingue "no existe" de "estado inesperado" para un mensaje útil.
        paso = _obtener_paso(session, paso_id)
        raise TransicionInvalida(
            f"el paso {paso_id} no está en '{desde}' (está en '{paso.status}'); "
            "transición rechazada sin efecto"
        )

    paso = _obtener_paso(session, paso_id)
    session.refresh(paso)  # el UPDATE no pasó por el ORM: refresca la instancia
    registrar(
        session,
        actor_id=actor_id,
        accion=accion,
        entidad="paso_mitigacion",
        entidad_id=paso_id,
        detalle={"desde": str(desde), "hacia": str(hacia)},
    )
    return paso


def aprobar_paso(session: Session, paso_id: int, *, actor_id: int) -> PasoMitigacion:
    """Aprueba un paso: 'suggested' -> 'approved' (humano, atómico, auditado)."""
    return _transicionar(
        session,
        paso_id,
        actor_id=actor_id,
        desde=EstadoMitigacion.SUGGESTED,
        hacia=EstadoMitigacion.APPROVED,
        accion=Accion.MITIGACION_APROBADA,
        fijar_aprobador=True,
    )


def rechazar_paso(session: Session, paso_id: int, *, actor_id: int) -> PasoMitigacion:
    """Rechaza un paso: 'suggested' -> 'rejected' (humano, atómico, auditado)."""
    return _transicionar(
        session,
        paso_id,
        actor_id=actor_id,
        desde=EstadoMitigacion.SUGGESTED,
        hacia=EstadoMitigacion.REJECTED,
        accion=Accion.MITIGACION_RECHAZADA,
        fijar_aprobador=False,
    )


def editar_paso(
    session: Session,
    paso_id: int,
    *,
    actor_id: int,
    descripcion: str | None = None,
    command_suggested: str | None = None,
) -> PasoMitigacion:
    """Edita la descripción/comando de un paso que SIGUE en 'suggested'.

    Editar es condicional igual que aprobar: solo procede si el paso continúa en
    'suggested' (no se edita uno ya aprobado o rechazado). El comando solo puede
    ser una acción del catálogo cerrado de Opción B; este servicio no
    lo valida todavía, pero NUNCA es un comando libre del LLM.
    """
    valores: dict[str, object] = {}
    if descripcion is not None:
        if not descripcion.strip():
            raise ValueError("la descripción del paso no puede quedar vacía")
        valores["description"] = descripcion
    if command_suggested is not None:
        valores["command_suggested"] = command_suggested
    if not valores:
        raise ValueError("no se indicó ningún campo a editar")

    sentencia = (
        update(PasoMitigacion)
        .where(col(PasoMitigacion.id) == paso_id)
        .where(col(PasoMitigacion.status) == EstadoMitigacion.SUGGESTED)
        .values(**valores)
        .execution_options(synchronize_session=False)
    )
    resultado = session.execute(sentencia)
    if resultado.rowcount == 0:  # type: ignore[attr-defined]
        paso = _obtener_paso(session, paso_id)
        raise TransicionInvalida(
            f"el paso {paso_id} no está en 'suggested' (está en '{paso.status}'); "
            "no se puede editar"
        )

    paso = _obtener_paso(session, paso_id)
    session.refresh(paso)
    registrar(
        session,
        actor_id=actor_id,
        accion=Accion.PASO_EDITADO,
        entidad="paso_mitigacion",
        entidad_id=paso_id,
        detalle={"campos": sorted(valores)},
    )
    return paso


def cargar_pasos(session: Session, incidente_id: int) -> list[PasoMitigacion]:
    """Recarga los pasos de un incidente DESDE LA BASE, ordenados por ``step_order``.

    Es la primitiva que la pantalla de aprobación usa tras una reconexión del
    canal en tiempo real: el estado se reconstruye desde la base, nunca desde la
    memoria de la sesión.
    """
    consulta = (
        select(PasoMitigacion)
        .where(PasoMitigacion.incident_id == incidente_id)
        .order_by(PasoMitigacion.step_order)  # type: ignore[arg-type]
    )
    return list(session.exec(consulta).all())
