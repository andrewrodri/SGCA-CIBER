"""Servicio de incidentes e IoCs para el analista.

Lógica de dominio mantenida FUERA del estado de Reflex (testeable sin UI). Cubre
el alta, edición, listado con filtros y cierre de incidentes, y el alta, edición
y listado de sus indicadores (IOCS). Toda mutación deja un registro en
AUDIT_LOG (autor, acción, entidad, fecha) dentro de la MISMA transacción.

Patrón transaccional (igual que ``auditoria.registrar`` y ``auth``): las
funciones reciben la sesión, hacen ``flush`` para obtener identificadores y
auditar, pero NO confirman. La confirmación (o el rollback ante error) la decide
quien abrió la sesión (``get_session`` en el estado): así la acción y su
auditoría son atómicas.

Reglas codificadas:
- **Cierre con causa raíz obligatoria:** ``cerrar_incidente`` rechaza un cierre
  sin ``root_cause`` (cadena no vacía); es el motivo del campo en el ER.
- **Regla de Oro v1.1:** un IoC nace SIEMPRE con un ``incident_id`` válido;
  ``crear_ioc`` verifica que el incidente exista antes de insertar.
- **Transición de cierre condicional:** solo se cierra un incidente que sigue
  ``abierto``; cerrar uno ya cerrado se rechaza sin efecto (idempotencia).
"""

from __future__ import annotations

from dataclasses import dataclass

from sqlmodel import Session, col, select

from sgca.models import AlertaAgente, Incidente, Ioc
from sgca.models.base import ahora_utc
from sgca.services.analisis_logs import analizar_logs
from sgca.services.auditoria import Accion, registrar

# Mapa del tipo de IoC detectado por el analizador (ip|url|sha256|md5) al
# vocabulario de IOCS.type del ER (ip|domain|hash|url): los hashes se unifican.
_TIPO_IOC_INCIDENTE: dict[str, str] = {
    "ip": "ip",
    "url": "url",
    "sha256": "hash",
    "md5": "hash",
}

# El estado de INCIDENTS no es un enum del contrato (a diferencia de alertas y
# mitigaciones): se gestionan estos valores con constantes únicas.
ESTADO_ABIERTO = "open"
ESTADO_ESCALADO = "escalated"
ESTADO_CERRADO = "closed"
# No es un borrado físico (violaría la integridad referencial de IOCS,
# MITIGATION_STEPS y AGENT_ALERTS, y el contrato exige trazabilidad completa en
# AUDIT_LOG): "archivado" solo saca el incidente de la lista de trabajo por
# defecto; es reversible con ``restaurar_incidente``.
ESTADO_ARCHIVADO = "archived"


class IncidenteNoEncontrado(LookupError):
    """No existe un incidente con el identificador dado."""


class IocNoEncontrado(LookupError):
    """No existe un IoC con el identificador dado."""


def _obtener_incidente(session: Session, incidente_id: int) -> Incidente:
    """Devuelve el incidente o lanza ``IncidenteNoEncontrado``."""
    incidente = session.get(Incidente, incidente_id)
    if incidente is None:
        raise IncidenteNoEncontrado(f"incidente {incidente_id} inexistente")
    return incidente


# --------------------------------------------------------------------------- #
# Incidentes
# --------------------------------------------------------------------------- #
def crear_incidente(
    session: Session,
    *,
    actor_id: int,
    title: str,
    description: str,
    severity: str,
    category: str,
    source: str,
    assigned_to: int | None = None,
) -> Incidente:
    """Da de alta un incidente ``abierto`` y audita la creación."""
    if not title.strip():
        raise ValueError("el título del incidente es obligatorio")

    incidente = Incidente(
        title=title,
        description=description,
        severity=severity,
        status=ESTADO_ABIERTO,
        category=category,
        created_by=actor_id,
        assigned_to=assigned_to,
        source=source,
    )
    session.add(incidente)
    session.flush()  # asigna el id para auditar y devolver
    assert incidente.id is not None

    registrar(
        session,
        actor_id=actor_id,
        accion=Accion.INCIDENTE_CREADO,
        entidad="incidente",
        entidad_id=incidente.id,
        detalle={"title": title, "severity": severity, "category": category},
    )
    return incidente


def editar_incidente(
    session: Session,
    incidente_id: int,
    *,
    actor_id: int,
    title: str | None = None,
    description: str | None = None,
    severity: str | None = None,
    category: str | None = None,
    assigned_to: int | None = None,
) -> Incidente:
    """Edita los campos descriptivos de un incidente y audita el cambio.

    Solo se aplican los campos provistos (no ``None``); el cierre y la causa raíz
    se gestionan en ``cerrar_incidente``, no aquí. ponytail: limpiar ``assigned_to``
    (volver a sin asignar) no es parte de esta tarea; se añade un centinela si se
    necesita.
    """
    incidente = _obtener_incidente(session, incidente_id)
    if incidente.status == ESTADO_CERRADO:
        raise ValueError("no se puede editar un incidente cerrado")

    cambios = {
        "title": title,
        "description": description,
        "severity": severity,
        "category": category,
        "assigned_to": assigned_to,
    }
    aplicados = {campo: valor for campo, valor in cambios.items() if valor is not None}
    if not aplicados:
        raise ValueError("no se indicó ningún campo a editar")
    if "title" in aplicados and not str(aplicados["title"]).strip():
        raise ValueError("el título del incidente no puede quedar vacío")

    for campo, valor in aplicados.items():
        setattr(incidente, campo, valor)
    session.add(incidente)
    session.flush()

    registrar(
        session,
        actor_id=actor_id,
        accion=Accion.INCIDENTE_EDITADO,
        entidad="incidente",
        entidad_id=incidente_id,
        detalle={"campos": sorted(aplicados)},
    )
    return incidente


def escalar_incidente(
    session: Session, incidente_id: int, *, actor_id: int
) -> Incidente:
    """Escala un incidente ``abierto`` (severidad crítica + estado escalado); audita.

    Acción del analista para elevar un incidente a máxima prioridad cuando el
    caso lo amerita. Transición condicional: solo escala un incidente ``abierto``
    (escalar uno cerrado o ya escalado se rechaza sin efecto), de modo que un
    doble clic no produce estado inconsistente. Deja rastro en AUDIT_LOG.
    """
    incidente = _obtener_incidente(session, incidente_id)
    if incidente.status != ESTADO_ABIERTO:
        raise ValueError("solo se puede escalar un incidente abierto")

    severidad_previa = incidente.severity
    incidente.status = ESTADO_ESCALADO
    incidente.severity = "critical"
    session.add(incidente)
    session.flush()

    registrar(
        session,
        actor_id=actor_id,
        accion=Accion.INCIDENTE_ESCALADO,
        entidad="incidente",
        entidad_id=incidente_id,
        detalle={"severidad_previa": severidad_previa},
    )
    return incidente


def cerrar_incidente(
    session: Session,
    incidente_id: int,
    *,
    actor_id: int,
    root_cause: str,
    lessons_learned: str | None = None,
) -> Incidente:
    """Cierra un incidente EXIGIENDO causa raíz; audita el cierre.

    Rechaza (``ValueError``) un cierre sin ``root_cause``. La transición es
    condicional: solo cierra un incidente ``abierto`` (cerrar uno ya cerrado se
    rechaza sin efecto), de modo que un doble envío no produce estado inconsistente.
    """
    if not root_cause.strip():
        raise ValueError("no se puede cerrar un incidente sin causa raíz")

    incidente = _obtener_incidente(session, incidente_id)
    if incidente.status != ESTADO_ABIERTO:
        raise ValueError("el incidente no está abierto; no se puede cerrar")

    incidente.status = ESTADO_CERRADO
    incidente.closed_at = ahora_utc()
    incidente.root_cause = root_cause
    incidente.lessons_learned = lessons_learned
    session.add(incidente)
    session.flush()

    registrar(
        session,
        actor_id=actor_id,
        accion=Accion.INCIDENTE_CERRADO,
        entidad="incidente",
        entidad_id=incidente_id,
        detalle={"con_lecciones": lessons_learned is not None},
    )
    return incidente


def archivar_incidente(
    session: Session, incidente_id: int, *, actor_id: int
) -> Incidente:
    """Archiva un incidente (declutter reversible; NO es un borrado físico).

    Saca el incidente de la lista de trabajo por defecto (``listar_incidentes``)
    sin tocar sus IOCs, pasos de mitigación ni alertas vinculadas: un borrado
    físico rompería su integridad referencial y el rastro de auditoría exigido
    por el contrato. Transición condicional: rechaza archivar uno ya archivado
    (idempotente ante doble clic). Reversible con ``restaurar_incidente``.
    """
    incidente = _obtener_incidente(session, incidente_id)
    if incidente.status == ESTADO_ARCHIVADO:
        raise ValueError("el incidente ya está archivado")

    estado_previo = incidente.status
    incidente.status = ESTADO_ARCHIVADO
    session.add(incidente)
    session.flush()

    registrar(
        session,
        actor_id=actor_id,
        accion=Accion.INCIDENTE_ARCHIVADO,
        entidad="incidente",
        entidad_id=incidente_id,
        detalle={"estado_previo": estado_previo},
    )
    return incidente


def restaurar_incidente(
    session: Session, incidente_id: int, *, actor_id: int
) -> Incidente:
    """Restaura un incidente archivado a ``open`` (reversibilidad de archivar)."""
    incidente = _obtener_incidente(session, incidente_id)
    if incidente.status != ESTADO_ARCHIVADO:
        raise ValueError("el incidente no está archivado")

    incidente.status = ESTADO_ABIERTO
    session.add(incidente)
    session.flush()

    registrar(
        session,
        actor_id=actor_id,
        accion=Accion.INCIDENTE_RESTAURADO,
        entidad="incidente",
        entidad_id=incidente_id,
        detalle={},
    )
    return incidente


def listar_incidentes(
    session: Session,
    *,
    estado: str | None = None,
    severidad: str | None = None,
    asignado_a: int | None = None,
) -> list[Incidente]:
    """Lista incidentes filtrando por estado, severidad y/o asignación.

    Los filtros son opcionales y se combinan (AND). Orden: más recientes primero
    (por fecha de detección descendente). Sin filtro de estado, los incidentes
    ``archived`` quedan FUERA de la lista de trabajo por defecto (siguen
    existiendo y son consultables filtrando explícitamente por ese estado).
    """
    consulta = select(Incidente)
    if estado is not None:
        consulta = consulta.where(Incidente.status == estado)
    else:
        consulta = consulta.where(Incidente.status != ESTADO_ARCHIVADO)
    if severidad is not None:
        consulta = consulta.where(Incidente.severity == severidad)
    if asignado_a is not None:
        consulta = consulta.where(Incidente.assigned_to == asignado_a)
    consulta = consulta.order_by(Incidente.detected_at.desc())  # type: ignore[attr-defined]
    return list(session.exec(consulta).all())


# --------------------------------------------------------------------------- #
# IoCs
# --------------------------------------------------------------------------- #
def crear_ioc(
    session: Session,
    incidente_id: int,
    *,
    actor_id: int,
    type: str,
    value: str,
    tlp: str,
    source: str,
    confidence: str | None = None,
    is_malicious: bool = False,
) -> Ioc:
    """Da de alta un IoC anclado a un incidente (Regla de Oro) y lo audita.

    Verifica que el incidente exista ANTES de insertar: un IoC nunca nace con un
    ``incident_id`` colgado.
    """
    if not value.strip():
        raise ValueError("el valor del IoC es obligatorio")
    _obtener_incidente(session, incidente_id)  # Regla de Oro: ancla válida

    ioc = Ioc(
        incident_id=incidente_id,
        type=type,
        value=value,
        tlp=tlp,
        confidence=confidence,
        is_malicious=is_malicious,
        source=source,
    )
    session.add(ioc)
    session.flush()
    assert ioc.id is not None

    registrar(
        session,
        actor_id=actor_id,
        accion=Accion.IOC_CREADO,
        entidad="ioc",
        entidad_id=ioc.id,
        detalle={"type": type, "incident_id": incidente_id},
    )
    return ioc


def editar_ioc(
    session: Session,
    ioc_id: int,
    *,
    actor_id: int,
    value: str | None = None,
    tlp: str | None = None,
    confidence: str | None = None,
    is_malicious: bool | None = None,
) -> Ioc:
    """Edita un IoC (valor, TLP, confianza, malicioso) y audita el cambio."""
    ioc = session.get(Ioc, ioc_id)
    if ioc is None:
        raise IocNoEncontrado(f"ioc {ioc_id} inexistente")

    # ``is_malicious`` es booleano: su centinela de "sin cambio" es None, por eso
    # no se puede usar el filtro ``is not None`` sobre el dict mezclando tipos.
    cambios_aplicados: list[str] = []
    if value is not None:
        if not value.strip():
            raise ValueError("el valor del IoC no puede quedar vacío")
        ioc.value = value
        cambios_aplicados.append("value")
    if tlp is not None:
        ioc.tlp = tlp
        cambios_aplicados.append("tlp")
    if confidence is not None:
        ioc.confidence = confidence
        cambios_aplicados.append("confidence")
    if is_malicious is not None:
        ioc.is_malicious = is_malicious
        cambios_aplicados.append("is_malicious")
    if not cambios_aplicados:
        raise ValueError("no se indicó ningún campo a editar")

    ioc.last_seen = ahora_utc()
    session.add(ioc)
    session.flush()

    registrar(
        session,
        actor_id=actor_id,
        accion=Accion.IOC_EDITADO,
        entidad="ioc",
        entidad_id=ioc_id,
        detalle={"campos": sorted(cambios_aplicados)},
    )
    return ioc


def listar_iocs(session: Session, incidente_id: int) -> list[Ioc]:
    """Lista los IoCs de un incidente (más recientes vistos primero)."""
    consulta = (
        select(Ioc)
        .where(Ioc.incident_id == incidente_id)
        .order_by(Ioc.last_seen.desc())  # type: ignore[attr-defined]
    )
    return list(session.exec(consulta).all())


# --------------------------------------------------------------------------- #
# Evidencia (alertas del Vigilante vinculadas) y adjunción de IoCs desde logs
# --------------------------------------------------------------------------- #
def listar_alertas_incidente(session: Session, incidente_id: int) -> list[AlertaAgente]:
    """Alertas del Vigilante vinculadas a un incidente (evidencia, solo lectura).

    Cada alerta trae el fragmento de log que disparó su regla (``raw_match``): es
    el rastro de evidencia real del caso, sin almacenar logs crudos aparte.
    """
    consulta = (
        select(AlertaAgente)
        .where(AlertaAgente.incident_id == incidente_id)
        .order_by(col(AlertaAgente.id).desc())
    )
    return list(session.exec(consulta).all())


@dataclass
class ResultadoAdjunto:
    """Balance de una adjunción de IoCs a un incidente desde un lote de logs."""

    adjuntados: int
    omitidos: int
    total_detectados: int


def adjuntar_iocs_desde_logs(
    session: Session, incidente_id: int, *, actor_id: int, texto: str
) -> ResultadoAdjunto:
    """Analiza un lote de logs y ancla los IoCs detectados al incidente.

    Reutiliza el motor de análisis (Sigma + extracción). Cada IoC nace con el
    ``incident_id`` válido (Regla de Oro) y queda auditado por ``crear_ioc``. Se
    omiten los valores que el incidente ya tiene (idempotente ante relanzamiento);
    la confianza y la fuente vienen del análisis, y se marca malicioso cuando la
    detección lo respalda (confianza alta/media). No persiste el log crudo.
    """
    _obtener_incidente(session, incidente_id)  # ancla válida antes de nada
    resultado = analizar_logs(session, texto)

    existentes = {ioc.value for ioc in listar_iocs(session, incidente_id)}
    adjuntados = 0
    omitidos = 0
    for det in resultado.iocs:
        if det.valor in existentes:
            omitidos += 1
            continue
        crear_ioc(
            session,
            incidente_id,
            actor_id=actor_id,
            type=_TIPO_IOC_INCIDENTE.get(det.tipo, det.tipo),
            value=det.valor,
            tlp="amber",
            source=det.fuente,
            confidence=det.confianza,
            is_malicious=det.confianza in ("alta", "media"),
        )
        existentes.add(det.valor)
        adjuntados += 1
    return ResultadoAdjunto(
        adjuntados=adjuntados,
        omitidos=omitidos,
        total_detectados=len(resultado.iocs),
    )
