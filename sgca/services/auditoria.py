"""Servicio de auditoría reutilizable.

Registra acciones sensibles (accesos, aprobaciones, transiciones de estado…)
en AUDIT_LOG: autor, acción, entidad afectada y fecha. Lo invocan las demás
funcionalidades.

Patrón transaccional: ``registrar`` recibe la sesión y NO confirma. Así la
auditoría ocurre en la MISMA transacción que la acción auditada: si la acción
hace rollback, su auditoría desaparece con ella (atomicidad). El autor
(actor_id) es siempre obligatorio: para acciones de la IA, el actor es el
usuario de sistema 'agent'.

Higiene de secretos: el ``detalle`` NO puede contener claves sensibles
(password, hash, token); se rechaza con ValueError para no filtrar secretos al
registro de auditoría.
"""

import json
from collections.abc import Sequence
from datetime import date, datetime, time

from sqlalchemy import func
from sqlmodel import Session, select

from sgca.models import RegistroAuditoria


class Accion:
    """Constantes de acciones auditables (valor de ``AUDIT_LOG.action``)."""

    LOGIN = "login"
    LOGIN_FALLIDO = "login_fallido"
    LOGOUT = "logout"
    USUARIO_CREADO = "usuario_creado"
    USUARIO_DESACTIVADO = "usuario_desactivado"
    USUARIO_REACTIVADO = "usuario_reactivado"
    USUARIO_ROL_CAMBIADO = "usuario_rol_cambiado"
    USUARIO_PASSWORD_RESET = "usuario_password_reset"  # pragma: allowlist secret
    USUARIO_MUTACION_RECHAZADA = "usuario_mutacion_rechazada"
    USUARIO_ELIMINADO = "usuario_eliminado"
    ALERTA_INVESTIGADA = "alerta_investigada"
    ALERTA_VALIDADA = "alerta_validada"
    ALERTA_DESCARTADA = "alerta_descartada"
    ALERTA_ESCALADA = "alerta_escalada"
    INCIDENTE_CREADO = "incidente_creado"
    INCIDENTE_EDITADO = "incidente_editado"
    INCIDENTE_ESCALADO = "incidente_escalado"
    INCIDENTE_CERRADO = "incidente_cerrado"
    IOC_CREADO = "ioc_creado"
    IOC_EDITADO = "ioc_editado"
    PASO_EDITADO = "paso_editado"
    MITIGACION_APROBADA = "mitigacion_aprobada"
    MITIGACION_RECHAZADA = "mitigacion_rechazada"
    MITIGACION_EJECUTADA = "mitigacion_ejecutada"
    AGENTE_INICIADO = "agente_iniciado"
    AGENTE_COMPLETADO = "agente_completado"
    HERRAMIENTA_LLAMADA = "herramienta_llamada"
    POLITICA_BLOQUEADA = "politica_bloqueada"
    PASO_SUGERIDO = "paso_sugerido"
    INCIDENTE_ARCHIVADO = "incidente_archivado"
    INCIDENTE_RESTAURADO = "incidente_restaurado"


# Subcadenas prohibidas en las claves del detalle (no filtrar secretos).
_CLAVES_SENSIBLES = ("password", "hash", "token")


def _validar_detalle(detalle: dict[str, object] | None) -> None:
    """Rechaza un detalle que contenga claves con secretos (password/hash/token)."""
    if detalle is None:
        return
    for clave in detalle:
        bajo = clave.lower()
        if any(sensible in bajo for sensible in _CLAVES_SENSIBLES):
            raise ValueError(
                f"clave sensible '{clave}' no permitida en el detalle de auditoría"
            )


def registrar(
    session: Session,
    actor_id: int,
    accion: str,
    entidad: str,
    entidad_id: int | None = None,
    detalle: dict[str, object] | None = None,
    ip: str | None = None,
) -> RegistroAuditoria:
    """Inserta una entrada de auditoría en la sesión dada (sin confirmar).

    ``detalle`` se serializa a JSON tras validar que no contiene secretos.
    Hace ``flush`` y devuelve la entrada con ``id`` asignado, para encadenarla
    con la acción auditada dentro de la misma transacción.
    """
    _validar_detalle(detalle)
    entrada = RegistroAuditoria(
        user_id=actor_id,
        action=accion,
        entity_type=entidad,
        entity_id=entidad_id,
        detail_json=(
            json.dumps(detalle, ensure_ascii=False) if detalle is not None else None
        ),
        ip=ip,
    )
    session.add(entrada)
    session.flush()
    return entrada


# --------------------------------------------------------------------------- #
# Consulta de auditoría — ESTRICTAMENTE SOLO LECTURA.
# La auditoría no se edita ni se borra desde la aplicación: aquí solo hay
# funciones de consulta. No añadir jamás una ruta de mutación/borrado.
# --------------------------------------------------------------------------- #
def consultar_auditoria(
    session: Session,
    *,
    actor_id: int | None = None,
    accion: str | None = None,
    entidad: str | None = None,
    entidad_id: int | None = None,
    desde: date | None = None,
    hasta: date | None = None,
    pagina: int = 0,
    tamano: int = 50,
) -> tuple[Sequence[RegistroAuditoria], int]:
    """Devuelve una página de entradas de auditoría (más recientes primero) y el total.

    Filtros opcionales por actor, acción, entidad (+ su identificador concreto) y
    rango de fechas sobre ``created_at`` (naive-UTC): ``desde`` inclusive desde
    las 00:00 y ``hasta`` inclusive hasta el fin del día. La paginación es
    ``offset/limit``.
    """
    filtros = []
    if actor_id is not None:
        filtros.append(RegistroAuditoria.user_id == actor_id)
    if accion:
        filtros.append(RegistroAuditoria.action == accion)
    if entidad:
        filtros.append(RegistroAuditoria.entity_type == entidad)
    if entidad_id is not None:
        filtros.append(RegistroAuditoria.entity_id == entidad_id)
    if desde is not None:
        filtros.append(
            RegistroAuditoria.created_at >= datetime.combine(desde, time.min)
        )
    if hasta is not None:
        filtros.append(
            RegistroAuditoria.created_at <= datetime.combine(hasta, time.max)
        )

    total = session.exec(
        select(func.count()).select_from(RegistroAuditoria).where(*filtros)
    ).one()
    filas = session.exec(
        select(RegistroAuditoria)
        .where(*filtros)
        .order_by(RegistroAuditoria.created_at.desc(), RegistroAuditoria.id.desc())  # type: ignore[attr-defined, union-attr]
        .offset(max(pagina, 0) * tamano)
        .limit(tamano)
    ).all()
    return filas, total


def opciones_filtro(session: Session) -> tuple[list[str], list[str]]:
    """Devuelve las acciones y entidades DISTINTAS presentes en la auditoría.

    Alimenta los desplegables de filtro con lo que realmente hay registrado
    (no una lista teórica), ambas ordenadas alfabéticamente.
    """
    acciones = session.exec(
        select(RegistroAuditoria.action).distinct().order_by(RegistroAuditoria.action)
    ).all()
    entidades = session.exec(
        select(RegistroAuditoria.entity_type)
        .distinct()
        .order_by(RegistroAuditoria.entity_type)
    ).all()
    return list(acciones), list(entidades)
