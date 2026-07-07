"""Estado de la consola de incidentes del analista.

Capa delgada de Reflex: orquesta ``sgca.services.incidentes`` y traduce sus
resultados a vars serializables (dataclasses de primitivos, como en
``state.chat``). La lógica de dominio y la auditoría viven en el servicio; aquí
solo se abren sesiones, se convierten filas a vistas y se gestionan errores.

Las mutaciones toman el ``actor_id`` del usuario autenticado (``AuthState``) y se
ejecutan dentro de ``get_session`` (que confirma al salir sin error): la acción y
su auditoría quedan en la misma transacción. El detalle se dirige por un
``seleccionado_id`` guardado (no por parámetro de ruta) para no depender de la
API de enrutado dinámico de Reflex.

La recarga de lista/detalle vive en métodos PLANOS (``_recargar_*``) para poder
invocarse tras una mutación; los manejadores ``@rx.event`` (que no son llamables
como métodos normales) solo los envuelven para ``on_load``.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import logging
from typing import Any

import reflex as rx

from sgca.core.database import get_session
from sgca.models import AlertaAgente, Incidente, Ioc, PasoMitigacion
from sgca.services.auditoria import Accion, consultar_auditoria
from sgca.services.incidentes import (
    ResultadoAdjunto,
    adjuntar_iocs_desde_logs,
    archivar_incidente,
    cerrar_incidente,
    crear_incidente,
    crear_ioc,
    listar_alertas_incidente,
    listar_incidentes,
    listar_iocs,
    restaurar_incidente,
)
from sgca.services.mitigaciones import cargar_pasos
from sgca.state.auth import AuthState
from sgca.state.consola import _accion_de, _comando_de, _partir_descripcion

log = logging.getLogger(__name__)

RUTA_LISTA = "/analista/incidentes"
RUTA_DETALLE = "/analista/incidentes/detalle"


@dataclasses.dataclass
class IncidenteVista:
    """Proyección serializable de un incidente para la interfaz."""

    id: int
    title: str
    severity: str
    status: str
    category: str
    source: str
    detected_at: str
    closed_at: str
    root_cause: str
    lessons_learned: str


@dataclasses.dataclass
class IocVista:
    """Proyección serializable de un IoC para la interfaz."""

    id: int
    type: str
    value: str
    tlp: str
    confidence: str
    is_malicious: bool


@dataclasses.dataclass
class AlertaEvidenciaVista:
    """Alerta del Vigilante vinculada al incidente (evidencia, solo lectura)."""

    id: int
    summary: str
    severity: str
    rule_type: str
    raw_match: str
    count: int


@dataclasses.dataclass
class PasoMitigacionVista:
    """Proyección de solo lectura de un paso de mitigación (MITIGATION_STEPS).

    El detalle de incidente NO ofrece asignar/aprobar/rechazar/ejecutar (ese lazo
    humano vive en la Consola, donde el incidente está "en vivo"); aquí solo se
    muestra lo que YA se decidió, para que el caso quede documentado.
    """

    id: int
    orden: int
    descripcion: str
    status: str
    accion: str
    comando: str
    resultado: str
    referencia_fuente: str


# Vista vacía: default no opcional de ``seleccionado`` (evita acceso a atributos
# sobre None en el render; la bandera ``cargado`` decide si hay detalle real).
_VISTA_VACIA = IncidenteVista(
    id=0,
    title="",
    severity="",
    status="",
    category="",
    source="",
    detected_at="",
    closed_at="",
    root_cause="",
    lessons_learned="",
)


def _vista_incidente(incidente: Incidente) -> IncidenteVista:
    assert incidente.id is not None
    return IncidenteVista(
        id=incidente.id,
        title=incidente.title,
        severity=incidente.severity,
        status=incidente.status,
        category=incidente.category,
        source=incidente.source,
        detected_at=incidente.detected_at.isoformat(),
        closed_at=incidente.closed_at.isoformat() if incidente.closed_at else "",
        root_cause=incidente.root_cause or "",
        lessons_learned=incidente.lessons_learned or "",
    )


def _vista_ioc(ioc: Ioc) -> IocVista:
    assert ioc.id is not None
    return IocVista(
        id=ioc.id,
        type=ioc.type,
        value=ioc.value,
        tlp=ioc.tlp,
        confidence=ioc.confidence or "",
        is_malicious=ioc.is_malicious,
    )


def _vista_paso_mitigacion(paso: PasoMitigacion) -> PasoMitigacionVista:
    """Adapta un ``PasoMitigacion`` a su vista de solo lectura (reusa el formateo
    de citas/comandos ya usado en la Consola, para no duplicar esa lógica)."""
    descripcion, fuente = _partir_descripcion(paso.description)
    return PasoMitigacionVista(
        id=paso.id if paso.id is not None else 0,
        orden=paso.step_order,
        descripcion=descripcion,
        status=str(paso.status),
        accion=_accion_de(paso.command_suggested),
        comando=_comando_de(paso.command_suggested),
        resultado=str(paso.result or ""),
        referencia_fuente=fuente,
    )


def _vista_alerta(alerta: AlertaAgente) -> AlertaEvidenciaVista:
    assert alerta.id is not None
    return AlertaEvidenciaVista(
        id=alerta.id,
        summary=alerta.summary,
        severity=alerta.severity,
        rule_type=alerta.rule_type,
        raw_match=alerta.raw_match,
        count=alerta.count,
    )


def _adjuntar_bloqueante(
    incidente_id: int, actor_id: int, texto: str
) -> ResultadoAdjunto:
    """Analiza el lote y adjunta los IoCs, fuera del bucle de eventos.

    El motor de detección es pesado (carga reglas): corre en un hilo. Punto de
    aislamiento para las pruebas (se dobla con monkeypatch).
    """
    with get_session() as db:
        return adjuntar_iocs_desde_logs(
            db, incidente_id, actor_id=actor_id, texto=texto
        )


class IncidentesState(rx.State):
    """Estado de la lista y el detalle de incidentes del analista."""

    incidentes: list[IncidenteVista] = []
    filtro_estado: str = ""
    filtro_severidad: str = ""

    seleccionado_id: int | None = None
    seleccionado: IncidenteVista = _VISTA_VACIA
    cargado: bool = False
    iocs: list[IocVista] = []
    # Evidencia: alertas del Vigilante vinculadas al incidente.
    alertas_evidencia: list[AlertaEvidenciaVista] = []
    # Plan de mitigación (MITIGATION_STEPS), siempre desde la base.
    pasos_mitigacion: list[PasoMitigacionVista] = []
    # Análisis del agente (severidad/recomendación/razonamiento), persistido en
    # AUDIT_LOG por ``analizar_incidente`` al terminar «Investigar»/«Generar Flujo».
    tiene_analisis_agente: bool = False
    severidad_agente: str = ""
    recomendacion_agente: str = ""
    razonamiento_agente: str = ""
    # Análisis de logs para el caso (adjuntar IoCs detectados).
    logs_texto: str = ""
    logs_resultado: str = ""

    error: str = ""

    # --- Recarga (métodos planos, reutilizables tras una mutación) ---
    def _recargar_lista(self) -> None:
        with get_session() as db:
            filas = listar_incidentes(
                db,
                estado=self.filtro_estado or None,
                severidad=self.filtro_severidad or None,
            )
            self.incidentes = [_vista_incidente(i) for i in filas]

    def _limpiar_analisis_agente(self) -> None:
        self.tiene_analisis_agente = False
        self.severidad_agente = ""
        self.recomendacion_agente = ""
        self.razonamiento_agente = ""

    def _recargar_detalle(self) -> None:
        if self.seleccionado_id is None:
            self.seleccionado = _VISTA_VACIA
            self.cargado = False
            self.iocs = []
            self.alertas_evidencia = []
            self.pasos_mitigacion = []
            self._limpiar_analisis_agente()
            return
        with get_session() as db:
            incidente = db.get(Incidente, self.seleccionado_id)
            if incidente is None:
                self.seleccionado = _VISTA_VACIA
                self.cargado = False
                self.iocs = []
                self.alertas_evidencia = []
                self.pasos_mitigacion = []
                self._limpiar_analisis_agente()
                self.error = "El incidente ya no existe."
                return
            self.seleccionado = _vista_incidente(incidente)
            self.cargado = True
            self.iocs = [_vista_ioc(c) for c in listar_iocs(db, self.seleccionado_id)]
            self.alertas_evidencia = [
                _vista_alerta(a)
                for a in listar_alertas_incidente(db, self.seleccionado_id)
            ]
            self.pasos_mitigacion = [
                _vista_paso_mitigacion(p)
                for p in cargar_pasos(db, self.seleccionado_id)
            ]
            entradas, _total = consultar_auditoria(
                db,
                accion=Accion.AGENTE_COMPLETADO,
                entidad="incidente",
                entidad_id=self.seleccionado_id,
                tamano=1,
            )
            if entradas:
                detalle = json.loads(entradas[0].detail_json or "{}")
                self.severidad_agente = str(detalle.get("severidad", ""))
                self.recomendacion_agente = str(detalle.get("recomendacion", ""))
                self.razonamiento_agente = str(detalle.get("razonamiento", ""))
                self.tiene_analisis_agente = True
            else:
                self._limpiar_analisis_agente()

    # --- Lectura (on_load) ---
    @rx.event
    def cargar_lista(self) -> None:
        """on_load de la lista: carga aplicando los filtros activos."""
        self.error = ""
        self._recargar_lista()

    @rx.event
    def cargar_detalle(self) -> None:
        """on_load del detalle: carga el incidente seleccionado y sus IoCs."""
        self.error = ""
        self._recargar_detalle()

    @rx.event
    def ver(self, incidente_id: int) -> Any:
        """Selecciona un incidente y navega a su detalle."""
        self.seleccionado_id = incidente_id
        return rx.redirect(RUTA_DETALLE)

    # --- Filtros ---
    @rx.event
    def set_filtro_estado(self, valor: str) -> None:
        self.error = ""
        self.filtro_estado = valor
        self._recargar_lista()

    @rx.event
    def set_filtro_severidad(self, valor: str) -> None:
        self.error = ""
        self.filtro_severidad = valor
        self._recargar_lista()

    # --- Mutaciones ---
    @rx.event
    async def crear(self, form_data: dict) -> None:
        """Crea un incidente desde el formulario de la lista."""
        self.error = ""
        auth = await self.get_state(AuthState)
        if auth.user_id is None:
            self.error = "Sesión no válida."
            return
        try:
            with get_session() as db:
                crear_incidente(
                    db,
                    actor_id=auth.user_id,
                    title=form_data.get("title", ""),
                    description=form_data.get("description", ""),
                    severity=form_data.get("severity", "media"),
                    category=form_data.get("category", "otro"),
                    source=form_data.get("source", "manual"),
                )
        except ValueError as exc:
            self.error = str(exc)
            return
        self._recargar_lista()

    @rx.event
    async def agregar_ioc(self, form_data: dict) -> None:
        """Añade un IoC al incidente del detalle (Regla de Oro: ancla válida)."""
        self.error = ""
        if self.seleccionado_id is None:
            return
        auth = await self.get_state(AuthState)
        if auth.user_id is None:
            self.error = "Sesión no válida."
            return
        try:
            with get_session() as db:
                crear_ioc(
                    db,
                    self.seleccionado_id,
                    actor_id=auth.user_id,
                    type=form_data.get("type", "ip"),
                    value=form_data.get("value", ""),
                    tlp=form_data.get("tlp", "amber"),
                    source=form_data.get("source", "manual"),
                )
        except ValueError as exc:
            self.error = str(exc)
            return
        self._recargar_detalle()

    @rx.event
    async def cerrar(self, form_data: dict) -> None:
        """Cierra el incidente del detalle EXIGIENDO causa raíz."""
        self.error = ""
        if self.seleccionado_id is None:
            return
        auth = await self.get_state(AuthState)
        if auth.user_id is None:
            self.error = "Sesión no válida."
            return
        try:
            with get_session() as db:
                cerrar_incidente(
                    db,
                    self.seleccionado_id,
                    actor_id=auth.user_id,
                    root_cause=form_data.get("root_cause", ""),
                    lessons_learned=form_data.get("lessons_learned") or None,
                )
        except ValueError as exc:
            # El cierre sin causa raíz aterriza aquí: se muestra, no se rompe.
            self.error = str(exc)
            return
        self._recargar_detalle()

    # --- Archivar/restaurar (declutter reversible; NO borra IoCs/pasos/alertas) ---
    @rx.event
    async def archivar_en_lista(self, incidente_id: int) -> None:
        """ "Elimina" un incidente desde la fila de la lista (en realidad, lo archiva:
        desaparece de la lista de trabajo, pero queda intacto para auditoría)."""
        self.error = ""
        auth = await self.get_state(AuthState)
        if auth.user_id is None:
            self.error = "Sesión no válida."
            return
        try:
            with get_session() as db:
                archivar_incidente(db, incidente_id, actor_id=auth.user_id)
        except ValueError as exc:
            self.error = str(exc)
            return
        self._recargar_lista()

    @rx.event
    async def restaurar_en_lista(self, incidente_id: int) -> None:
        """Restaura un incidente archivado desde la fila de la lista."""
        self.error = ""
        auth = await self.get_state(AuthState)
        if auth.user_id is None:
            self.error = "Sesión no válida."
            return
        try:
            with get_session() as db:
                restaurar_incidente(db, incidente_id, actor_id=auth.user_id)
        except ValueError as exc:
            self.error = str(exc)
            return
        self._recargar_lista()

    @rx.event
    async def archivar(self) -> Any:
        """ "Elimina" el incidente del detalle (en realidad, lo archiva) y vuelve
        a la lista, donde ya no aparecerá por defecto."""
        self.error = ""
        if self.seleccionado_id is None:
            return None
        auth = await self.get_state(AuthState)
        if auth.user_id is None:
            self.error = "Sesión no válida."
            return None
        try:
            with get_session() as db:
                archivar_incidente(db, self.seleccionado_id, actor_id=auth.user_id)
        except ValueError as exc:
            self.error = str(exc)
            return None
        return rx.redirect(RUTA_LISTA)

    # --- Análisis de logs del caso (adjuntar IoCs detectados) ---
    @rx.event
    def set_logs_texto(self, valor: str) -> None:
        """Liga el textarea de logs del detalle al estado."""
        self.logs_texto = valor

    @rx.event
    async def analizar_y_adjuntar(self) -> None:
        """Analiza el lote pegado y ancla los IoCs detectados al incidente.

        El motor de detección corre en un hilo (``to_thread``) para no bloquear el
        WebSocket. Los IoCs nacen con el incidente como ancla (Regla de Oro) y
        quedan auditados; se refresca el detalle al terminar.
        """
        self.error = ""
        self.logs_resultado = ""
        if self.seleccionado_id is None:
            return
        if not self.logs_texto.strip():
            self.error = "Pega al menos una línea de log para analizar."
            return
        auth = await self.get_state(AuthState)
        if auth.user_id is None:
            self.error = "Sesión no válida."
            return
        try:
            resultado = await asyncio.to_thread(
                _adjuntar_bloqueante,
                self.seleccionado_id,
                auth.user_id,
                self.logs_texto,
            )
        except Exception:
            log.exception("incidentes: fallo al analizar/adjuntar logs")
            self.error = "No se pudo analizar el lote (¿motor no disponible?)."
            return
        self.logs_resultado = (
            f"{resultado.adjuntados} IoC(s) adjuntados · "
            f"{resultado.omitidos} ya existían · "
            f"{resultado.total_detectados} detectados en el lote."
        )
        self.logs_texto = ""
        self._recargar_detalle()
