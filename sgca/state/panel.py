"""Estado del Panel (tablero de inicio) del analista.

Capa delgada de Reflex sobre ``services.panel``: carga el resumen en ``on_load``
y proyecta las filas a vistas serializables (primitivos), como el resto de
estados. Sin lógica de negocio ni mutaciones: es solo lectura para el tablero.
"""

from __future__ import annotations

import dataclasses

import reflex as rx

from sgca.core.database import get_session
from sgca.services.panel import resumen_panel


@dataclasses.dataclass
class IncidenteResumen:
    """Fila compacta de un incidente para el Panel."""

    id: int
    title: str
    severity: str
    status: str


@dataclasses.dataclass
class AlertaResumen:
    """Fila compacta de una alerta abierta para el Panel."""

    id: int
    summary: str
    severity: str
    status: str


class PanelState(rx.State):
    """Contadores y últimas filas del tablero del analista."""

    incidentes_abiertos: int = 0
    alertas_sin_triar: int = 0
    pasos_por_ejecutar: int = 0
    ultimos_incidentes: list[IncidenteResumen] = []
    ultimas_alertas: list[AlertaResumen] = []

    @rx.event
    def cargar(self) -> None:
        """on_load del Panel: agrega el resumen y proyecta las filas a vistas."""
        # La proyección a vistas va DENTRO del with: fuera de la sesión los
        # objetos ORM quedan "detached" y leer sus atributos lanza
        # DetachedInstanceError (intenta refrescar contra una sesión cerrada).
        with get_session() as db:
            resumen = resumen_panel(db)
            self.incidentes_abiertos = resumen.incidentes_abiertos
            self.alertas_sin_triar = resumen.alertas_sin_triar
            self.pasos_por_ejecutar = resumen.pasos_por_ejecutar
            self.ultimos_incidentes = [
                IncidenteResumen(
                    id=i.id or 0,
                    title=i.title,
                    severity=i.severity,
                    status=i.status,
                )
                for i in resumen.ultimos_incidentes
            ]
            self.ultimas_alertas = [
                AlertaResumen(
                    id=a.id or 0,
                    summary=a.summary,
                    severity=a.severity,
                    status=str(a.status),
                )
                for a in resumen.ultimas_alertas
            ]
