"""Estado del empuje de alertas en vivo.

Tarea de fondo de Reflex que sondea ``AGENT_ALERTS`` y refleja en la interfaz las
alertas nuevas del Vigilante (5.5) **sin recargar la página**. Solo LECTURA: el
Vigilante crea las alertas; aquí no se escribe nada (el botón "Investigar" y el
puente a incidente son de la 5.7).

Disciplina Reflex:
- **Guardián anti-duplicado por sesión** (``_sondeando``): navegar varias veces a
  la página no lanza varios pollers; ``iniciar`` solo arranca uno.
- El poller ``_sondear`` es ``@rx.event(background=True)``: hace el trabajo de
  base de datos FUERA del lock y **muta el estado solo dentro de ``async with
  self``** (evita ``ImmutableStateError``).
- ``detener`` (``on_unmount`` de la página) baja la bandera y el poller corta
  limpio en el siguiente tick.

ponytail: el sondeo recarga el CONJUNTO ABIERTO de alertas (``new``/``triaged``),
que es acotado (el analista las va triando). Una sola consulta cubre a la vez las
alertas nuevas y el refresco del ``count`` de las visibles, sin llevar un cursor
por id ni arriesgar duplicados.
"""

from __future__ import annotations

import asyncio
import dataclasses

import reflex as rx
from sqlmodel import Session, col, select

from sgca.core.database import get_session
from sgca.models import AlertaAgente
from sgca.models.enums import ESTADOS_ALERTA_ABIERTOS
from sgca.services.investigacion import (
    TransicionAlertaInvalida,
    descartar_falso_positivo,
)
from sgca.state.auth import AuthState

# Intervalo del sondeo en vivo (segundos).
INTERVALO_SONDEO = 2.5


@dataclasses.dataclass
class AlertaVista:
    """Proyección serializable de una alerta para la interfaz."""

    id: int
    rule_type: str
    severity: str
    summary: str
    count: int
    status: str
    # Incidente ya vinculado si la alerta fue investigada (triaged); 0 si aún es
    # 'new'. Permite abrir el incidente existente en vez de re-investigar (lo que
    # duplicaría los pasos del plan).
    incident_id: int


def consultar_abiertas(session: Session) -> list[AlertaVista]:
    """Devuelve las alertas ABIERTAS (new/triaged), la más reciente primero."""
    filas = session.exec(
        select(AlertaAgente)
        .where(col(AlertaAgente.status).in_(ESTADOS_ALERTA_ABIERTOS))
        .order_by(col(AlertaAgente.id).desc())
    ).all()
    return [
        AlertaVista(
            id=f.id if f.id is not None else 0,
            rule_type=f.rule_type,
            severity=f.severity,
            summary=f.summary,
            count=f.count,
            status=str(f.status),
            incident_id=f.incident_id or 0,
        )
        for f in filas
    ]


class AlertasState(rx.State):
    """Estado del feed de alertas en vivo (solo lectura, con poller de fondo)."""

    alertas: list[AlertaVista] = []
    error: str = ""
    # Backend var (prefijo _): guardián de un único poller por sesión.
    _sondeando: bool = False

    def _refrescar(self) -> None:
        """Recarga el conjunto de alertas abiertas desde la base."""
        with get_session() as db:
            self.alertas = consultar_abiertas(db)

    @rx.event
    def iniciar(self) -> rx.EventHandler | None:
        """on_load: refresca y arranca el poller si no hay uno ya en esta sesión."""
        self._refrescar()
        if self._sondeando:
            return None  # guardián: ya hay un poller activo en esta sesión
        self._sondeando = True
        return AlertasState.sondear

    @rx.event
    def detener(self) -> None:
        """on_unmount: corta el poller al abandonar la página."""
        self._sondeando = False

    @rx.event
    async def descartar(self, alerta_id: int) -> None:
        """Descarta una alerta ya investigada como falso positivo.

        Solo aplica a alertas ``triaged`` (la transición ``triaged→dismissed``
        es la única que el estado de la alerta permite; una alerta ``new`` debe
        investigarse primero). Reutiliza el mismo cierre que la consola de
        triaje, cerrando también el incidente vinculado.
        """
        self.error = ""
        auth = await self.get_state(AuthState)
        if auth.user_id is None:
            self.error = "Sesión no válida."
            return
        try:
            with get_session() as db:
                descartar_falso_positivo(
                    db, alerta_id=alerta_id, analista_id=auth.user_id
                )
        except TransicionAlertaInvalida as exc:
            self.error = str(exc)
            return
        self._refrescar()

    @rx.event(background=True)  # type: ignore[operator]
    async def sondear(self) -> None:
        """Poller de fondo: recarga las alertas abiertas cada ``INTERVALO_SONDEO``.

        Público porque Reflex no admite event handlers privados; aun así solo lo
        lanza ``iniciar`` (con el guardián ``_sondeando``), nunca la interfaz.
        """
        while True:
            await asyncio.sleep(INTERVALO_SONDEO)
            # Trabajo de base de datos FUERA del lock del estado.
            with get_session() as db:
                vistas = consultar_abiertas(db)
            async with self:
                if not self._sondeando:
                    return  # detenido al abandonar la página
                self.alertas = vistas
