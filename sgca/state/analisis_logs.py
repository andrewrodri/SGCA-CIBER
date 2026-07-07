"""Estado del Análisis de Logs del analista (Sigma real + IoCs + MITRE ATT&CK).

Capa delgada de Reflex sobre ``services.analisis_logs``: el analista pega o SUBE
un lote de logs (JSON-lines) y el motor Sigma determinista los evalúa, extrae los
IoCs y correlaciona las técnicas MITRE ATT&CK. El trabajo pesado (cargar el motor
y evaluar) corre en un hilo con ``asyncio.to_thread`` para no bloquear el
WebSocket. No persiste nada: es un análisis efímero de apoyo. PROHIBIDO IA.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncGenerator
from typing import Any

import reflex as rx
from sqlmodel import Session

from sgca.core.database import get_session
from sgca.services.analisis_logs import (
    IocDetectado,
    ResultadoAnalisis,
    TecnicaAttck,
    analizar_logs,
)

log = logging.getLogger(__name__)

# Tope de IoCs a enriquecer con inteligencia (acota las llamadas de red por lote;
# se enriquecen los de mayor confianza primero, que es como vienen ordenados).
_LIMITE_ENRIQUECER = 25


def _enriquecer_veredictos(db: Session, resultado: ResultadoAnalisis) -> None:
    """Anota el veredicto de inteligencia (local + online) en cada IoC extraído.

    Es una capa APARTE del motor determinista (que sigue offline/puro): consulta la
    reputación de cada indicador contra el piso local y los proveedores online tras
    disyuntor + caché + timeout, así que sin red degrada a "desconocido" sin romper
    (ADR-005). Esto es lo que hace que un IoC conocido como malo se marque malicioso
    aunque ninguna regla Sigma haya casado sobre el lote.
    """
    from sgca.intel.base import CapaIntel
    from sgca.intel.consulta import proveedores_online, reputacion
    from sgca.intel.local import ProveedorLocal

    capa = CapaIntel()
    local = ProveedorLocal()
    online = proveedores_online()
    for ioc in resultado.iocs[:_LIMITE_ENRIQUECER]:
        rep = reputacion(ioc.valor, session=db, capa=capa, local=local, online=online)
        ioc.veredicto = rep.veredicto


def _analizar_bloqueante(texto: str) -> ResultadoAnalisis:
    """Analiza el lote (motor Sigma) y enriquece los IoCs con intel, fuera del bucle.

    Dos fases: (1) detección determinista offline (``analizar_logs``), (2)
    enriquecimiento con inteligencia (``_enriquecer_veredictos``, opcional/degradable).
    El enriquecimiento puede tocar la red, de ahí que todo corra en un hilo.
    """
    with get_session() as db:
        resultado = analizar_logs(db, texto)
        try:
            _enriquecer_veredictos(db, resultado)
        except Exception:
            # El enriquecimiento nunca debe tumbar el análisis determinista.
            log.warning(
                "analisis_logs: fallo al enriquecer IoCs con intel", exc_info=True
            )
        return resultado


class AnalisisLogsState(rx.State):
    """Análisis on-demand de logs: detección Sigma + IoCs + correlación ATT&CK."""

    texto: str = ""
    procesando: bool = False
    analizado: bool = False
    error: str = ""
    # Resultados (efímeros, no se persisten).
    iocs: list[IocDetectado] = []
    tecnicas: list[TecnicaAttck] = []
    reglas_casadas: list[str] = []
    lineas_totales: int = 0
    lineas_analizadas: int = 0
    coincidencias: int = 0

    @rx.event
    def set_texto(self, valor: str) -> None:
        """Liga el textarea de logs pegados al estado."""
        self.texto = valor

    @rx.event
    async def subir(self, archivos: list[rx.UploadFile]) -> Any:
        """Lee el primer archivo subido en el textarea y lanza el análisis.

        Soporta cualquier log en texto (JSON-lines para detección Sigma; el resto
        se analiza igualmente por extracción de IoCs). Encadena ``analizar``.
        """
        if not archivos:
            return None
        datos = await archivos[0].read()
        self.texto = datos.decode("utf-8", errors="replace")
        return AnalisisLogsState.analizar

    @rx.event
    async def analizar(self) -> AsyncGenerator[None, None]:
        """Analiza el lote de logs actual (motor Sigma + IoCs + ATT&CK).

        El ``yield`` intermedio pinta el indicador y libera la UI; el trabajo
        pesado (cargar el motor y evaluar cada línea) corre en un hilo.
        """
        self.error = ""
        if not self.texto.strip():
            self.error = "Pega o sube al menos una línea de log para analizar."
            return

        self.procesando = True
        yield  # OBLIGATORIO: la UI pinta el indicador antes de analizar.

        try:
            resultado = await asyncio.to_thread(_analizar_bloqueante, self.texto)
        except Exception:
            log.exception("analisis_logs: fallo al analizar el lote")
            self.error = (
                "No se pudo analizar el lote (¿motor de reglas no disponible?)."
            )
            self.procesando = False
            return

        self.iocs = resultado.iocs
        self.tecnicas = resultado.tecnicas
        self.reglas_casadas = resultado.reglas_casadas
        self.lineas_totales = resultado.lineas_totales
        self.lineas_analizadas = resultado.lineas_analizadas
        self.coincidencias = resultado.coincidencias
        self.error = resultado.error
        self.analizado = resultado.error == ""
        self.procesando = False
