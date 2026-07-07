"""Estado del tablero de métricas del administrador.

Capa delgada de Reflex: en ``cargar`` abre una sesión, pide el ``resumen`` al
servicio ``sgca.services.metricas`` (que agrega en SQL) y traduce los números a
vars serializables listas para las tarjetas KPI y los gráficos (FP por regla,
consultas por módulo, incidentes por categoría, evolución del conocimiento).
La lógica de cálculo vive en el servicio; aquí solo se formatea para la interfaz.
"""

from __future__ import annotations

import dataclasses
import logging
from typing import Any

import reflex as rx

from sgca.core.database import get_session
from sgca.services import metricas

log = logging.getLogger(__name__)

# Nombres amigables de los módulos de chat (sgca.state.analista_chat/chat).
_MODULOS = {"analista_tecnico": "Analista", "educativo": "Usuario final"}


@dataclasses.dataclass
class ReglaVista:
    """Fila de la tabla de falsos positivos por regla (serializable)."""

    regla: str
    total: int
    descartadas: int
    porcentaje: str


def _duracion(segundos: float | None) -> str:
    """Formatea una media de segundos como min/horas/días legibles."""
    if segundos is None:
        return "sin datos"
    if segundos < 3600:
        return f"{segundos / 60:.0f} min"
    if segundos < 86400:
        return f"{segundos / 3600:.1f} h"
    return f"{segundos / 86400:.1f} días"


class MetricasState(rx.State):
    """Estado del tablero: KPIs formateados + datos del gráfico de FP por regla."""

    mtta: str = "—"
    mttr: str = "—"
    dedup: str = "—"
    aprobacion: str = "—"
    # Datos de los gráficos (recharts): un punto por regla/módulo/categoría/mes.
    grafico_fp: list[dict[str, Any]] = []
    tabla_fp: list[ReglaVista] = []
    grafico_consultas: list[dict[str, Any]] = []
    grafico_categorias: list[dict[str, Any]] = []
    grafico_evolucion: list[dict[str, Any]] = []
    total_conocimiento: int = 0
    error: str = ""

    @rx.event
    def cargar(self) -> None:
        """on_load: calcula el resumen y lo deja listo para el render."""
        self.error = ""
        try:
            with get_session() as db:
                r = metricas.resumen(db)
        except Exception:
            log.exception("métricas: fallo al calcular el resumen")
            self.error = "No se pudieron cargar las métricas."
            return
        self.mtta = _duracion(r.mtta_segundos)
        self.mttr = _duracion(r.mttr_segundos)
        self.dedup = f"{r.factor_deduplicacion:.2f}×"
        self.aprobacion = f"{r.tasa_aprobacion_sin_edicion * 100:.0f}%"
        self.grafico_fp = [
            {
                "regla": f"Regla {t.rule_id}",
                "total": t.total,
                "descartadas": t.descartadas,
            }
            for t in r.fp_por_regla
        ]
        self.tabla_fp = [
            ReglaVista(
                regla=f"Regla {t.rule_id}",
                total=t.total,
                descartadas=t.descartadas,
                porcentaje=f"{t.tasa * 100:.0f}%",
            )
            for t in r.fp_por_regla
        ]
        self.grafico_consultas = [
            {"modulo": _MODULOS.get(c.modulo, c.modulo), "total": c.total}
            for c in r.consultas_por_modulo
        ]
        self.grafico_categorias = [
            {"categoria": c.categoria, "total": c.total}
            for c in r.incidentes_por_categoria
        ]
        self.grafico_evolucion = [
            {"mes": p.mes, "total": p.total, "acumulado": p.acumulado}
            for p in r.evolucion_conocimiento
        ]
        self.total_conocimiento = (
            r.evolucion_conocimiento[-1].acumulado if r.evolucion_conocimiento else 0
        )
