"""Capa base de inteligencia de amenazas.

Enriquecimiento OPCIONAL protegido por tres barreras, de modo que el acceso
online JAMÁS deja inoperante el flujo principal (ADR-005):

1. **Caché-primero** (patrón local-first, ADR-007): antes de tocar la red se
   consulta ``THREAT_INTEL_CACHE`` por ``indicator + provider``; si hay una
   entrada FRESCA (edad ≤ ``ttl``) se sirve sin red.
2. **Disyuntor por proveedor**: tras ``umbral`` fallos seguidos, el proveedor
   queda "abierto" ``ventana`` segundos y ni se intenta (respuesta instantánea
   ``no_disponible``). Pasada la ventana se permite un intento de prueba
   (media-apertura): si va bien, cierra; si falla, reabre.
3. **Timeout corto** en toda llamada externa (``config.intel_timeout``).

El resultado SIEMPRE está bien formado (``ResultadoIntel``) y ``consultar`` nunca
propaga una excepción: un proveedor caído se traduce a ``no_disponible``. La
``antiguedad_seg`` de una respuesta de caché llega hasta la UI (una intel de hace
días NO se presenta como vigente).

Los conectores concretos (VirusTotal/OTX/Shodan) implementan ``ProveedorIntel``
en la ; aquí solo vive la interfaz y la orquestación. El cableado de la
herramienta ``query_threat_intel`` del agente es la .

ponytail: el estado del disyuntor vive EN MEMORIA del proceso (una sola conexión
de escritura por proceso, ADR de SQLite). Si se necesitara compartir el estado
entre procesos, migraría a una tabla; hoy YAGNI.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

from sqlmodel import Session, col, select

from sgca.core.config import config
from sgca.models import CacheIntelAmenazas
from sgca.models.base import ahora_utc

log = logging.getLogger(__name__)

# Valores de ``ResultadoIntel.origen`` (viajan a la UI; cadenas del Maestro).
ORIGEN_CACHE = "cache"
ORIGEN_EN_VIVO = "en_vivo"
ORIGEN_NO_DISPONIBLE = "no_disponible"


class ProveedorIntel(Protocol):
    """Interfaz de un proveedor de inteligencia (implementada en la ).

    ``consultar`` hace la llamada externa (puede fallar o exceder el timeout); la
    ``CapaIntel`` la envuelve con caché, disyuntor y timeout. Un proveedor sin
    clave se auto-declara ``habilitado == False`` (no es un error).
    """

    @property
    def nombre(self) -> str: ...

    @property
    def habilitado(self) -> bool: ...

    def consultar(
        self, indicador: str, tipo: str, *, timeout: float
    ) -> dict[str, Any]: ...


@dataclass(frozen=True)
class ResultadoIntel:
    """Resultado normalizado de una consulta de intel (siempre bien formado)."""

    origen: str  # ORIGEN_CACHE | ORIGEN_EN_VIVO | ORIGEN_NO_DISPONIBLE
    datos: dict[str, Any]
    antiguedad_seg: int | None  # edad de la entrada de caché; None si no aplica

    def descripcion_origen(self) -> str:
        """Etiqueta lista para la UI: 'en vivo' / 'caché (hace …)' / sin intel.

        La honestidad sobre la antigüedad es un requisito del Maestro: una intel
        de hace días NO se presenta como vigente.
        """
        if self.origen == ORIGEN_EN_VIVO:
            return "en vivo"
        if self.origen == ORIGEN_CACHE:
            return f"caché (hace {_humanizar_seg(self.antiguedad_seg)})"
        return "sin inteligencia disponible"


def _no_disponible() -> ResultadoIntel:
    """Resultado de un enriquecimiento que no se pudo obtener."""
    return ResultadoIntel(origen=ORIGEN_NO_DISPONIBLE, datos={}, antiguedad_seg=None)


@dataclass
class _EstadoDisyuntor:
    """Estado en memoria del disyuntor de un proveedor."""

    fallos: int = 0
    abierto_hasta: datetime | None = None


class CapaIntel:
    """Orquesta el enriquecimiento: caché-primero + disyuntor + timeout.

    Los umbrales se toman de ``config`` por defecto y son inyectables (pruebas).
    ``reloj`` inyecta la fuente de tiempo para probar la apertura/cierre del
    disyuntor de forma determinista.
    """

    def __init__(
        self,
        *,
        umbral_disyuntor: int | None = None,
        ventana_disyuntor_seg: int | None = None,
        timeout_seg: float | None = None,
        ttl_seg: int | None = None,
        reloj: Callable[[], datetime] = ahora_utc,
    ) -> None:
        self._umbral = (
            umbral_disyuntor
            if umbral_disyuntor is not None
            else config.intel_breaker_umbral
        )
        self._ventana = (
            ventana_disyuntor_seg
            if ventana_disyuntor_seg is not None
            else config.intel_breaker_ventana
        )
        self._timeout = timeout_seg if timeout_seg is not None else config.intel_timeout
        self._ttl = ttl_seg if ttl_seg is not None else config.intel_ttl
        self._reloj = reloj
        self._disyuntores: dict[str, _EstadoDisyuntor] = {}

    # --- Orquestación principal --------------------------------------------- #
    def consultar(
        self,
        session: Session,
        proveedor: ProveedorIntel,
        indicador: str,
        tipo: str,
    ) -> ResultadoIntel:
        """Enriquece ``indicador`` con ``proveedor`` sin romper nunca el flujo.

        Orden: caché fresca → deshabilitado → disyuntor abierto → llamada en vivo
        con timeout. Política de degradación (6.3): si no se puede ir en vivo por
        el motivo que sea, sirve la caché VENCIDA (marcando antigüedad) antes que
        ``no_disponible``; solo ``no_disponible`` si no hay ninguna entrada.
        Nunca propaga una excepción.
        """
        entrada = _leer_cache(session, indicador, proveedor.nombre)
        if entrada is not None:
            edad = self._edad_seg(entrada)
            if edad <= entrada.ttl:
                return ResultadoIntel(
                    origen=ORIGEN_CACHE,
                    datos=_cargar_json(entrada.response_json),
                    antiguedad_seg=edad,
                )

        if not proveedor.habilitado:
            return self._desde_cache_o_no_disponible(entrada)

        if not self._permite_intento(proveedor.nombre):
            return self._desde_cache_o_no_disponible(entrada)

        try:
            datos = proveedor.consultar(indicador, tipo, timeout=self._timeout)
        except Exception:
            # Un proveedor caído no rompe el flujo: se registra y degrada a caché.
            log.warning(
                "intel: proveedor %s falló al consultar %s", proveedor.nombre, indicador
            )
            self._registrar_fallo(proveedor.nombre)
            return self._desde_cache_o_no_disponible(entrada)

        self._registrar_exito(proveedor.nombre)
        _guardar_cache(
            session,
            indicador,
            tipo,
            proveedor.nombre,
            datos,
            self._ttl,
            ahora=self._reloj(),
        )
        return ResultadoIntel(origen=ORIGEN_EN_VIVO, datos=datos, antiguedad_seg=0)

    def consultar_varios(
        self,
        session: Session,
        proveedor: ProveedorIntel,
        indicadores: Iterable[str],
        tipo: str,
    ) -> list[ResultadoIntel]:
        """Lookup masivo: un ``ResultadoIntel`` por indicador, en orden.

        Nunca lanza (``consultar`` no propaga): con la red caída devuelve caché
        vencida o ``no_disponible`` por cada indicador, jamás una excepción.
        """
        return [self.consultar(session, proveedor, ind, tipo) for ind in indicadores]

    def _desde_cache_o_no_disponible(
        self, entrada: CacheIntelAmenazas | None
    ) -> ResultadoIntel:
        """Degradación: caché vencida (con su antigüedad real) o ``no_disponible``."""
        if entrada is None:
            return _no_disponible()
        return ResultadoIntel(
            origen=ORIGEN_CACHE,
            datos=_cargar_json(entrada.response_json),
            antiguedad_seg=self._edad_seg(entrada),
        )

    # --- Disyuntor ---------------------------------------------------------- #
    def _permite_intento(self, nombre: str) -> bool:
        """¿Se permite intentar la llamada, o el disyuntor está abierto?"""
        estado = self._disyuntores.get(nombre)
        if estado is None or estado.abierto_hasta is None:
            return True
        # Pasada la ventana: media-apertura (se permite un intento de prueba).
        return self._reloj() >= estado.abierto_hasta

    def _registrar_fallo(self, nombre: str) -> None:
        """Suma un fallo; al alcanzar el umbral, abre el disyuntor ``ventana`` seg."""
        estado = self._disyuntores.setdefault(nombre, _EstadoDisyuntor())
        estado.fallos += 1
        if estado.fallos >= self._umbral:
            estado.abierto_hasta = self._reloj() + timedelta(seconds=self._ventana)

    def _registrar_exito(self, nombre: str) -> None:
        """Cierra y resetea el disyuntor del proveedor tras una llamada exitosa."""
        self._disyuntores[nombre] = _EstadoDisyuntor()

    def _edad_seg(self, entrada: CacheIntelAmenazas) -> int:
        """Edad en segundos de una entrada de caché (robusta a fechas sin zona)."""
        obtenida = entrada.fetched_at
        if obtenida.tzinfo is None:
            # SQLite devuelve datetimes naive: se asumen UTC (ahora_utc los graba).
            obtenida = obtenida.replace(tzinfo=UTC)
        return int((self._reloj() - obtenida).total_seconds())


# --------------------------------------------------------------------------- #
# Acceso a THREAT_INTEL_CACHE.
# --------------------------------------------------------------------------- #
def _leer_cache(
    session: Session, indicador: str, proveedor: str
) -> CacheIntelAmenazas | None:
    """Devuelve la entrada cacheada para ``indicator + provider`` (la más reciente)."""
    return session.exec(
        select(CacheIntelAmenazas)
        .where(CacheIntelAmenazas.indicator == indicador)
        .where(CacheIntelAmenazas.provider == proveedor)
        .order_by(col(CacheIntelAmenazas.fetched_at).desc())
    ).first()


def _guardar_cache(
    session: Session,
    indicador: str,
    tipo: str,
    proveedor: str,
    datos: dict[str, Any],
    ttl: int,
    *,
    ahora: datetime,
) -> None:
    """Inserta o actualiza (upsert por ``indicator + provider``) la entrada de caché.

    Actualiza la entrada existente en vez de acumular filas. ``ahora`` es la marca
    de tiempo de la capa (reloj inyectable), para que la antigüedad sea coherente.
    Hace ``flush`` pero NO confirma: la transacción la cierra quien abrió la sesión.
    """
    entrada = _leer_cache(session, indicador, proveedor)
    payload = json.dumps(datos, ensure_ascii=False)
    if entrada is None:
        entrada = CacheIntelAmenazas(
            indicator=indicador,
            indicator_type=tipo,
            provider=proveedor,
            response_json=payload,
            fetched_at=ahora,
            ttl=ttl,
        )
        session.add(entrada)
    else:
        entrada.indicator_type = tipo
        entrada.response_json = payload
        entrada.fetched_at = ahora
        entrada.ttl = ttl
        session.add(entrada)
    session.flush()


def _cargar_json(texto: str) -> dict[str, Any]:
    """Deserializa ``response_json`` a dict, tolerante a una entrada corrupta."""
    try:
        datos = json.loads(texto)
    except json.JSONDecodeError:
        return {}
    return datos if isinstance(datos, dict) else {}


def _humanizar_seg(segundos: int | None) -> str:
    """Antigüedad en la unidad más grande y legible (para la etiqueta de la UI)."""
    s = segundos or 0
    if s < 60:
        return "menos de 1 min"
    if s < 3600:
        return f"{s // 60} min"
    if s < 86400:
        return f"{s // 3600} h"
    return f"{s // 86400} días"
