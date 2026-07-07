"""Conector SANS ISC / DShield.

Reputación de IP del Internet Storm Center (DShield): número de ataques reportados
y pertenencia a "threatfeeds". El endpoint ``/ip/{ip}?json`` es PÚBLICO y gratuito,
así que este conector queda HABILITADO aunque no haya clave: da reputación de IP
online sin registro. La clave (``SGCA_SANS_API_KEY``) es opcional y solo eleva los
límites de tasa. Solo cubre IPs.

Sigue siendo un enriquecimiento OPCIONAL: la ``CapaIntel`` lo envuelve con
disyuntor + caché + timeout, así que sin red degrada sin romper (ADR-005).
Normalización pura, probada con fixtures.
"""

from __future__ import annotations

from typing import Any

import httpx

from sgca.core.config import config
from sgca.intel.veredicto import DESCONOCIDO, LIMPIO, SOSPECHOSO, normalizar

NOMBRE = "sans"


def normalizar_sans(payload: dict[str, Any]) -> dict[str, Any]:
    """Traduce la respuesta del endpoint ``ip`` de ISC a un veredicto común.

    DShield es RUIDOSO: IPs muy conocidas (p. ej. 8.8.8.8) aparecen en sus
    threatfeeds solo por salir en logs de escaneo por todas partes. Por eso este
    conector NO declara ``malicioso`` por sí solo: su veredicto tope es
    ``sospechoso``. Que una IP se marque malicioso queda a fuentes con más señal
    (VirusTotal/OTX). Así una sola fuente ruidosa no contamina el combinado.
    """
    ip = payload.get("ip", {}) if isinstance(payload.get("ip"), dict) else {}
    ataques = _entero(ip.get("attacks", payload.get("attacks")))
    conteo = _entero(ip.get("count", payload.get("count")))
    feeds = ip.get("threatfeeds", payload.get("threatfeeds")) or {}
    detalle = {"attacks": ataques, "count": conteo, "threatfeeds": list(feeds)}
    # Aparecer en un threatfeed o registrar actividad => sospechoso (nunca malicioso
    # en solitario): DShield señala actividad, no confirma malicia por sí mismo.
    if feeds or ataques > 0 or conteo > 0:
        return normalizar(SOSPECHOSO, fuente=NOMBRE, detalle=detalle)
    return normalizar(LIMPIO, fuente=NOMBRE, detalle=detalle)


def _entero(valor: Any) -> int:
    """Convierte a int de forma tolerante (ISC a veces devuelve el número como str)."""
    try:
        return int(valor) if valor is not None else 0
    except (TypeError, ValueError):
        return 0


class ConectorSANS:
    """Proveedor SANS ISC / DShield (implementa ``ProveedorIntel``); solo IPs."""

    nombre = NOMBRE

    def __init__(
        self, *, clave: str | None = None, url_base: str | None = None
    ) -> None:
        self._clave = (clave if clave is not None else config.sans_api_key).strip()
        self._url = (url_base or config.sans_api_url).rstrip("/")

    @property
    def habilitado(self) -> bool:
        # El endpoint de DShield es público: habilitado con o sin clave.
        return True

    def consultar(self, indicador: str, tipo: str, *, timeout: float) -> dict[str, Any]:
        if tipo.strip().lower() not in {"ip", "ipv4", "ipv6"}:
            return normalizar(
                DESCONOCIDO, fuente=NOMBRE, detalle={"motivo": "tipo no soportado"}
            )
        # ``apikey`` solo si el operador aportó clave (eleva límites); sin ella el
        # endpoint público responde igual.
        params = {"json": ""}
        if self._clave:
            params["apikey"] = self._clave
        resp = httpx.get(
            f"{self._url}/ip/{indicador.strip()}",
            params=params,
            timeout=timeout,
        )
        resp.raise_for_status()
        return normalizar_sans(resp.json())
