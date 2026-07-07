"""Conector Shodan.

Conector canónico de la guía. Clave opcional (``SGCA_SHODAN_API_KEY``): mientras el
operador no la aporte, el conector queda DESHABILITADO limpio (no es error) y el
sistema se apoya en el piso local + los demás proveedores. Solo cubre IPs.

Shodan mide EXPOSICIÓN (puertos, servicios, vulnerabilidades conocidas), no
reputación directa; por eso la señal fuerte es la presencia de ``vulns``.
Normalización pura, probada con fixtures.
"""

from __future__ import annotations

from typing import Any

import httpx

from sgca.core.config import config
from sgca.intel.veredicto import DESCONOCIDO, LIMPIO, SOSPECHOSO, normalizar

NOMBRE = "shodan"


def normalizar_shodan(payload: dict[str, Any]) -> dict[str, Any]:
    """Traduce la respuesta ``host`` de Shodan a un veredicto común."""
    vulns = payload.get("vulns") or []
    puertos = payload.get("ports") or []
    detalle = {"vulns": list(vulns), "ports": list(puertos)}
    if vulns:
        # ponytail: exposición con CVEs conocidas = sospechoso; ajustable.
        return normalizar(SOSPECHOSO, fuente=NOMBRE, detalle=detalle)
    if puertos:
        return normalizar(LIMPIO, fuente=NOMBRE, detalle=detalle)
    return normalizar(DESCONOCIDO, fuente=NOMBRE, detalle=detalle)


class ConectorShodan:
    """Proveedor Shodan (implementa ``ProveedorIntel``); solo IPs."""

    nombre = NOMBRE

    def __init__(
        self, *, clave: str | None = None, url_base: str | None = None
    ) -> None:
        self._clave = (clave if clave is not None else config.shodan_api_key).strip()
        self._url = (url_base or config.shodan_api_url).rstrip("/")

    @property
    def habilitado(self) -> bool:
        return bool(self._clave)

    def consultar(self, indicador: str, tipo: str, *, timeout: float) -> dict[str, Any]:
        if tipo.strip().lower() not in {"ip", "ipv4", "ipv6"}:
            return normalizar(
                DESCONOCIDO, fuente=NOMBRE, detalle={"motivo": "tipo no soportado"}
            )
        resp = httpx.get(
            f"{self._url}/shodan/host/{indicador.strip()}",
            params={"key": self._clave},
            timeout=timeout,
        )
        resp.raise_for_status()
        return normalizar_shodan(resp.json())
