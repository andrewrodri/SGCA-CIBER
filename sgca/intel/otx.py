"""Conector AlienVault OTX.

Clave opcional (``SGCA_OTX_API_KEY``): sin clave, deshabilitado limpio. La señal es
el número de "pulsos" de la comunidad que mencionan el indicador. Normalización pura,
probada con fixtures.

Patrón adaptado de CyberSentinel (MIT, ``services/threat_intel.py``); código propio.
"""

from __future__ import annotations

from typing import Any

import httpx

from sgca.core.config import config
from sgca.intel.veredicto import (
    DESCONOCIDO,
    LIMPIO,
    MALICIOSO,
    SOSPECHOSO,
    normalizar,
)

NOMBRE = "otx"

# ponytail: umbral de pulsos, heurística ajustable. Muchos pulsos = señal fuerte;
# pocos = ruido comunitario. Subir/bajar SGCA-style si genera falsos positivos.
_UMBRAL_MALICIOSO = 5


def _seccion(tipo: str) -> str | None:
    """Sección OTX según el tipo; None si OTX no cubre ese tipo."""
    t = tipo.strip().lower()
    return {
        "ip": "IPv4",
        "ipv4": "IPv4",
        "ipv6": "IPv6",
        "domain": "domain",
        "dominio": "domain",
        "hostname": "hostname",
        "url": "url",
        "hash": "file",
        "md5": "file",
        "sha1": "file",
        "sha256": "file",
        "file": "file",
    }.get(t)


def normalizar_otx(payload: dict[str, Any]) -> dict[str, Any]:
    """Traduce el recuento de pulsos de OTX a un veredicto común."""
    pulsos = int(payload.get("pulse_info", {}).get("count", 0))
    detalle = {"pulsos": pulsos}
    if pulsos >= _UMBRAL_MALICIOSO:
        return normalizar(MALICIOSO, fuente=NOMBRE, detalle=detalle)
    if pulsos > 0:
        return normalizar(SOSPECHOSO, fuente=NOMBRE, detalle=detalle)
    return normalizar(LIMPIO, fuente=NOMBRE, detalle=detalle)


class ConectorOTX:
    """Proveedor AlienVault OTX (implementa ``ProveedorIntel``)."""

    nombre = NOMBRE

    def __init__(
        self, *, clave: str | None = None, url_base: str | None = None
    ) -> None:
        self._clave = (clave if clave is not None else config.otx_api_key).strip()
        self._url = (url_base or config.otx_api_url).rstrip("/")

    @property
    def habilitado(self) -> bool:
        return bool(self._clave)

    def consultar(self, indicador: str, tipo: str, *, timeout: float) -> dict[str, Any]:
        seccion = _seccion(tipo)
        if seccion is None:
            return normalizar(
                DESCONOCIDO, fuente=NOMBRE, detalle={"motivo": "tipo no soportado"}
            )
        resp = httpx.get(
            f"{self._url}/indicators/{seccion}/{indicador.strip()}/general",
            headers={"X-OTX-API-KEY": self._clave},
            timeout=timeout,
        )
        resp.raise_for_status()
        return normalizar_otx(resp.json())
