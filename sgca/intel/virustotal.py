"""Conector VirusTotal v3.

Clave opcional (``SGCA_VT_API_KEY``): sin clave el conector se auto-declara
deshabilitado (no es error). La normalización (``normalizar_vt``) es pura y se
prueba con respuestas grabadas, nunca con la red.

Patrón adaptado de OpenOSINT (MIT, ``tools/search_*.py``); código propio.
"""

from __future__ import annotations

import base64
from typing import Any

import httpx

from sgca.core.config import config
from sgca.intel.veredicto import DESCONOCIDO, LIMPIO, MALICIOSO, SOSPECHOSO, normalizar

NOMBRE = "virustotal"


def _url_id(url: str) -> str:
    """Id de URL en VT: base64url sin relleno del texto de la URL."""
    return base64.urlsafe_b64encode(url.strip().encode()).decode().rstrip("=")


def _ruta(tipo: str, indicador: str) -> str | None:
    """Ruta del recurso v3 según el tipo; None si VT no cubre ese tipo."""
    t = tipo.strip().lower()
    if t in {"ip", "ipv4", "ipv6"}:
        return f"ip_addresses/{indicador.strip()}"
    if t in {"domain", "dominio", "hostname"}:
        return f"domains/{indicador.strip()}"
    if t == "url":
        return f"urls/{_url_id(indicador)}"
    if t in {"hash", "md5", "sha1", "sha256", "file"}:
        return f"files/{indicador.strip()}"
    return None


def normalizar_vt(payload: dict[str, Any]) -> dict[str, Any]:
    """Traduce ``last_analysis_stats`` de VT a un veredicto común."""
    stats = payload.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    maliciosos = int(stats.get("malicious", 0))
    sospechosos = int(stats.get("suspicious", 0))
    inofensivos = int(stats.get("harmless", 0))
    detalle = {"stats": stats}
    if maliciosos > 0:
        return normalizar(MALICIOSO, fuente=NOMBRE, detalle=detalle)
    if sospechosos > 0:
        return normalizar(SOSPECHOSO, fuente=NOMBRE, detalle=detalle)
    if inofensivos > 0:
        return normalizar(LIMPIO, fuente=NOMBRE, detalle=detalle)
    return normalizar(DESCONOCIDO, fuente=NOMBRE, detalle=detalle)


class ConectorVirusTotal:
    """Proveedor VirusTotal (implementa ``ProveedorIntel``)."""

    nombre = NOMBRE

    def __init__(
        self, *, clave: str | None = None, url_base: str | None = None
    ) -> None:
        self._clave = (clave if clave is not None else config.vt_api_key).strip()
        self._url = (url_base or config.vt_api_url).rstrip("/")

    @property
    def habilitado(self) -> bool:
        return bool(self._clave)

    def consultar(self, indicador: str, tipo: str, *, timeout: float) -> dict[str, Any]:
        ruta = _ruta(tipo, indicador)
        if ruta is None:
            return normalizar(
                DESCONOCIDO, fuente=NOMBRE, detalle={"motivo": "tipo no soportado"}
            )
        resp = httpx.get(
            f"{self._url}/{ruta}", headers={"x-apikey": self._clave}, timeout=timeout
        )
        resp.raise_for_status()
        return normalizar_vt(resp.json())
