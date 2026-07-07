"""Piso local-first de inteligencia (, ADR-007 patrón "Trust Scan").

Resuelve el enriquecimiento básico con LISTAS LOCALES de reputación (descargadas
y guardadas en ``data/intel/``) ANTES de tocar la red. Es la base sobre la que los
conectores online (VT/OTX/SANS/Shodan) son una mejora opcional: sin red ni claves,
el sistema sigue dando un veredicto útil desde estas listas (coherente con ADR-005).

Membresía DETERMINISTA (¿el indicador está en una blocklist? → ``malicioso`` al
instante), no evaluación con LLM: la síntesis en lenguaje natural la hace el agente
en 6.4. Una ausencia NO es ``limpio``, es ``desconocido``: estas listas solo afirman
lo hostil; la falta de coincidencia se delega a los proveedores online.

Todo veredicto cita la lista que casó (contrato: la intel debe poder citar su fuente).

ponytail: feeds cargados EN MEMORIA una vez por proceso (sets + escaneo lineal de
CIDRs). Con miles de CIDRs y baja tasa de consulta sobra; si los feeds crecieran a
millones, migrar a un trie/patricia o a SQLite. La búsqueda de CIDR es O(n) por IP.
"""

from __future__ import annotations

import ipaddress
import json
import logging
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from sgca.core.config import config
from sgca.intel.veredicto import DESCONOCIDO, MALICIOSO, SOSPECHOSO, normalizar

log = logging.getLogger(__name__)

NOMBRE = "local"

# Manifiesto: fichero de feed → etiqueta de fuente para citar. Ampliable: al añadir
# un feed nuevo a data/intel/ se registra aquí su lector y su fuente.
_FUENTE_TOR = "Tor Exit List"
_FUENTE_FEODO = "abuse.ch Feodo Tracker"
_FUENTE_DROP = "Spamhaus DROP"
_FUENTE_ASNDROP = "Spamhaus ASN-DROP"
_FUENTE_URLHAUS = "abuse.ch URLhaus"
_FUENTE_OPENPHISH = "OpenPhish"

_Red = ipaddress.IPv4Network | ipaddress.IPv6Network


class ProveedorLocal:
    """Proveedor de intel sobre listas locales (implementa ``ProveedorIntel``).

    No usa red: nunca falla por conectividad ni consume cuota. La carga de los feeds
    es perezosa (primera consulta) y única por instancia.
    """

    def __init__(self, *, directorio: Path | None = None) -> None:
        self._dir = directorio if directorio is not None else config.intel_local_dir
        self._cargado = False
        self._ips: dict[str, str] = {}  # IP exacta -> fuente
        self._redes: list[tuple[_Red, str]] = []  # (CIDR, fuente)
        self._asns: dict[int, str] = {}  # ASN -> fuente
        self._urls: dict[str, str] = {}  # URL exacta -> fuente
        self._dominios: dict[str, str] = {}  # dominio -> fuente

    @property
    def nombre(self) -> str:
        return NOMBRE

    @property
    def habilitado(self) -> bool:
        """Hay piso local si el directorio existe y algún feed cargó datos."""
        self._cargar()
        return bool(self._ips or self._redes or self._asns or self._urls)

    def consultar(self, indicador: str, tipo: str, *, timeout: float) -> dict[str, Any]:
        """Resuelve ``indicador`` contra las listas locales. ``timeout`` se ignora
        (no hay red). Devuelve el dict normalizado; miss → ``desconocido``.
        """
        self._cargar()
        clase = _clase_indicador(tipo)
        if clase == "ip":
            return self._consultar_ip(indicador)
        if clase == "asn":
            return self._consultar_asn(indicador)
        if clase == "url":
            return self._consultar_url(indicador)
        if clase == "dominio":
            return self._consultar_dominio(indicador)
        return normalizar(
            DESCONOCIDO, fuente=NOMBRE, detalle={"motivo": "tipo no soportado"}
        )

    # --- Resolución por tipo ------------------------------------------------ #
    def _consultar_ip(self, indicador: str) -> dict[str, Any]:
        try:
            ip = ipaddress.ip_address(indicador.strip())
        except ValueError:
            return normalizar(
                DESCONOCIDO, fuente=NOMBRE, detalle={"motivo": "ip inválida"}
            )
        fuente = self._ips.get(str(ip))
        if fuente is not None:
            return normalizar(
                MALICIOSO, fuente=fuente, detalle={"lista": fuente, "ip": str(ip)}
            )
        for red, fuente_cidr in self._redes:
            if ip.version == red.version and ip in red:
                return normalizar(
                    MALICIOSO,
                    fuente=fuente_cidr,
                    detalle={"lista": fuente_cidr, "cidr": str(red)},
                )
        return normalizar(DESCONOCIDO, fuente=NOMBRE, detalle={})

    def _consultar_asn(self, indicador: str) -> dict[str, Any]:
        numero = _asn_a_int(indicador)
        if numero is None:
            return normalizar(
                DESCONOCIDO, fuente=NOMBRE, detalle={"motivo": "asn inválido"}
            )
        fuente = self._asns.get(numero)
        if fuente is not None:
            return normalizar(
                MALICIOSO, fuente=fuente, detalle={"lista": fuente, "asn": numero}
            )
        return normalizar(DESCONOCIDO, fuente=NOMBRE, detalle={})

    def _consultar_url(self, indicador: str) -> dict[str, Any]:
        url = indicador.strip()
        fuente = self._urls.get(url)
        if fuente is not None:
            return normalizar(
                MALICIOSO, fuente=fuente, detalle={"lista": fuente, "url": url}
            )
        # Sin coincidencia exacta: el dominio en una lista es señal más débil.
        dominio = _dominio_de_url(url)
        if dominio and dominio in self._dominios:
            f = self._dominios[dominio]
            return normalizar(
                SOSPECHOSO, fuente=f, detalle={"lista": f, "dominio": dominio}
            )
        return normalizar(DESCONOCIDO, fuente=NOMBRE, detalle={})

    def _consultar_dominio(self, indicador: str) -> dict[str, Any]:
        dominio = indicador.strip().lower().rstrip(".")
        fuente = self._dominios.get(dominio)
        if fuente is not None:
            return normalizar(
                MALICIOSO, fuente=fuente, detalle={"lista": fuente, "dominio": dominio}
            )
        return normalizar(DESCONOCIDO, fuente=NOMBRE, detalle={})

    # --- Carga de feeds ----------------------------------------------------- #
    def _cargar(self) -> None:
        if self._cargado:
            return
        self._cargado = True  # marca primero: un feed roto no reintenta en bucle
        d = self._dir
        self._ips_txt(d / "torbulkexitlist.txt", _FUENTE_TOR)
        self._ips_json(d / "ipblocklist.json", _FUENTE_FEODO)
        self._ips_json(d / "ipblocklist_recommended.json", _FUENTE_FEODO)
        self._cidr_jsonl(d / "drop_v4.json", _FUENTE_DROP)
        self._cidr_jsonl(d / "drop_v6.json", _FUENTE_DROP)
        self._asn_jsonl(d / "asndrop.json", _FUENTE_ASNDROP)
        self._urls_txt(d / "urls_full.txt", _FUENTE_URLHAUS)
        self._urls_txt(d / "feed.txt", _FUENTE_OPENPHISH)
        log.info(
            "intel local: %d IPs, %d CIDRs, %d ASNs, %d URLs, %d dominios",
            len(self._ips),
            len(self._redes),
            len(self._asns),
            len(self._urls),
            len(self._dominios),
        )

    def _lineas(self, ruta: Path) -> list[str]:
        """Lee líneas no vacías y sin comentarios ``#``; feed ausente → vacío."""
        if not ruta.exists():
            return []
        texto = ruta.read_text(encoding="utf-8", errors="replace")
        return [
            ln.strip()
            for ln in texto.splitlines()
            if ln.strip() and not ln.startswith("#")
        ]

    def _ips_txt(self, ruta: Path, fuente: str) -> None:
        for linea in self._lineas(ruta):
            try:
                self._ips[str(ipaddress.ip_address(linea))] = fuente
            except ValueError:
                continue

    def _ips_json(self, ruta: Path, fuente: str) -> None:
        if not ruta.exists():
            return
        try:
            datos = json.loads(ruta.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            log.warning("intel local: JSON inválido en %s", ruta)
            return
        for item in datos if isinstance(datos, list) else []:
            ip = item.get("ip_address") if isinstance(item, dict) else None
            if not ip:
                continue
            try:
                self._ips[str(ipaddress.ip_address(ip))] = fuente
            except ValueError:
                continue

    def _cidr_jsonl(self, ruta: Path, fuente: str) -> None:
        for linea in self._lineas(ruta):
            try:
                cidr = json.loads(linea).get("cidr")
                if cidr:
                    self._redes.append(
                        (ipaddress.ip_network(cidr, strict=False), fuente)
                    )
            except (json.JSONDecodeError, ValueError):
                continue

    def _asn_jsonl(self, ruta: Path, fuente: str) -> None:
        for linea in self._lineas(ruta):
            try:
                asn = json.loads(linea).get("asn")
                if isinstance(asn, int):
                    self._asns[asn] = fuente
            except json.JSONDecodeError:
                continue

    def _urls_txt(self, ruta: Path, fuente: str) -> None:
        for linea in self._lineas(ruta):
            self._urls.setdefault(linea, fuente)
            dominio = _dominio_de_url(linea)
            if dominio:
                self._dominios.setdefault(dominio, fuente)


# --------------------------------------------------------------------------- #
# Utilidades de indicadores.
# --------------------------------------------------------------------------- #
def _clase_indicador(tipo: str) -> str:
    """Agrupa el ``tipo`` recibido en una de las clases que resolvemos localmente."""
    t = tipo.strip().lower()
    if t in {"ip", "ipv4", "ipv6", "ip_address"}:
        return "ip"
    if t == "asn":
        return "asn"
    if t == "url":
        return "url"
    if t in {"domain", "dominio", "hostname"}:
        return "dominio"
    return "otro"


def _asn_a_int(indicador: str) -> int | None:
    """Acepta ``AS1234`` o ``1234`` y devuelve el entero; None si no es válido."""
    texto = indicador.strip().upper().removeprefix("AS")
    return int(texto) if texto.isdigit() else None


def _dominio_de_url(url: str) -> str | None:
    """Extrae el host de una URL en minúsculas; None si no se puede."""
    host = urlsplit(url if "://" in url else f"http://{url}").hostname
    return host.lower() if host else None
