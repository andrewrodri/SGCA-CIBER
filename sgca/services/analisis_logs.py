"""Análisis on-demand de logs: motor Sigma real + IoCs + correlación MITRE ATT&CK.

Reutiliza el motor de detección determinista (Sigma, ) para analizar bajo
demanda un lote de logs que el analista pega o sube, **sin IA y 100% offline**:

1. Normaliza cada línea (JSON-lines, el formato que evalúa el motor).
2. La evalúa contra las reglas Sigma habilitadas de DETECTION_RULES.
3. Extrae IoCs por patrón (IPv4, URL, SHA-256, MD5) de cada línea; la confianza y
   la fuente dependen de si la línea disparó una regla (detección) o solo se
   extrajo del texto.
4. Correlaciona las técnicas MITRE ATT&CK a partir del campo ``mitre_attack`` de
   las reglas casadas (ya poblado en la base; no se parsea el YAML aquí).

No persiste NADA: es un análisis efímero de apoyo a la investigación (el Vigilante
sigue siendo el que persiste alertas). La detección es determinista: PROHIBIDO IA.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field

from sqlmodel import Session, col, select

from sgca.detection.motor_sigma import Coincidencia, MotorSigma, cargar_motor
from sgca.detection.severidad_ataque import tecnicas_ataque_web
from sgca.models import ReglaDeteccion

# --------------------------------------------------------------------------- #
# Catálogo local de nombres MITRE ATT&CK, acotado a las técnicas que la BASE de
# reglas desplegada puede producir (offline, curado). Una técnica fuera del mapa
# se muestra por su ID. Fuente: attack.mitre.org (nombres de técnica/subtécnica).
# --------------------------------------------------------------------------- #
_ATTACK_NOMBRES: dict[str, str] = {
    "T1003.001": "OS Credential Dumping: LSASS Memory",
    "T1021.002": "Remote Services: SMB/Windows Admin Shares",
    "T1021.003": "Remote Services: Distributed Component Object Model",
    "T1027": "Obfuscated Files or Information",
    "T1036": "Masquerading",
    "T1047": "Windows Management Instrumentation",
    "T1053.005": "Scheduled Task/Job: Scheduled Task",
    "T1059.001": "Command and Scripting Interpreter: PowerShell",
    "T1059.007": "Command and Scripting Interpreter: JavaScript",
    "T1070": "Indicator Removal",
    "T1105": "Ingress Tool Transfer",
    "T1140": "Deobfuscate/Decode Files or Information",
    "T1204.002": "User Execution: Malicious File",
    "T1218.001": "System Binary Proxy Execution: Compiled HTML File",
    "T1218.005": "System Binary Proxy Execution: Mshta",
    "T1218.010": "System Binary Proxy Execution: Regsvr32",
    "T1490": "Inhibit System Recovery",
    "T1557.001": "Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay",
    "T1566": "Phishing",
    "T1566.001": "Phishing: Spearphishing Attachment",
    "T1569.002": "System Services: Service Execution",
    "T1587.001": "Develop Capabilities: Malware",
}

# Severidad de la regla casada -> (nivel de confianza, % de confianza mostrado).
_CONFIANZA_POR_SEVERIDAD: dict[str, tuple[str, int]] = {
    "critical": ("alta", 95),
    "high": ("alta", 88),
    "medium": ("media", 72),
    "low": ("baja", 55),
}
# IoC solo extraído del texto (sin detección Sigma que lo respalde).
_CONFIANZA_EXTRAIDO: tuple[str, int] = ("baja", 40)
_FUENTE_EXTRAIDO = "Extracción de log"

# Patrones de IoC de alta precisión (sin dominios/nombres sueltos, ruidosos).
_PATRON_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
_PATRON_MD5 = re.compile(r"\b[a-fA-F0-9]{32}\b")
_PATRON_URL = re.compile(r"\bhttps?://[^\s\"'<>\\]+", re.IGNORECASE)
_PATRON_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


@dataclass
class IocDetectado:
    """Un indicador de compromiso extraído del lote de logs."""

    tipo: str  # "ip" | "url" | "sha256" | "md5"
    valor: str
    confianza: str  # "alta" | "media" | "baja"
    confianza_pct: int
    fuente: str  # regla Sigma que lo flageó, o "Extracción de log"
    # Veredicto de inteligencia (piso local + online), poblado por la capa de UI
    # tras el análisis. El motor determinista NO lo consulta (sigue offline/puro):
    # el enriquecimiento con intel es una capa aparte. "desconocido" hasta enriquecer.
    veredicto: str = "desconocido"


@dataclass
class TecnicaAttck:
    """Una técnica MITRE ATT&CK correlacionada con las reglas casadas."""

    tid: str
    nombre: str


@dataclass
class ResultadoAnalisis:
    """Resultado del análisis de un lote de logs (efímero, no se persiste)."""

    lineas_totales: int = 0
    lineas_analizadas: int = 0  # líneas JSON normalizadas con éxito
    coincidencias: int = 0  # nº total de reglas casadas
    iocs: list[IocDetectado] = field(default_factory=list)
    tecnicas: list[TecnicaAttck] = field(default_factory=list)
    reglas_casadas: list[str] = field(default_factory=list)
    error: str = ""


def _ip_valida(valor: str) -> bool:
    """Descarta falsos IPv4 (octetos > 255, versiones tipo 1.2.3.4.5…)."""
    try:
        ipaddress.IPv4Address(valor)
    except ValueError:
        return False
    return True


def _extraer_iocs(texto: str) -> list[tuple[str, str]]:
    """Extrae ``(tipo, valor)`` de los IoCs de alta precisión de una cadena.

    Orden de precisión: SHA-256 y MD5 (antes que IPs para no partir hashes), URL
    e IPv4 validada. Determinista; sin dominios/nombres sueltos (evita ruido).
    """
    encontrados: list[tuple[str, str]] = []
    for valor in _PATRON_SHA256.findall(texto):
        encontrados.append(("sha256", valor.lower()))
    for valor in _PATRON_URL.findall(texto):
        encontrados.append(("url", valor.rstrip(".,);")))
    # MD5: 32 hex que NO formen parte de un SHA-256 ya capturado.
    sha_captadas = {v for t, v in encontrados if t == "sha256"}
    for valor in _PATRON_MD5.findall(texto):
        if not any(valor.lower() in s for s in sha_captadas):
            encontrados.append(("md5", valor.lower()))
    for valor in _PATRON_IPV4.findall(texto):
        if _ip_valida(valor):
            encontrados.append(("ip", valor))
    return encontrados


def _tecnicas_de(ids_csv: str) -> list[str]:
    """Parte el campo ``mitre_attack`` (CSV de IDs) en IDs normalizados en mayúscula."""
    return [t.strip().upper() for t in ids_csv.split(",") if t.strip()]


def analizar_logs(
    session: Session, texto: str, *, motor: MotorSigma | None = None
) -> ResultadoAnalisis:
    """Analiza un lote de logs: detección Sigma + IoCs + correlación ATT&CK.

    ``motor`` se inyecta en pruebas; por defecto se carga de las reglas Sigma
    habilitadas. No persiste nada. La confianza de cada IoC es la de la regla que
    lo respalda (o ``baja`` si solo se extrajo del texto).
    """
    resultado = ResultadoAnalisis()
    lineas = [ln for ln in texto.splitlines() if ln.strip()]
    resultado.lineas_totales = len(lineas)
    if not lineas:
        resultado.error = "Pega o sube al menos una línea de log para analizar."
        return resultado

    motor = motor if motor is not None else cargar_motor(session)
    reglas = {
        r.id: r
        for r in session.exec(
            select(ReglaDeteccion).where(
                col(ReglaDeteccion.type) == "sigma",
                col(ReglaDeteccion.enabled).is_(True),
            )
        ).all()
    }

    # Acumuladores: mejor IoC por (tipo, valor) y técnicas únicas.
    mejores: dict[tuple[str, str], IocDetectado] = {}
    tecnicas_ids: set[str] = set()
    reglas_vistas: set[str] = set()

    for linea in lineas:
        coincidencias: list[Coincidencia] = []
        try:
            evento = json.loads(linea)
        except json.JSONDecodeError:
            evento = None
        if isinstance(evento, dict):
            resultado.lineas_analizadas += 1
            coincidencias = motor.evaluar(evento)

        # Mejor detección que respalda esta línea (severidad más alta).
        confianza, pct = _CONFIANZA_EXTRAIDO
        fuente = _FUENTE_EXTRAIDO
        for c in coincidencias:
            resultado.coincidencias += 1
            regla = reglas.get(c.rule_id)
            nombre = regla.name if regla is not None else f"regla {c.rule_id}"
            reglas_vistas.add(nombre)
            if regla is not None:
                tecnicas_ids.update(_tecnicas_de(regla.mitre_attack))
            nivel, npct = _CONFIANZA_POR_SEVERIDAD.get(c.severity, _CONFIANZA_EXTRAIDO)
            if npct > pct:
                confianza, pct, fuente = nivel, npct, nombre

        for tipo, valor in _extraer_iocs(linea):
            clave = (tipo, valor)
            candidato = IocDetectado(tipo, valor, confianza, pct, fuente)
            previo = mejores.get(clave)
            if previo is None or candidato.confianza_pct > previo.confianza_pct:
                mejores[clave] = candidato

    resultado.iocs = sorted(
        mejores.values(), key=lambda i: (-i.confianza_pct, i.tipo, i.valor)
    )
    # Técnicas MITRE: de las reglas Sigma casadas MÁS las correlacionadas por firma
    # de ataque web (SQLi, Traversal, RCE, web shell…), que llenan la caja aunque
    # ninguna regla Sigma haya casado sobre el lote. Ambas fuentes son deterministas.
    tecnicas: dict[str, str] = {
        tid: _ATTACK_NOMBRES.get(tid, "Técnica ATT&CK") for tid in tecnicas_ids
    }
    for tid, nombre in tecnicas_ataque_web(texto):
        tecnicas.setdefault(tid, nombre)
    resultado.tecnicas = [
        TecnicaAttck(tid, nombre) for tid, nombre in sorted(tecnicas.items())
    ]
    resultado.reglas_casadas = sorted(reglas_vistas)
    return resultado
