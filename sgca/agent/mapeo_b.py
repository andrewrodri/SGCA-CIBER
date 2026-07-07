"""Mapeo DETERMINISTA de un paso sugerido a una acción del catálogo Opción B.

El agente crea cada MITIGATION_STEP 'suggested' mapeado —cuando procede— a una
acción REVERSIBLE del catálogo cerrado vía ``command_suggested`` (Exclusión #1:
"mapeadas a una acción del catálogo Opción B vía command_suggested"). Ese mapeo
es DETERMINISTA y NUNCA lo elige el LLM:

1. Se extraen los IoCs de ALTA PRECISIÓN del propio texto del paso (la IP, la
   ruta/archivo, el usuario, el host o el proceso que el plan citó de la
   evidencia — el prompt del generador obliga a que cada paso mencione el
   indicador concreto del log).
2. Se casa el VERBO de respuesta del paso ("bloquear", "aislar", "deshabilitar",
   "poner en cuarentena"…) con la acción del catálogo cuyo parámetro EXISTE en el
   paso.

Así la acción sugerida siempre corresponde a un indicador real del análisis y
jamás se ofrece una acción sin relación con la alerta. Si no hay una
coincidencia clara (verbo de respuesta + IoC del tipo correcto), NO se asigna
nada: ``command_suggested`` queda ``None`` y el analista la asigna a mano.
Precisión sobre recall: mejor sin sugerencia que una genérica o inventada.

El humano SIGUE en el lazo: puede reasignar la acción o el valor antes de
aprobar, y solo el SISTEMA ejecuta un paso ya aprobado (nunca el LLM).
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass

from sgca.services.acciones_b import referencia

# --------------------------------------------------------------------------- #
# Extractores de parámetros (alta precisión, deterministas).
# --------------------------------------------------------------------------- #
_RE_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# Rutas: Windows (C:\...) o Unix (≥2 segmentos) para no confundir "/etc" suelto.
_RE_RUTA = re.compile(r"[A-Za-z]:\\[^\s\"'<>|,;]+|(?:/[\w.\-]+){2,}/?")
# Fichero con extensión conocida (malware.exe, factura.docx, script.ps1…).
_RE_FICHERO = re.compile(
    r"\b[\w.\-]+\.(?:exe|dll|scr|bat|cmd|ps1|sh|bin|py|js|vbs|jar|zip|rar|"
    r"docx?|xlsx?|pptx?|pdf|rtf|hta|lnk)\b",
    re.IGNORECASE,
)
# Proceso/binario ejecutable (para cortar su egreso).
_RE_PROCESO = re.compile(
    r"\b[\w.\-]+\.(?:exe|dll|scr|bat|cmd|ps1|sh|bin|py|js|vbs|jar)\b", re.IGNORECASE
)
# Usuario/host anclados a una palabra clave: alta precisión (evita capturar
# adjetivos sueltos como "comprometido"). Se permite una CADENA de anclas
# ("cuenta usuario=jdoe") para saltar el sustantivo-rol y capturar el
# identificador real que sigue.
_SEP = r"[\s:=\"'()]{0,3}"
_ANCLA_USUARIO = r"(?:usuari[oa]s?|user(?:name)?|cuentas?|account|login)"
_ANCLA_HOST = (
    r"(?:hostname|host|equipos?|m[aá]quinas?|servidor(?:es)?|workstation|"
    r"estaci[oó]n|endpoint|pc)"
)
_RE_USUARIO = re.compile(
    rf"{_ANCLA_USUARIO}(?:{_SEP}{_ANCLA_USUARIO})*{_SEP}([A-Za-z][\w.\-\\@]{{1,63}})",
    re.IGNORECASE,
)
_RE_HOST = re.compile(
    rf"{_ANCLA_HOST}(?:{_SEP}{_ANCLA_HOST})*{_SEP}([A-Za-z][\w.\-]{{1,63}})",
    re.IGNORECASE,
)

# Palabras que NO son identificadores válidos: si el ancla captura una de estas,
# se descarta (era prosa, no un indicador). En minúscula y sin acentos comunes.
_RUIDO: frozenset[str] = frozenset(
    {
        "comprometido",
        "comprometida",
        "afectado",
        "afectada",
        "malicioso",
        "maliciosa",
        "sospechoso",
        "sospechosa",
        "atacante",
        "objetivo",
        "victima",
        "víctima",
        "local",
        "remoto",
        "remota",
        "origen",
        "destino",
        "involucrado",
        "involucrada",
        "de",
        "del",
        "la",
        "el",
        "los",
        "las",
        "en",
        "al",
        "un",
        "una",
        "y",
        "o",
        "a",
        "se",
        "su",
        "que",
        "con",
        "sin",
        "por",
        "afectados",
        "implicado",
        "implicada",
        # Sustantivos-rol: son el ancla, no el identificador (p. ej. "cuenta
        # usuario=jdoe" → salta "usuario" y captura "jdoe").
        "usuario",
        "usuaria",
        "usuarios",
        "usuarias",
        "user",
        "username",
        "cuenta",
        "cuentas",
        "account",
        "login",
        "host",
        "hostname",
        "equipo",
        "equipos",
        "maquina",
        "máquina",
        "servidor",
        "servidores",
        "workstation",
        "endpoint",
        "pc",
    }
)


def _extraer_ip(texto: str) -> str | None:
    """Primera IPv4 sintácticamente válida del texto (descarta octetos > 255)."""
    for valor in _RE_IPV4.findall(texto):
        try:
            ipaddress.IPv4Address(valor)
        except ValueError:
            continue
        return valor
    return None


def _extraer_ruta(texto: str) -> str | None:
    """Primera ruta absoluta o fichero con extensión conocida del texto."""
    ruta = _RE_RUTA.search(texto)
    if ruta is not None:
        return ruta.group(0).rstrip(".,);")
    fichero = _RE_FICHERO.search(texto)
    return fichero.group(0) if fichero is not None else None


def _extraer_proceso(texto: str) -> str | None:
    """Primer proceso/binario ejecutable del texto."""
    proceso = _RE_PROCESO.search(texto)
    return proceso.group(0) if proceso is not None else None


def _extraer_anclado(patron: re.Pattern[str], texto: str) -> str | None:
    """Extrae el identificador que sigue a una palabra clave; descarta ruido."""
    for coincidencia in patron.finditer(texto):
        valor = coincidencia.group(1).strip().rstrip(".,;:)")
        if valor and valor.lower() not in _RUIDO:
            return valor
    return None


def _extraer_usuario(texto: str) -> str | None:
    return _extraer_anclado(_RE_USUARIO, texto)


def _extraer_host(texto: str) -> str | None:
    return _extraer_anclado(_RE_HOST, texto)


# --------------------------------------------------------------------------- #
# Reglas de mapeo verbo → acción del catálogo. ORDEN = prioridad: gana la primera
# regla cuyo verbo casa Y cuyo parámetro se extrae del paso. Las acciones de
# usuario/host/archivo van antes que block_ip para que "bloquear la cuenta X" o
# "aislar el archivo Y" no se confundan con un bloqueo de IP.
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class _Regla:
    """Una regla de mapeo: verbo del paso → acción del catálogo Opción B."""

    verbos: re.Pattern[str]
    accion: str
    parametro: str
    extraer: Callable[[str], str | None]


_REGLAS: tuple[_Regla, ...] = (
    _Regla(
        verbos=re.compile(
            r"aisl|isolat|contener|contenci|desconect|cuarentena[^.]{0,20}"
            r"(?:equipo|host|m[aá]quina|endpoint)",
            re.IGNORECASE,
        ),
        accion="isolate_host",
        parametro="hostname",
        extraer=_extraer_host,
    ),
    _Regla(
        verbos=re.compile(
            r"deshabilit|desactiv|disable|suspend|revoca|"
            r"bloque[ao]?r?[^.]{0,20}(?:cuenta|usuari[oa]|acceso)",
            re.IGNORECASE,
        ),
        accion="disable_user",
        parametro="username",
        extraer=_extraer_usuario,
    ),
    _Regla(
        verbos=re.compile(
            r"sane|saniz|sanitiz|desarma|neutraliz[^.]{0,20}"
            r"(?:documento|adjunto|archivo|fichero)|\bcdr\b",
            re.IGNORECASE,
        ),
        accion="sanitize_document",
        parametro="path",
        extraer=_extraer_ruta,
    ),
    _Regla(
        verbos=re.compile(
            r"cuarentena|quarantine|aisl[^.]{0,20}(?:archivo|fichero)",
            re.IGNORECASE,
        ),
        accion="quarantine_file",
        parametro="path",
        extraer=_extraer_ruta,
    ),
    _Regla(
        verbos=re.compile(
            r"salient|egress|exfiltra|\bc2\b|command\W{0,4}(?:and|&)\W{0,4}control|"
            r"conexi[oó]n[^.]{0,20}(?:salida|saliente)|beacon",
            re.IGNORECASE,
        ),
        accion="block_outbound_connection",
        parametro="process",
        extraer=_extraer_proceso,
    ),
    _Regla(
        verbos=re.compile(
            r"bloque|block|deniega|denegar|banea|drop|descart[^.]{0,10}tr[aá]fico|"
            r"firewall",
            re.IGNORECASE,
        ),
        accion="block_ip",
        parametro="ip",
        extraer=_extraer_ip,
    ),
)


def sugerir_command_suggested(descripcion_paso: str) -> str | None:
    """Sugiere el ``command_suggested`` de un paso mapeándolo a una acción del catálogo.

    Devuelve la referencia JSON validada de la acción (vía ``referencia``, que
    rechaza cualquier acción fuera del catálogo) o ``None`` si el paso no casa con
    ninguna regla con su indicador presente. Determinista: mismo texto → misma
    salida; sin LLM.
    """
    for regla in _REGLAS:
        if regla.verbos.search(descripcion_paso) is None:
            continue
        valor = regla.extraer(descripcion_paso)
        if valor:
            return referencia(regla.accion, **{regla.parametro: valor})
    return None


if __name__ == "__main__":
    # ponytail: autocomprobación de las rutas de mapeo (una por acción + no-match).
    import json

    def _accion(cmd: str | None) -> str | None:
        return json.loads(cmd)["accion"] if cmd else None

    assert (
        _accion(sugerir_command_suggested("Bloquear la IP 203.0.113.7")) == "block_ip"
    )
    assert (
        _accion(sugerir_command_suggested("Deshabilitar el usuario jdoe"))
        == "disable_user"
    )
    assert (
        _accion(sugerir_command_suggested("Aislar el equipo WIN-SRV01 de la red"))
        == "isolate_host"
    )
    assert (
        _accion(sugerir_command_suggested("Poner en cuarentena el archivo mal.exe"))
        == "quarantine_file"
    )
    assert (
        _accion(
            sugerir_command_suggested("Sanear el documento adjunto /tmp/factura.docx")
        )
        == "sanitize_document"
    )
    assert (
        _accion(sugerir_command_suggested("Cortar la conexión saliente de svchost.exe"))
        == "block_outbound_connection"
    )
    # Sin IoC concreto → sin sugerencia (nada genérico).
    assert sugerir_command_suggested("Revisar los procedimientos de respuesta") is None
    assert sugerir_command_suggested("Notificar al responsable del sistema") is None
    print("mapeo Opción B OK")
