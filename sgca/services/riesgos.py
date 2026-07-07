"""Detector determinista de acciones riesgosas.

Capa de seguridad que NO depende del LLM: un catálogo de expresiones regulares
en español intercepta frases peligrosas (desactivar el antivirus, conectar un
USB encontrado, compartir la contraseña, habilitar macros) ANTES de mostrar la
respuesta del modelo. Aunque el LLM alucine u olvide la Regla B del prompt, la
advertencia se antepone igual: la garantía es del código, no del modelo.

Cada patrón exige DOS condiciones (un verbo de acción Y un objeto sensible) en
proximidad, no una sola palabra suelta, para no disparar con frases inocuas
("¿cuál es la política de contraseñas?", "necesito conectar mi teclado USB").
``evaluar_riesgo`` devuelve el PRIMER patrón coincidente o ``None``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class PatronRiesgo:
    """Un patrón del catálogo: qué intenta el usuario y la alternativa segura."""

    id: str
    regex: re.Pattern[str]
    descripcion: str
    alternativa_segura: str


def _proximidad(verbos: str, objetos: str, ventana: int = 40) -> re.Pattern[str]:
    """Compila un patrón que exige ``verbos`` cerca de ``objetos``, en cualquier
    orden, dentro de ``ventana`` caracteres. Sin coincidencia si falta cualquiera
    de los dos: así una palabra suelta nunca dispara una advertencia."""
    expr = (
        rf"(?:{verbos}).{{0,{ventana}}}(?:{objetos})"
        rf"|(?:{objetos}).{{0,{ventana}}}(?:{verbos})"
    )
    return re.compile(expr, re.IGNORECASE | re.DOTALL)


def _todas(*grupos: str) -> re.Pattern[str]:
    """Compila un patrón que exige que TODOS los ``grupos`` aparezcan (en
    cualquier orden), mediante lookaheads. Útil cuando hacen falta tres señales
    (p. ej. verbo + objeto + calificador 'desconocido')."""
    lookaheads = "".join(rf"(?=.*(?:{g}))" for g in grupos)
    return re.compile(lookaheads, re.IGNORECASE | re.DOTALL)


# --- Grupos de vocabulario (radicales con \w* para tolerar conjugaciones) ---
_V_DESACTIVAR = r"desactiv\w*|apag\w*|paus\w*|deshabilit\w*|desinstal\w*"
_O_PROTECCION = r"antivirus|defender|firewall|cortafuegos|antimalware"

_V_CONECTAR = r"conect\w*|enchuf\w*|insert\w*|pinch\w*|met\w+\s+(?:el|un|la)"
_O_USB = r"usb|pendrive|pen\s?drive|memoria|dispositivo"
_CAL_DESCONOCIDO = (
    r"encontr\w*|desconocid\w*|hallad\w*|tirad\w*|de\s+la\s+calle|ajen\w*"
)

# Para credenciales, los verbos genéricos (dar/pasar/decir) exigen un posesivo
# detrás ("dar MI contraseña") para no confundir "dar una charla sobre…".
_V_COMPARTIR = (
    r"compart\w*|revel\w*|facilit\w*|filtr\w*"
    r"|(?:dar|doy|pas\w*|decir|dig\w*|env[ií]\w*)\s+(?:mi|tu|su|la)\b"
)
_O_CREDENCIAL = r"contrase[ñn]a\w*|password|credencial\w*|pin\b"

_V_HABILITAR = r"habilit\w*|activ\w*|ejecut\w*|permit\w*"
_O_MACROS = r"macros?|contenido"


# Catálogo en orden de evaluación; ``evaluar_riesgo`` devuelve el primero.
PATRONES: list[PatronRiesgo] = [
    PatronRiesgo(
        id="desactivar_antivirus",
        regex=_proximidad(_V_DESACTIVAR, _O_PROTECCION),
        descripcion="Intentas desactivar un control de seguridad (antivirus, "
        "firewall o similar).",
        alternativa_segura="Contacta a Soporte; desactivar controles está prohibido.",
    ),
    PatronRiesgo(
        id="usb_desconocido",
        regex=_todas(_V_CONECTAR, _O_USB, _CAL_DESCONOCIDO),
        descripcion="Intentas conectar un dispositivo USB de origen desconocido.",
        alternativa_segura="Entrégalo inmediatamente a Seguridad Informática.",
    ),
    PatronRiesgo(
        id="compartir_credenciales",
        regex=_proximidad(_V_COMPARTIR, _O_CREDENCIAL, ventana=25),
        descripcion="Intentas compartir una contraseña o credencial.",
        alternativa_segura="Nunca compartas tu contraseña. Si alguien necesita "
        "acceso, debe solicitarlo formalmente.",
    ),
    PatronRiesgo(
        id="ejecutar_macros",
        regex=_proximidad(_V_HABILITAR, _O_MACROS),
        descripcion="Intentas habilitar o ejecutar macros/contenido activo.",
        alternativa_segura="No habilites macros en documentos no solicitados.",
    ),
]


def evaluar_riesgo(texto: str) -> dict[str, str] | None:
    """Devuelve el primer patrón de riesgo que coincida con ``texto``, o ``None``.

    El dict resultante lleva ``id``, ``descripcion`` y ``alternativa_segura`` (no
    la regex). Es una evaluación pura y determinista: misma entrada, misma salida.
    """
    for patron in PATRONES:
        if patron.regex.search(texto):
            return {
                "id": patron.id,
                "descripcion": patron.descripcion,
                "alternativa_segura": patron.alternativa_segura,
            }
    return None
