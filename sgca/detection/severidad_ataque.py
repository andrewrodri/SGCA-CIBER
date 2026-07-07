"""Clasificador determinista de severidad por firma de ataque web (sin IA).

Aplica una matriz ESTRICTA basada en dos señales objetivas de los logs: la firma
del ataque (SQLi, XSS, Path Traversal, acceso a ficheros sensibles, web shell,
RCE/inyección de comandos, fuerza bruta, escáneres) y el **código HTTP** de la
petición. Un mismo payload es MEDIUM si el servidor lo rechazó (403/500) y HIGH o
CRITICAL si obtuvo 200 (éxito: el payload fue procesado). Así no se subestima un
ataque que tuvo éxito ni se sobrestima un intento fallido.

Complementa el triaje ZAK (``agent.triaje.clasificar``, que puntúa por IoCs): la
severidad base final es la MÁS severa de ambas señales. 100% offline, sin IA y
testeable con logs de ejemplo (PROHIBIDO IA en detección).
"""

from __future__ import annotations

import re
from urllib.parse import unquote

# Orden de severidad para tomar la más severa (cadena vacía = sin señal).
_ORDEN: dict[str, int] = {"": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# --------------------------------------------------------------------------- #
# Firmas de ataque (case-insensitive). Cada patrón identifica una categoría.
# --------------------------------------------------------------------------- #
# RCE / inyección de comandos del SO (matriz: CRITICAL).
_RCE = re.compile(
    r"(?:\bcmd=|\bexec=|;\s*(?:ls|id|whoami|cat|pwd|uname)\b"
    r"|\|\s*(?:ls|id|whoami|cat)\b|\bwhoami\b|/bin/(?:ba)?sh\b|\bnc\s+-e\b"
    r"|\$\((?:ls|id|whoami|cat)|\bwget\s+https?://|\bcurl\s+https?://"
    r"|\bsystem\(|\bpassthru\(|\bshell_exec\()",
    re.IGNORECASE,
)
# Web shell subido/accedido (matriz: CRITICAL).
_WEBSHELL = re.compile(
    r"\b(?:c99|r57|b374k|wso|weevely|shell|backdoor|cmd|webshell)"
    r"\.(?:php|php[3457]|jsp|jspx|aspx?|phtml)\b",
    re.IGNORECASE,
)
# Acceso a ficheros sensibles de configuración/sistema (matriz: HIGH si éxito).
_SENSIBLE = re.compile(
    r"(?:/etc/passwd|/etc/shadow|\bwp-config\.php|\bweb\.config"
    r"|(?:^|[/\\.])\.env\b|/proc/self/environ|\.ssh/id_rsa|\.aws/credentials)",
    re.IGNORECASE,
)
# Inyección SQL (matriz: HIGH si 200, MEDIUM si fallo).
_SQLI = re.compile(
    r"(?:union\s+(?:all\s+)?select|\bor\s+1\s*=\s*1\b|'\s*or\s*'"
    r"|;\s*drop\s+table|information_schema|\bsleep\(\s*\d|\bbenchmark\(\s*\d"
    r"|xp_cmdshell|\bwaitfor\s+delay\b|%27\s*or)",
    re.IGNORECASE,
)
# sqlmap es un escáner, pero de SQLi: se trata como intento de SQLi, no como low.
_SQLMAP = re.compile(r"\bsqlmap\b", re.IGNORECASE)
# Path Traversal (matriz: HIGH si 200, MEDIUM si fallo).
_TRAVERSAL = re.compile(
    r"(?:\.\./|\.\.\\|%2e%2e[/%5c]|\.\.%2f|\.\.%5c|%252e%252e)",
    re.IGNORECASE,
)
# Cross-Site Scripting (matriz: MEDIUM).
_XSS = re.compile(
    r"(?:<script|%3cscript|javascript:|onerror\s*=|onload\s*=|<img[^>]+onerror"
    r"|<svg[^>]+onload|document\.cookie)",
    re.IGNORECASE,
)
# Escáneres genéricos automatizados (matriz: LOW).
_SCANNER = re.compile(
    r"\b(?:nmap|nikto|masscan|dirbuster|gobuster|feroxbuster|zgrab|wpscan"
    r"|acunetix|nessus|openvas|nuclei)\b",
    re.IGNORECASE,
)

# Autenticación y fallo de autenticación (para fuerza bruta).
_AUTH = re.compile(
    r"(?:/wp-login|/login|/signin|/sign-in|\bauthenticat|\blogin\b|\bpassword=)",
    re.IGNORECASE,
)
_AUTH_FALLO = re.compile(
    r"(?:failed|invalid|denied|incorrect|bad\s+password|authentication\s+failure)",
    re.IGNORECASE,
)


def _codigo_http(linea: str) -> str:
    """Extrae el código de estado HTTP de una línea de log (o "" si no hay).

    Reconoce el formato de log de acceso (``"GET /x HTTP/1.1" 200 1234``) y el de
    JSON (``"status":200``, ``"status_code":"403"``, ``status=500``), evitando
    confundir el código con el tamaño de la respuesta.
    """
    # Log de acceso: código justo tras el request line entre comillas.
    m = re.search(r'HTTP/\d(?:\.\d)?"?\s+(\d{3})\b', linea)
    if m:
        return m.group(1)
    # JSON o clave=valor: status / status_code seguido del número.
    m = re.search(r"status(?:_?code)?\D{0,4}(\d{3})\b", linea, re.IGNORECASE)
    if m:
        return m.group(1)
    return ""


# Técnica MITRE ATT&CK por categoría de ataque detectada (para llenar la caja de
# correlación cuando ninguna regla Sigma casa, p. ej. logs de ataque web). Los IDs
# son los estándar de attack.mitre.org; el nombre va en español.
_TECNICA_POR_CATEGORIA: dict[str, tuple[str, str]] = {
    "sqli": ("T1190", "Explotación de aplicación pública (SQLi)"),
    "traversal": ("T1083", "Descubrimiento de ficheros y directorios (Path Traversal)"),
    "sensible": ("T1552", "Credenciales no aseguradas en ficheros"),
    "rce": ("T1059", "Intérprete de comandos y scripts (RCE/inyección)"),
    "webshell": ("T1505.003", "Componente de software de servidor: Web Shell"),
    "xss": ("T1059.007", "Intérprete de comandos: JavaScript (XSS)"),
    "scanner": ("T1595", "Escaneo activo"),
    "bruteforce": ("T1110", "Fuerza bruta"),
}


def _desofuscar(linea: str) -> str:
    """Añade la forma URL-decodificada de la línea para no perder payloads cifrados.

    Los atacantes codifican los payloads (``%20``=espacio, ``%27``=comilla,
    ``%2e%2e``=``..``); como un WAF, normalizamos antes de casar las firmas. Se
    decodifica DOS veces para cazar la doble codificación (``%252e`` -> ``%2e`` ->
    ``.``) y se conserva también la línea cruda (por si la codificación despista).
    """
    try:
        decodificada = unquote(unquote(linea))
    except Exception:
        decodificada = linea
    return f"{linea}\n{decodificada}"


def _categorias_linea(linea: str) -> set[str]:
    """Categorías de ataque cuyas firmas casan en una línea (sin código HTTP)."""
    objetivo = _desofuscar(linea)
    cats: set[str] = set()
    if _WEBSHELL.search(objetivo):
        cats.add("webshell")
    if _RCE.search(objetivo):
        cats.add("rce")
    if _SENSIBLE.search(objetivo):
        cats.add("sensible")
    if _SQLI.search(objetivo) or _SQLMAP.search(objetivo):
        cats.add("sqli")
    if _TRAVERSAL.search(objetivo):
        cats.add("traversal")
    if _XSS.search(objetivo):
        cats.add("xss")
    if _SCANNER.search(objetivo):
        cats.add("scanner")
    return cats


def _severidad_de(cats: set[str], exito: bool) -> str:
    """Severidad de una línea a partir de sus categorías y si el ataque tuvo éxito.

    El éxito (HTTP 200/201) eleva SQLi/Traversal a HIGH y RCE/web shell a CRITICAL;
    sin evidencia de éxito o con rechazo (403/500) quedan un peldaño por debajo.
    """
    if not cats:
        return ""
    if cats & {"webshell", "rce"}:
        return "critical" if exito else "high"
    if cats & {"sensible", "sqli", "traversal"}:
        return "high" if exito else "medium"
    if "xss" in cats:
        return "medium"
    if "scanner" in cats:
        return "low"
    return ""


def mas_severa(*severidades: str) -> str:
    """Devuelve la severidad más alta del conjunto (según ``_ORDEN``)."""
    return max(severidades, key=lambda s: _ORDEN.get(s, 0), default="")


def _analizar(texto: str) -> tuple[str, set[str]]:
    """Recorre el lote una vez: devuelve la severidad global y las categorías vistas.

    Fuente única para severidad y técnicas MITRE (no se recorre dos veces). Incluye
    la heurística de fuerza bruta: varios fallos de autenticación => MEDIUM; un
    acceso con éxito TRAS esos fallos => HIGH (fuerza bruta exitosa).
    """
    severidad = ""
    categorias: set[str] = set()
    fallos_auth = 0
    fuerza_bruta_ok = False
    for linea in texto.splitlines():
        cats = _categorias_linea(linea)
        categorias |= cats
        exito = _codigo_http(linea) in {"200", "201"}
        severidad = mas_severa(severidad, _severidad_de(cats, exito))
        if _AUTH.search(linea):
            codigo = _codigo_http(linea)
            es_fallo = codigo in {"401", "403"} or bool(_AUTH_FALLO.search(linea))
            if codigo in {"200", "302"} and not es_fallo:
                if fallos_auth >= 3:
                    fuerza_bruta_ok = True
            elif es_fallo:
                fallos_auth += 1
    if fuerza_bruta_ok:
        severidad = mas_severa(severidad, "high")
        categorias.add("bruteforce")
    elif fallos_auth >= 3:
        severidad = mas_severa(severidad, "medium")
        categorias.add("bruteforce")
    return severidad, categorias


def clasificar_ataque_web(texto: str) -> str:
    """Severidad del lote por firma de ataque + código HTTP ("" si no hay señal)."""
    return _analizar(texto)[0]


def tecnicas_ataque_web(texto: str) -> list[tuple[str, str]]:
    """Técnicas MITRE ATT&CK correlacionadas por firma de ataque (id, nombre).

    Complementa la correlación por reglas Sigma: llena la caja MITRE cuando el
    ataque (SQLi, Path Traversal, RCE, web shell, XSS, escaneo, fuerza bruta) se
    reconoce por su firma en el texto aunque ninguna regla Sigma haya casado.
    Determinista, sin IA. Ordenadas por ID y sin duplicados.
    """
    _, categorias = _analizar(texto)
    tecnicas: dict[str, str] = {}
    for categoria in categorias:
        par = _TECNICA_POR_CATEGORIA.get(categoria)
        if par is not None:
            tecnicas[par[0]] = par[1]
    return sorted(tecnicas.items())
