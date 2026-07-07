"""Lectores de documentos del corpus RAG.

Convierte PDF, DOCX y Markdown a texto plano consultable, descartando los
artefactos de formato que solo desperdiciarían presupuesto de contexto: encabezados/pies repetidos, índices con puntos de relleno, marcas
de clasificación CCN-CERT y paginación.

Adaptado de *sovereign-rag* (BSD-3, ver NOTICE), corrigiendo lo que aquel no
cumple y este contrato sí exige:

- **Licencia:** lectura de PDF con ``pypdf`` (fijado), NUNCA PyMuPDF (AGPL-3.0).
- **Errores:** jamás se traga la excepción devolviendo ``[]``. Se registra con
  ``logging`` (con traza) y se re-lanza, para que la ingesta sepa
  qué documento falló al calcular su checksum.
- **Sin estado global:** funciones puras; ninguna ``global``.
- **Sin ``colorama`` ni ``print``:** solo ``logging`` estándar.

``limpiar_texto`` opera sobre la lista de páginas porque la detección de
encabezados/pies necesita comparar líneas entre páginas. Para DOCX y Markdown
(sin paginación) el documento entra como una sola "página".
"""

from __future__ import annotations

import logging
import re
from collections import Counter
from collections.abc import Callable, Sequence
from pathlib import Path

from docx import Document
from pypdf import PdfReader

log = logging.getLogger(__name__)

# A partir de cuántas páginas tiene sentido buscar encabezados/pies repetidos.
# Por debajo, eliminar "líneas presentes en >50% de páginas" borraría contenido.
MIN_PAGINAS_DEDUP: int = 3
# Fracción de páginas en que debe aparecer una línea para tratarla como ruido.
UMBRAL_REPETICION: float = 0.5
# Por debajo de esta proporción de texto útil avisamos: posible PDF escaneado.
PROPORCION_SOSPECHA: float = 0.30

# Línea de índice: texto + puntos de relleno (juntos o espaciados) + nº de página.
#   "Introducción .......... 5"   o   "1.2 Gestión . . . . . 12"
_RE_TOC = re.compile(r"(\.\s*){3,}\d+\s*$")

# Ruido recurrente: marcas de clasificación CCN-CERT y paginación (es/en).
_RE_RUIDO = (
    re.compile(r"sin\s+clasificar", re.IGNORECASE),
    re.compile(r"centro\s+criptol[oó]gico\s+nacional", re.IGNORECASE),
    re.compile(r"p[áa]gina\s+\d+\s+de\s+\d+", re.IGNORECASE),
    re.compile(r"page\s+\d+\s+of\s+\d+", re.IGNORECASE),
)


def _lineas_repetidas(
    paginas: Sequence[str], umbral: float = UMBRAL_REPETICION
) -> set[str]:
    """Líneas que aparecen en más del ``umbral`` de las páginas (encabezados/pies).

    Cuenta cada línea una vez por página (un encabezado repetido dentro de una
    misma página no infla el conteo). Devuelve vacío si hay pocas páginas, para
    no confundir contenido con ruido en documentos cortos.
    """
    if len(paginas) < MIN_PAGINAS_DEDUP:
        return set()

    conteo: Counter[str] = Counter()
    for pagina in paginas:
        distintas = {ln.strip() for ln in pagina.splitlines() if ln.strip()}
        conteo.update(distintas)

    limite = len(paginas) * umbral
    return {linea for linea, veces in conteo.items() if veces > limite}


def _es_linea_toc(linea: str) -> bool:
    """¿La línea es una entrada de índice (puntos de relleno + número)?"""
    return _RE_TOC.search(linea) is not None


def _es_ruido_ccn(linea: str) -> bool:
    """¿La línea es ruido recurrente (clasificación CCN-CERT o paginación)?"""
    return any(patron.search(linea) for patron in _RE_RUIDO)


def _unir_guiones(texto: str) -> str:
    """Une palabras cortadas con guion al final de línea: ``seguri-\\ndad``."""
    return re.sub(r"(\w)-[ \t]*\n[ \t]*(\w)", r"\1\2", texto)


def _normalizar_espacios(texto: str) -> str:
    """Colapsa espacios y saltos de línea redundantes y recorta los bordes."""
    texto = re.sub(r"[ \t]{2,}", " ", texto)
    texto = re.sub(r"[ \t]*\n[ \t]*", "\n", texto)
    texto = re.sub(r"\n{2,}", "\n", texto)
    return texto.strip()


def _quitar_markdown(texto: str) -> str:
    """Reduce el marcado Markdown a prosa antes de limpiar (de *sovereign-rag*)."""
    # Bloques de código cercados: se descartan enteros.
    texto = re.sub(r"```.*?```", " ", texto, flags=re.DOTALL)
    # Código en línea: conserva el contenido, quita las comillas invertidas.
    texto = re.sub(r"`([^`]*)`", r"\1", texto)
    # Imágenes y enlaces: conserva el texto visible, descarta el destino.
    texto = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", texto)
    # Marcadores de título, cita y lista al inicio de línea.
    texto = re.sub(r"(?m)^\s{0,3}(#{1,6}|>|[-*+]|\d+\.)\s+", "", texto)
    # Marcadores de énfasis / negrita.
    texto = re.sub(r"[*_~]{1,3}", "", texto)
    return texto


def limpiar_texto(paginas: Sequence[str]) -> str:
    """Limpia el texto extraído página a página y lo devuelve unificado.

    Aplica, en orden: descarte de encabezados/pies repetidos en >50% de las
    páginas, descarte de líneas de índice y de ruido CCN-CERT/paginación, unión
    de palabras cortadas con guion y normalización de espacios.
    """
    repetidas = _lineas_repetidas(paginas)

    utiles: list[str] = []
    for pagina in paginas:
        for linea in pagina.splitlines():
            limpia = linea.strip()
            if not limpia:
                continue
            if limpia in repetidas or _es_linea_toc(limpia) or _es_ruido_ccn(limpia):
                continue
            utiles.append(limpia)

    texto = "\n".join(utiles)
    texto = _unir_guiones(texto)
    return _normalizar_espacios(texto)


def _procesar(ruta: Path, paginas: Sequence[str]) -> str:
    """Limpia las páginas y registra la proporción de texto útil/total.

    La proporción baja delata documentos problemáticos (p. ej. PDFs escaneados
    sin OCR) que la ingesta no debería trocear a ciegas.
    """
    total = sum(len(p) for p in paginas)
    limpio = limpiar_texto(paginas)
    proporcion = len(limpio) / total if total else 0.0
    log.info(
        "%s: %d pág(s), %d→%d caracteres, texto útil %.1f%%",
        ruta.name,
        len(paginas),
        total,
        len(limpio),
        proporcion * 100,
    )
    if total and proporcion < PROPORCION_SOSPECHA:
        log.warning(
            "%s: proporción de texto útil baja (%.1f%%); posible documento "
            "escaneado o con poco texto extraíble",
            ruta.name,
            proporcion * 100,
        )
    return limpio


def leer_pdf(ruta: Path) -> str:
    """Extrae y limpia el texto de un PDF con ``pypdf`` (NUNCA PyMuPDF/AGPL)."""
    try:
        lector = PdfReader(str(ruta))
        paginas = [(pagina.extract_text() or "") for pagina in lector.pages]
    except Exception:
        log.exception("leer_pdf: fallo al leer %s", ruta)
        raise
    return _procesar(ruta, paginas)


def leer_docx(ruta: Path) -> str:
    """Extrae y limpia el texto de un DOCX (párrafos; DOCX no tiene paginación).

    ponytail: solo párrafos; las tablas se ignoran. Si los manuales internos
    traen tablas relevantes, añadir su extracción aquí.
    """
    try:
        documento = Document(str(ruta))
        cuerpo = "\n".join(parrafo.text for parrafo in documento.paragraphs)
    except Exception:
        log.exception("leer_docx: fallo al leer %s", ruta)
        raise
    return _procesar(ruta, [cuerpo])


def leer_markdown(ruta: Path) -> str:
    """Extrae y limpia el texto de un Markdown (descarta el marcado primero)."""
    try:
        crudo = ruta.read_text(encoding="utf-8")
    except Exception:
        log.exception("leer_markdown: fallo al leer %s", ruta)
        raise
    return _procesar(ruta, [_quitar_markdown(crudo)])


# Despachador por extensión. Único punto que asocia formato → lector.
_LECTORES: dict[str, Callable[[Path], str]] = {
    ".pdf": leer_pdf,
    ".docx": leer_docx,
    ".md": leer_markdown,
    ".markdown": leer_markdown,
}


def leer_documento(ruta: Path) -> str:
    """Lee cualquier documento soportado despachando por su extensión.

    Lanza ``ValueError`` si la extensión no tiene lector (no se traga el caso).
    """
    lector = _LECTORES.get(ruta.suffix.lower())
    if lector is None:
        raise ValueError(f"extensión de documento no soportada: {ruta.suffix!r}")
    return lector(ruta)


def _limpiar_legible(paginas: Sequence[str]) -> str:
    """Limpia el texto para LECTURA HUMANA conservando la estructura de párrafos.

    A diferencia de ``limpiar_texto`` (que aplana todo a una línea por frase para
    ahorrar contexto al RAG), aquí se descarta el mismo ruido —encabezados/pies
    repetidos, índices con puntos de relleno, marcas CCN-CERT y paginación— PERO
    se conservan los saltos de línea y de párrafo, para que el documento se lea
    como tal en el visor y no como un muro de texto denso.
    """
    repetidas = _lineas_repetidas(paginas)
    bloques: list[str] = []
    for pagina in paginas:
        lineas: list[str] = []
        for linea in pagina.splitlines():
            desnuda = linea.strip()
            if desnuda and (
                desnuda in repetidas or _es_linea_toc(desnuda) or _es_ruido_ccn(desnuda)
            ):
                continue  # línea de ruido: se descarta
            lineas.append(linea.rstrip())
        bloque = "\n".join(lineas).strip()
        if bloque:
            bloques.append(bloque)
    texto = _unir_guiones("\n\n".join(bloques))
    texto = re.sub(r"[ \t]{2,}", " ", texto)  # colapsa espacios sobrantes
    texto = re.sub(r"[ \t]+\n", "\n", texto)  # recorta el final de cada línea
    texto = re.sub(r"\n{3,}", "\n\n", texto)  # como mucho, un salto de párrafo
    return texto.strip()


def leer_para_visor(ruta: Path) -> str:
    """Lee un documento para el VISOR humano (no para el RAG).

    El visor de la Base de Conocimiento necesita texto legible, no el texto
    aplanado que se embebe. Por eso:

    - **Markdown** (lecciones capitalizadas y manuales ``.md``): se devuelve TAL
      CUAL, con su marcado, para renderizarlo con formato (títulos, listas…).
    - **PDF / DOCX**: se extrae y se limpia el ruido pero se conservan los
      párrafos (``_limpiar_legible``), no como el lector de ingesta.

    Lanza ``ValueError`` si la extensión no está soportada (no se traga el caso).
    """
    suffix = ruta.suffix.lower()
    if suffix in (".md", ".markdown"):
        return ruta.read_text(encoding="utf-8")
    if suffix == ".pdf":
        lector = PdfReader(str(ruta))
        paginas = [(pagina.extract_text() or "") for pagina in lector.pages]
    elif suffix == ".docx":
        documento = Document(str(ruta))
        paginas = ["\n".join(parrafo.text for parrafo in documento.paragraphs)]
    else:
        raise ValueError(f"extensión de documento no soportada: {ruta.suffix!r}")
    return _limpiar_legible(paginas)
