"""Troceado semántico del corpus RAG.

Convierte el texto limpio de un documento en fragmentos consultables
que respetan el presupuesto de contexto. El flujo tiene tres pasos:

1. **Estructura.** Divide por cláusulas ISO (``^N.N.N ``). Los documentos sin
   numeración (MITRE, OWASP, CCN-CERT sin numerar) se tratan como un bloque
   continuo y se trocean solo por tamaño + oraciones.
2. **Oraciones.** Segmenta cada sección con spaCy (``es_core_news_sm``) y filtra
   las oraciones sin señal (adaptación en español de ``is_relevant_sentence``
   de *sovereign-rag*, BSD-3, ver NOTICE).
3. **Agrupado.** Junta oraciones en fragmentos con un límite en **tokens** (no
   caracteres) y un **solape fraccional**, deduplicando sin perder el orden.

Diferencias obligatorias frente a *sovereign-rag*:
- Límite en tokens (``SGCA_CHUNK_TOKENS=400``), no los 1800 caracteres de aquel.
- Solape como fracción (``SGCA_CHUNK_OVERLAP=0.12``), no 2 oraciones fijas.
- Sin estado global (el modelo vive en la instancia ``Troceador``).
- Sin ``except: return []``: los errores se registran y se re-lanzan.
- Sin ``colorama`` ni ``print``: solo ``logging``.
"""

from __future__ import annotations

import logging
import math
import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass

import spacy
from spacy.language import Language
from spacy.tokens import Span

from sgca.core.config import config

log = logging.getLogger(__name__)

MODELO_ES = "es_core_news_sm"

# Encabezado de cláusula ISO: la línea empieza por un número jerárquico ("4",
# "4.2", "8.1.3") seguido de espacio. El grupo captura solo el número (la sección).
_RE_CLAUSULA = re.compile(r"^(\d+(?:\.\d+)*)\s+\S")

# Etiqueta de sección para el contenido previo a la primera cláusula y para los
# documentos sin numeración.
SECCION_PREAMBULO = "preámbulo"
SECCION_CONTINUA = "documento"

# Filtro de oraciones (PASO 2).
LONGITUD_MINIMA = 12  # caracteres; descarta números de página y fragmentos sueltos
MIN_TOKENS_ALFA = 2  # al menos dos palabras reales
MIN_NOMINALES = 2  # títulos sin verbo se conservan si tienen ≥2 sustantivos/propios

# Aproximación de tokens (PASO 3): el cliente `ollama` (0.6.2) NO expone un
# tokenizador local, así que no podemos contar tokens reales del modelo sin una
# llamada de red por fragmento (inviable durante el troceado). Aproximamos:
# en español un token de subpalabra equivale a ~1.4 tokens por palabra. Si una
# versión futura del cliente expusiera un tokenizador, se usaría en su lugar.
FACTOR_TOKENS_ES = 1.4


def _detectar_tokenizador_ollama() -> Callable[[str], int] | None:
    """Devuelve un contador de tokens del cliente Ollama si lo expusiera.

    Hoy (ollama 0.6.2) no existe tal función; se deja el punto de extensión para
    no tener que tocar el resto del módulo cuando aparezca.
    """
    try:
        import ollama
    except ImportError:
        return None
    fn = getattr(ollama, "tokenize", None)
    return fn if callable(fn) else None


_TOKENIZADOR_OLLAMA = _detectar_tokenizador_ollama()


def contar_tokens(texto: str) -> int:
    """Cuenta los tokens de ``texto`` (tokenizador real si existe; si no, aprox.).

    Aproximación documentada: ``palabras × FACTOR_TOKENS_ES`` redondeado al alza.
    """
    if _TOKENIZADOR_OLLAMA is not None:
        return _TOKENIZADOR_OLLAMA(texto)
    palabras = len(texto.split())
    return math.ceil(palabras * FACTOR_TOKENS_ES)


def es_relevante(sent: Span) -> bool:
    """¿La oración aporta señal suficiente para indexarse? (adaptación al español).

    Mantiene el criterio de *sovereign-rag* pero ajustado a texto normativo en
    español: una oración con verbo (``VERB``) o auxiliar (``AUX``, p. ej. "debe",
    "es") es prosa real; las líneas sin verbo se conservan solo si son frases
    técnicas con varios sustantivos (títulos de cláusula como "Gestión de
    incidentes"), descartando números de página y fragmentos sueltos.
    """
    texto = sent.text.strip()
    if len(texto) < LONGITUD_MINIMA:
        return False

    tokens_alfa = [t for t in sent if t.is_alpha]
    if len(tokens_alfa) < MIN_TOKENS_ALFA:
        return False

    if any(t.pos_ in ("VERB", "AUX") for t in sent):
        return True

    nominales = sum(1 for t in sent if t.pos_ in ("NOUN", "PROPN"))
    return nominales >= MIN_NOMINALES


def dividir_secciones(texto: str) -> list[tuple[str, str]]:
    """Divide el texto en secciones ``(seccion, contenido)`` por cláusulas ISO.

    Si el documento no tiene encabezados numerados, devuelve una sola sección
    continua etiquetada ``SECCION_CONTINUA``.
    """
    secciones: list[tuple[str, str]] = []
    seccion_actual: str | None = None
    lineas_actuales: list[str] = []

    def _cerrar(seccion: str | None, lineas: list[str]) -> None:
        contenido = "\n".join(lineas).strip()
        if contenido:
            secciones.append((seccion or SECCION_PREAMBULO, contenido))

    for linea in texto.splitlines():
        coincidencia = _RE_CLAUSULA.match(linea)
        if coincidencia:
            _cerrar(seccion_actual, lineas_actuales)
            seccion_actual = coincidencia.group(1)
            lineas_actuales = [linea]
        else:
            lineas_actuales.append(linea)
    _cerrar(seccion_actual, lineas_actuales)

    # Sin ninguna cláusula numerada: bloque continuo con etiqueta genérica.
    if len(secciones) == 1 and secciones[0][0] == SECCION_PREAMBULO:
        secciones = [(SECCION_CONTINUA, secciones[0][1])]
    return secciones


@dataclass(frozen=True)
class Fragmento:
    """Fragmento consultable con los metadatos mínimos para citar y filtrar."""

    doc_id: str
    seccion: str
    indice_fragmento: int
    texto: str


def cargar_modelo_es() -> Language:
    """Carga ``es_core_news_sm``; si falta, registra y re-lanza (no lo traga)."""
    try:
        # Solo necesitamos segmentación de oraciones y POS; sin NER ni parser
        # completo el troceado es mucho más rápido.
        return spacy.load(MODELO_ES, disable=["ner", "lemmatizer"])
    except OSError:
        log.exception(
            "No se pudo cargar el modelo spaCy %r. Instálalo con "
            "'python -m spacy download %s'.",
            MODELO_ES,
            MODELO_ES,
        )
        raise


class Troceador:
    """Trocea documentos en fragmentos respetando el presupuesto de tokens.

    El modelo spaCy se inyecta o se carga una vez por instancia: no hay estado
    global mutable. ``contador`` permite sustituir el conteo de tokens en pruebas.
    """

    def __init__(
        self,
        nlp: Language | None = None,
        *,
        max_tokens: int = config.chunk_tokens,
        overlap: float = config.chunk_overlap,
        contador: Callable[[str], int] = contar_tokens,
    ) -> None:
        if max_tokens <= 0:
            raise ValueError("max_tokens debe ser positivo")
        if not 0.0 <= overlap < 1.0:
            raise ValueError("overlap debe estar en [0, 1)")
        self._nlp = nlp if nlp is not None else cargar_modelo_es()
        self._max_tokens = max_tokens
        self._overlap = overlap
        self._contar = contador

    def _oraciones_relevantes(self, contenido: str) -> list[str]:
        """Segmenta una sección y conserva solo las oraciones con señal."""
        doc = self._nlp(contenido)
        return [s.text.strip() for s in doc.sents if es_relevante(s)]

    def _cola_solape(self, oraciones: Sequence[str]) -> tuple[list[str], int]:
        """Últimas oraciones cuyo total ≈ ``overlap × max_tokens`` (semilla del
        siguiente fragmento). Se conservan oraciones completas: nunca se parte
        una a la mitad."""
        objetivo = self._max_tokens * self._overlap
        seleccion: list[str] = []
        suma = 0
        for oracion in reversed(oraciones):
            tokens = self._contar(oracion)
            if seleccion and suma + tokens > objetivo:
                break
            seleccion.insert(0, oracion)
            suma += tokens
        return seleccion, suma

    def _agrupar(self, oraciones: Iterable[str]) -> list[str]:
        """Agrupa oraciones en fragmentos por presupuesto de tokens, con solape."""
        chunks: list[str] = []
        actual: list[str] = []
        tokens_actual = 0

        for oracion in oraciones:
            tokens = self._contar(oracion)
            if actual and tokens_actual + tokens > self._max_tokens:
                chunks.append(" ".join(actual))
                actual, tokens_actual = self._cola_solape(actual)
                # El solape no puede dejar al nuevo fragmento sin espacio para la
                # oración entrante: si lo hace, se descartan oraciones de solape
                # (completas) por el frente hasta que quepa. Así ningún fragmento
                # supera el presupuesto ni se parte una oración.
                while actual and tokens_actual + tokens > self._max_tokens:
                    tokens_actual -= self._contar(actual.pop(0))
            actual.append(oracion)
            tokens_actual += tokens
            if tokens > self._max_tokens:
                # Oración única mayor que el presupuesto: se mantiene entera
                # (nunca se corta) aunque exceda. Es rarísimo en texto normativo.
                log.warning(
                    "Oración de %d tokens supera el presupuesto de %d; "
                    "se conserva entera",
                    tokens,
                    self._max_tokens,
                )

        if actual:
            chunks.append(" ".join(actual))
        return _deduplicar(chunks)

    def trocear(self, texto: str, doc_id: str) -> list[Fragmento]:
        """Trocea ``texto`` en ``Fragmento`` numerados a lo largo del documento."""
        fragmentos: list[Fragmento] = []
        indice = 0
        for seccion, contenido in dividir_secciones(texto):
            oraciones = self._oraciones_relevantes(contenido)
            for chunk in self._agrupar(oraciones):
                fragmentos.append(Fragmento(doc_id, seccion, indice, chunk))
                indice += 1
        log.info("trocear %s: %d fragmento(s)", doc_id, len(fragmentos))
        return fragmentos


def _deduplicar(chunks: Sequence[str]) -> list[str]:
    """Elimina fragmentos duplicados preservando el orden de aparición."""
    vistos: set[str] = set()
    unicos: list[str] = []
    for chunk in chunks:
        if chunk not in vistos:
            vistos.add(chunk)
            unicos.append(chunk)
    return unicos
