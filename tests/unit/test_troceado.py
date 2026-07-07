"""Pruebas del troceado semántico.

Las pruebas de presupuesto/solape usan un contador determinista (1 token por
palabra) e inyectan un nlp ficticio, para controlar los tamaños sin depender del
modelo. Las pruebas de relevancia y de sección corta usan el modelo real
``es_core_news_sm`` (presente en la imagen).
"""

from __future__ import annotations

import pytest

from sgca.rag.troceado import (
    SECCION_CONTINUA,
    Troceador,
    dividir_secciones,
    es_relevante,
)


def _troceador_determinista(max_tokens: int, overlap: float) -> Troceador:
    """Troceador con conteo = nº de palabras y nlp ficticio (no se usa aquí)."""
    return Troceador(
        nlp=object(),  # _agrupar no toca el modelo
        max_tokens=max_tokens,
        overlap=overlap,
        contador=lambda t: len(t.split()),
    )


@pytest.fixture(scope="module")
def troceador_real() -> Troceador:
    """Carga el modelo real una sola vez para todo el módulo."""
    return Troceador()


# --- Test 1: ningún fragmento excede SGCA_CHUNK_TOKENS ---


def test_ningun_fragmento_excede_presupuesto() -> None:
    tr = _troceador_determinista(max_tokens=10, overlap=0.12)
    oraciones = [f"oracion numero {i}." for i in range(30)]  # 3 tokens c/u
    chunks = tr._agrupar(oraciones)
    assert chunks
    assert all(len(c.split()) <= 10 for c in chunks)


# --- Test 2: ningún fragmento corta una oración a la mitad ---


def test_no_corta_oraciones() -> None:
    tr = _troceador_determinista(max_tokens=5, overlap=0.2)
    # Oraciones de una sola palabra-token, únicas y reconocibles.
    oraciones = [f"s{i}" for i in range(40)]
    validas = set(oraciones)
    chunks = tr._agrupar(oraciones)
    # Cada pieza de cada fragmento es una oración completa del origen.
    for chunk in chunks:
        assert all(pieza in validas for pieza in chunk.split())


# --- Test 3: el solape entre fragmentos consecutivos es ~12% ---


def test_solape_aproximado_12_por_ciento() -> None:
    tr = _troceador_determinista(max_tokens=50, overlap=0.12)
    oraciones = [f"s{i}" for i in range(200)]  # 1 token c/u
    chunks = [c.split() for c in tr._agrupar(oraciones)]
    assert len(chunks) >= 2

    def solape(a: list[str], b: list[str]) -> int:
        # Mayor sufijo de 'a' que es prefijo de 'b'.
        maximo = min(len(a), len(b))
        for k in range(maximo, 0, -1):
            if a[-k:] == b[:k]:
                return k
        return 0

    fracciones = [solape(chunks[i], chunks[i + 1]) / 50 for i in range(len(chunks) - 1)]
    media = sum(fracciones) / len(fracciones)
    assert 0.08 <= media <= 0.16, f"solape medio {media:.3f} fuera de ~12%"


# --- Test 4: sección corta -> un solo fragmento (estructurada y no estructurada) ---


def test_seccion_corta_no_estructurada_un_fragmento(troceador_real: Troceador) -> None:
    texto = (
        "La gestión de incidentes requiere un proceso definido. "
        "El proceso asigna roles claros a cada participante."
    )
    fragmentos = troceador_real.trocear(texto, doc_id="owasp-1")
    assert len(fragmentos) == 1
    assert fragmentos[0].seccion == SECCION_CONTINUA
    assert fragmentos[0].indice_fragmento == 0


def test_seccion_corta_iso_un_fragmento(troceador_real: Troceador) -> None:
    texto = (
        "4.2 Gestión de incidentes\n"
        "La organización debe establecer un proceso de gestión de incidentes."
    )
    fragmentos = troceador_real.trocear(texto, doc_id="iso-1")
    assert len(fragmentos) == 1
    assert fragmentos[0].seccion == "4.2"


# --- Test 5: es_relevante descarta basura en español ---


def test_es_relevante_descarta_basura(troceador_real: Troceador) -> None:
    nlp = troceador_real._nlp

    def relevantes(texto: str) -> list[str]:
        return [s.text.strip() for s in nlp(texto).sents if es_relevante(s)]

    # Prosa con verbo y título nominal sin verbo: se conservan.
    assert relevantes("La organización debe establecer un proceso de gestión.")
    assert relevantes("Gestión de incidentes de seguridad")
    # Basura: números de página, viñetas y fragmentos cortos: se descartan.
    assert relevantes("12") == []
    assert relevantes("•") == []
    assert relevantes("Pág 3") == []


# --- Estructura: documento sin numeración es un bloque continuo ---


def test_dividir_secciones_sin_numeracion() -> None:
    texto = "MITRE ATT&CK describe tácticas.\nCada táctica agrupa técnicas."
    secciones = dividir_secciones(texto)
    assert len(secciones) == 1
    assert secciones[0][0] == SECCION_CONTINUA


def test_dividir_secciones_iso() -> None:
    texto = "4 Contexto\nTexto a.\n4.1 Alcance\nTexto b.\n5 Liderazgo\nTexto c."
    secciones = dividir_secciones(texto)
    assert [s for s, _ in secciones] == ["4", "4.1", "5"]
