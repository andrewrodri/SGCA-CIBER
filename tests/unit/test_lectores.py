"""Pruebas de los lectores de documentos.

Cada regla de ``limpiar_texto`` se verifica por separado con fixtures
sintéticas; además se prueban el despachador y la propagación de errores.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from pypdf.errors import PyPdfError

from sgca.rag.lectores import (
    _es_linea_toc,
    _es_ruido_ccn,
    _limpiar_legible,
    _lineas_repetidas,
    _normalizar_espacios,
    _quitar_markdown,
    _unir_guiones,
    leer_documento,
    leer_markdown,
    leer_para_visor,
    limpiar_texto,
)

# --- Regla 1: encabezados/pies repetidos en >50% de las páginas ---


def test_lineas_repetidas_detecta_encabezado() -> None:
    """Una línea en 3 de 4 páginas (75%) es ruido; en 2 de 4 (50%) no."""
    paginas = [
        "ENCABEZADO\nmitad\ncontenido 1",
        "ENCABEZADO\nmitad\ncontenido 2",
        "ENCABEZADO\ncontenido 3",
        "contenido 4",
    ]
    repetidas = _lineas_repetidas(paginas)
    assert "ENCABEZADO" in repetidas  # 3/4 > 50%
    assert "mitad" not in repetidas  # 2/4 == 50%, no supera el umbral


def test_lineas_repetidas_ignora_documentos_cortos() -> None:
    """Con menos de MIN_PAGINAS_DEDUP páginas no se borra nada por repetición."""
    paginas = ["TITULO\nuno", "TITULO\ndos"]
    assert _lineas_repetidas(paginas) == set()


def test_limpiar_elimina_encabezados_repetidos() -> None:
    paginas = [f"CABECERA COMÚN\npárrafo único {i}" for i in range(4)]
    resultado = limpiar_texto(paginas)
    assert "CABECERA COMÚN" not in resultado
    assert "párrafo único 0" in resultado
    assert "párrafo único 3" in resultado


# --- Regla 2: líneas de tabla de contenido (puntos de relleno + número) ---


@pytest.mark.parametrize(
    "linea",
    [
        "Introducción .......... 5",
        "1.2 Gestión de incidentes . . . . . 12",
        "Anexo A...........................113",
    ],
)
def test_es_linea_toc_verdadero(linea: str) -> None:
    assert _es_linea_toc(linea)


@pytest.mark.parametrize(
    "linea",
    [
        "El sistema cuesta 5 euros.",
        "Versión 2.0.1 del documento",
        "Esto es una frase normal sin índice.",
    ],
)
def test_es_linea_toc_falso(linea: str) -> None:
    assert not _es_linea_toc(linea)


# --- Regla 3: ruido específico CCN-CERT y paginación ---


@pytest.mark.parametrize(
    "linea",
    [
        "SIN CLASIFICAR",
        "sin clasificar",
        "Centro Criptológico Nacional",
        "CENTRO CRIPTOLOGICO NACIONAL",
        "Página 3 de 45",
        "Pagina 3 de 45",
        "Page 3 of 45",
    ],
)
def test_es_ruido_ccn_verdadero(linea: str) -> None:
    assert _es_ruido_ccn(linea)


@pytest.mark.parametrize(
    "linea",
    [
        "Gestión de incidentes de seguridad",
        "La página web del organismo",  # 'página' suelto, sin 'X de Y'
        "Clasificación de los activos",
    ],
)
def test_es_ruido_ccn_falso(linea: str) -> None:
    assert not _es_ruido_ccn(linea)


# --- Regla 4: unión de palabras cortadas con guion ---


def test_une_guiones_simple() -> None:
    assert _unir_guiones("seguri-\ndad informática") == "seguridad informática"


def test_une_guiones_con_espacios() -> None:
    assert _unir_guiones("ges-\n  tión") == "gestión"


def test_no_une_guiones_legitimos_sin_salto() -> None:
    # Un guion sin salto de línea (palabra compuesta) no se toca.
    assert _unir_guiones("end-to-end") == "end-to-end"


# --- Regla 5: normalización de espacios ---


def test_normaliza_espacios_multiples() -> None:
    assert _normalizar_espacios("hola    mundo") == "hola mundo"


def test_normaliza_saltos_y_bordes() -> None:
    assert _normalizar_espacios("  a\n\n\n  b  ") == "a\nb"


# --- Markdown ---


def test_quitar_markdown_elimina_marcado() -> None:
    md = "# Título\nVer [la guía](https://x.org) en **negrita** y `código`."
    resultado = _quitar_markdown(md)
    assert "#" not in resultado
    assert "**" not in resultado
    assert "https://x.org" not in resultado
    assert "la guía" in resultado
    assert "código" in resultado


def test_leer_markdown_integracion(tmp_path: Path) -> None:
    ruta = tmp_path / "nota.md"
    ruta.write_text(
        "# Encabezado\nPrimera línea útil.\n\n- elemento de lista\n",
        encoding="utf-8",
    )
    resultado = leer_markdown(ruta)
    assert "Encabezado" in resultado
    assert "Primera línea útil." in resultado
    assert "#" not in resultado


# --- Despachador y errores ---


def test_despachador_extension_no_soportada() -> None:
    with pytest.raises(ValueError, match="no soportada"):
        leer_documento(Path("documento.txt"))


def test_leer_pdf_propaga_error_no_lo_traga(tmp_path: Path) -> None:
    """Restricción #2: un PDF inválido NO devuelve []; propaga la excepción."""
    falso = tmp_path / "roto.pdf"
    falso.write_bytes(b"esto no es un PDF valido")
    with pytest.raises(PyPdfError):
        leer_documento(falso)


# --- Integración: varias reglas a la vez ---


def test_limpiar_texto_integracion() -> None:
    paginas = [
        "SIN CLASIFICAR\nLa gestión de inci-\ndentes requiere\nÍndice ....... 3",
        "SIN CLASIFICAR\nun proceso    definido\nPágina 2 de 2",
        "SIN CLASIFICAR\ncon roles claros",
    ]
    resultado = limpiar_texto(paginas)
    assert "SIN CLASIFICAR" not in resultado
    assert "Página 2 de 2" not in resultado
    assert "....... 3" not in resultado
    assert "incidentes requiere" in resultado  # guion unido
    assert "un proceso definido" in resultado  # espacios normalizados


# --- Lector del VISOR humano (no el del RAG): conserva la estructura ---


def test_leer_para_visor_markdown_conserva_el_marcado(tmp_path: Path) -> None:
    """Un .md se devuelve TAL CUAL (con títulos y listas) para renderizarlo."""
    ruta = tmp_path / "leccion.md"
    ruta.write_text(
        "# Contención de ransomware\n\n- Aislar el host\n- Revocar credenciales\n",
        encoding="utf-8",
    )
    resultado = leer_para_visor(ruta)
    # A diferencia del lector de ingesta, NO se quita el marcado markdown.
    assert "# Contención de ransomware" in resultado
    assert "- Aislar el host" in resultado


def test_limpiar_legible_conserva_parrafos_pero_quita_ruido() -> None:
    """El limpiador legible descarta ruido pero preserva los saltos de párrafo."""
    paginas = [
        "SIN CLASIFICAR\nPrimer párrafo.\n\nSegundo párrafo.\nÍndice ....... 3",
        "SIN CLASIFICAR\nTercer párrafo.",
    ]
    resultado = _limpiar_legible(paginas)
    assert "SIN CLASIFICAR" not in resultado  # ruido CCN-CERT descartado
    assert "....... 3" not in resultado  # línea de índice descartada
    assert "\n\n" in resultado  # se conservan los párrafos (no es un muro)
    assert "Primer párrafo." in resultado and "Tercer párrafo." in resultado


def test_leer_para_visor_extension_no_soportada() -> None:
    with pytest.raises(ValueError, match="no soportada"):
        leer_para_visor(Path("documento.txt"))
