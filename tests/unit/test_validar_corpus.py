"""Pruebas del validador de corpus."""

from __future__ import annotations

from pathlib import Path

from scripts.validar_corpus import (
    MIN_CARACTERES,
    cargar_rutas_manifiesto,
    escanear_archivos,
    validar,
)

MANIFIESTO_BASE = """
documentos:
  - ruta: iso/norma.pdf
    titulo: "Norma de prueba"
    doc_type: norma
    role_scope: analista
    tlp: clear
    idioma: es
    confianza: alta
"""


def _crear_corpus(tmp_path: Path, *archivos: str) -> Path:
    """Crea un knowledge/ temporal con archivos vacíos en sus subcarpetas."""
    knowledge = tmp_path / "knowledge"
    for rel in archivos:
        destino = knowledge / rel
        destino.parent.mkdir(parents=True, exist_ok=True)
        destino.write_bytes(b"")
    return knowledge


def _escribir_manifiesto(knowledge: Path, contenido: str) -> Path:
    manifiesto = knowledge / "manifiesto.yaml"
    manifiesto.parent.mkdir(parents=True, exist_ok=True)
    manifiesto.write_text(contenido, encoding="utf-8")
    return manifiesto


def test_corpus_sano(tmp_path: Path) -> None:
    """Archivo declarado, presente y con texto suficiente: sin problemas."""
    knowledge = _crear_corpus(tmp_path, "iso/norma.pdf")
    manifiesto = _escribir_manifiesto(knowledge, MANIFIESTO_BASE)

    reporte = validar(knowledge, manifiesto, extractor=lambda _p: MIN_CARACTERES)

    assert not reporte.hay_problemas


def test_archivo_sin_entrada(tmp_path: Path) -> None:
    """Un PDF en disco que no figura en el manifiesto se reporta."""
    knowledge = _crear_corpus(tmp_path, "iso/norma.pdf", "guias/huerfano.pdf")
    manifiesto = _escribir_manifiesto(knowledge, MANIFIESTO_BASE)

    reporte = validar(knowledge, manifiesto, extractor=lambda _p: MIN_CARACTERES)

    assert reporte.sin_entrada == ["guias/huerfano.pdf"]
    assert reporte.hay_problemas


def test_entrada_sin_archivo(tmp_path: Path) -> None:
    """Una entrada del manifiesto sin archivo físico se reporta."""
    knowledge = _crear_corpus(tmp_path)  # sin archivos en disco
    manifiesto = _escribir_manifiesto(knowledge, MANIFIESTO_BASE)

    reporte = validar(knowledge, manifiesto, extractor=lambda _p: MIN_CARACTERES)

    assert reporte.sin_archivo == ["iso/norma.pdf"]
    assert reporte.hay_problemas


def test_pdf_sin_texto(tmp_path: Path) -> None:
    """Un PDF con menos del umbral de caracteres se reporta (escaneado/sin OCR)."""
    knowledge = _crear_corpus(tmp_path, "iso/norma.pdf")
    manifiesto = _escribir_manifiesto(knowledge, MANIFIESTO_BASE)

    reporte = validar(knowledge, manifiesto, extractor=lambda _p: 10)

    assert reporte.sin_texto == [("iso/norma.pdf", 10)]
    assert reporte.hay_problemas


def test_cargar_rutas_normaliza_barras(tmp_path: Path) -> None:
    """Las rutas con barra invertida se normalizan a posix para el cruce."""
    knowledge = _crear_corpus(tmp_path)
    manifiesto = _escribir_manifiesto(
        knowledge,
        "documentos:\n  - ruta: iso\\norma.pdf\n    titulo: x\n",
    )
    assert cargar_rutas_manifiesto(manifiesto) == ["iso/norma.pdf"]


def test_escanear_ignora_no_documentos(tmp_path: Path) -> None:
    """Solo se listan documentos (.pdf/.docx); .gitkeep y otros se ignoran."""
    knowledge = _crear_corpus(tmp_path, "iso/norma.pdf", "manuals/.gitkeep")
    assert escanear_archivos(knowledge) == ["iso/norma.pdf"]
