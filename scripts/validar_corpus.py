"""Validación del corpus de conocimiento.

Recorre knowledge/ (subcarpetas iso/, guias/, frameworks/, manuals/, lecciones/),
cruza los archivos en disco contra knowledge/manifiesto.yaml y reporta:

  1. Archivos de documento sin entrada en el manifiesto.
  2. Entradas del manifiesto sin archivo físico.
  3. PDFs sin capa de texto extraíble (< 200 caracteres en las 3 primeras
     páginas), que la ingesta no podría trocear.

Salida en tablas legibles. Devuelve código de salida 1 si hay algún problema,
0 si el corpus está limpio. Pensado para CI y para ejecutar a mano antes de la
ingesta.

Uso (dentro del contenedor o en local):
    python -m scripts.validar_corpus
"""

from __future__ import annotations

import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from pypdf import PdfReader

# Subcarpetas válidas del corpus (Sección 5 del Maestro).
SUBCARPETAS: tuple[str, ...] = ("iso", "guias", "frameworks", "manuals", "lecciones")
# Extensiones consideradas "documento" del corpus.
EXTENSIONES_DOC: tuple[str, ...] = (".pdf", ".docx")
# Umbral de capa de texto: caracteres mínimos en las primeras páginas.
MIN_CARACTERES: int = 200
PAGINAS_MUESTRA: int = 3

# Raíces por defecto (este archivo vive en scripts/).
_RAIZ_REPO = Path(__file__).resolve().parents[1]
KNOWLEDGE_DIR_DEFECTO = _RAIZ_REPO / "knowledge"
MANIFIESTO_DEFECTO = KNOWLEDGE_DIR_DEFECTO / "manifiesto.yaml"


@dataclass
class Reporte:
    """Resultado de la validación; vacío == corpus sano."""

    sin_entrada: list[str] = field(default_factory=list)  # archivos sin manifiesto
    sin_archivo: list[str] = field(default_factory=list)  # entradas sin archivo
    sin_texto: list[tuple[str, int]] = field(default_factory=list)  # (ruta, chars)

    @property
    def hay_problemas(self) -> bool:
        return bool(self.sin_entrada or self.sin_archivo or self.sin_texto)


def cargar_rutas_manifiesto(manifiesto_path: Path) -> list[str]:
    """Devuelve las 'ruta' declaradas en el manifiesto (normalizadas a posix)."""
    datos = yaml.safe_load(manifiesto_path.read_text(encoding="utf-8")) or {}
    documentos = datos.get("documentos") or []
    rutas: list[str] = []
    for entrada in documentos:
        ruta = (entrada or {}).get("ruta")
        if ruta:
            rutas.append(str(ruta).replace("\\", "/"))
    return rutas


def escanear_archivos(knowledge_dir: Path) -> list[str]:
    """Lista los documentos en disco bajo las subcarpetas del corpus.

    Las rutas se devuelven relativas a knowledge/ y en formato posix, para
    cruzarlas con las 'ruta' del manifiesto sin sufrir las barras de Windows.
    """
    archivos: list[str] = []
    for sub in SUBCARPETAS:
        carpeta = knowledge_dir / sub
        if not carpeta.is_dir():
            continue
        for f in sorted(carpeta.rglob("*")):
            if f.is_file() and f.suffix.lower() in EXTENSIONES_DOC:
                archivos.append(f.relative_to(knowledge_dir).as_posix())
    return archivos


def contar_caracteres_pdf(pdf_path: Path, paginas: int = PAGINAS_MUESTRA) -> int:
    """Cuenta los caracteres extraíbles de las primeras 'paginas' de un PDF.

    Un PDF escaneado sin OCR devolverá ~0; sirve para detectar documentos que
    la ingesta no podría trocear. Ante cualquier fallo de lectura devuelve 0
    (se trata como "sin texto", que es justo lo que queremos reportar).
    """
    try:
        lector = PdfReader(str(pdf_path))
        total = 0
        for pagina in lector.pages[:paginas]:
            total += len((pagina.extract_text() or "").strip())
        return total
    except Exception:
        return 0


def validar(
    knowledge_dir: Path,
    manifiesto_path: Path,
    *,
    extractor: Callable[[Path], int] = contar_caracteres_pdf,
) -> Reporte:
    """Cruza disco contra manifiesto y comprueba la capa de texto de los PDF.

    'extractor' se inyecta para poder probar la lógica de cruce sin PDFs reales.
    """
    rutas_disco = escanear_archivos(knowledge_dir)
    rutas_manifiesto = cargar_rutas_manifiesto(manifiesto_path)

    set_disco = set(rutas_disco)
    set_manifiesto = set(rutas_manifiesto)

    reporte = Reporte(
        sin_entrada=sorted(set_disco - set_manifiesto),
        sin_archivo=sorted(set_manifiesto - set_disco),
    )

    # Capa de texto: solo para PDFs que existen físicamente.
    for ruta in rutas_disco:
        if not ruta.lower().endswith(".pdf"):
            continue
        chars = extractor(knowledge_dir / ruta)
        if chars < MIN_CARACTERES:
            reporte.sin_texto.append((ruta, chars))

    return reporte


def _tabla(
    titulo: str, encabezados: tuple[str, ...], filas: Iterable[tuple[str, ...]]
) -> str:
    """Renderiza una tabla de ancho fijo con la biblioteca estándar."""
    filas = list(filas)
    cols = (
        list(zip(encabezados, *filas, strict=True))
        if filas
        else [(h,) for h in encabezados]
    )
    anchos = [max(len(str(c)) for c in col) for col in cols]
    sep = "  "

    def fila(valores: tuple[str, ...]) -> str:
        return sep.join(str(v).ljust(anchos[i]) for i, v in enumerate(valores))

    lineas = [titulo, fila(encabezados), sep.join("-" * a for a in anchos)]
    if filas:
        lineas.extend(fila(f) for f in filas)
    else:
        lineas.append("(ninguno)")
    return "\n".join(lineas)


def formatear_reporte(reporte: Reporte) -> str:
    """Devuelve el reporte completo en tablas legibles."""
    bloques = [
        _tabla(
            "Archivos sin entrada en el manifiesto:",
            ("ruta",),
            ((r,) for r in reporte.sin_entrada),
        ),
        _tabla(
            "Entradas del manifiesto sin archivo físico:",
            ("ruta",),
            ((r,) for r in reporte.sin_archivo),
        ),
        _tabla(
            f"PDFs sin capa de texto (< {MIN_CARACTERES} car. "
            f"en {PAGINAS_MUESTRA} págs.):",
            ("ruta", "caracteres"),
            ((r, str(c)) for r, c in reporte.sin_texto),
        ),
    ]
    return "\n\n".join(bloques)


def main() -> int:
    if not MANIFIESTO_DEFECTO.is_file():
        print(f"ERROR: no se encontró el manifiesto en {MANIFIESTO_DEFECTO}")
        return 1

    reporte = validar(KNOWLEDGE_DIR_DEFECTO, MANIFIESTO_DEFECTO)
    print(formatear_reporte(reporte))
    print()
    if reporte.hay_problemas:
        print("RESULTADO: se encontraron problemas en el corpus.")
        return 1
    print("RESULTADO: corpus válido.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
