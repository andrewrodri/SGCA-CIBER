"""Proceso de ingesta del corpus de conocimiento.

ETL documental guiado por ``knowledge/manifiesto.yaml``: por cada documento
declarado, calcula su checksum y, si es nuevo o cambió, ejecuta el pipeline RAG
completo (lectores → troceado → embeddings → almacén) registrando la procedencia
en KNOWLEDGE_DOCUMENTS. Toda esa cadena ya vive tras interfaces limpias en
``sgca/rag`` y ``sgca/services/conocimiento.registrar_documento`` (Tareas 2.2–2.6);
este script es solo el ORQUESTADOR por lotes.

Qué se absorbe de *sovereign-rag* (BSD-3, ver NOTICE) y cómo se adapta:
- Recorrido determinista de fuentes -> aquí OBLIGATORIAMENTE guiado por el
  manifiesto (no un ``glob`` ciego), con flag ``--solo <archivo>``.
- Etiquetado de procedencia por fragmento -> ya lo hace el puente de la 2.6
  (``role_scope``, ``tlp``, ``version``, ``checksum``, ``doc_id``).
- Resumen al terminar -> tabla ``Documento | Fragmentos | Omitidos | Estado``.

Antipatrones de aquel que NO se replican:
- Sin ``global`` (``nlp``/``model``/``collection``): el ``Troceador`` y el
  ``AlmacenChroma`` se construyen una vez y se inyectan; nada vive en estado de
  módulo.
- Sin ``print`` ni ``colorama``: todo va por ``logging``; las excepciones se
  registran con traza, no se silencian.
- Sin ``except: return []``: un documento corrupto se captura, se registra y se
  marca ERROR, pero la ingesta SIGUE con el resto del corpus (resiliencia por
  lotes) y el script termina con código 1 para que CI lo note.

Notas de diseño (desviaciones deliberadas respecto al literal de la consigna):
- ``doc_id``: *sovereign-rag* usa ``f"{relpath}_{idx}"``. Nosotros usamos la PK
  de SQLite como ``doc_id`` y ``f"{doc_id}#{idx}"`` como id de fragmento (fijado
  en la 2.6 y del que dependen el almacén y el recuperador 2.7). Es más robusto:
  la ruta puede cambiar, la identidad del documento no.
- ``citation_id``: nuestra cita se arma en el recuperador (2.7) a partir de
  ``doc_id`` → título + ``seccion`` + ``indice_fragmento``; el id de fragmento ya
  ES el identificador de cita, no se duplica un campo.
- Lotes de embeddings de 64 (la consigna pide 32–64), por encima del defecto 16.

Uso (dentro del contenedor):
    python -m scripts.ingestar_conocimiento
    python -m scripts.ingestar_conocimiento --solo iso/iso_iec_27001_2022.pdf
"""

from __future__ import annotations

import argparse
import logging
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from sqlmodel import Session

from scripts.validar_corpus import KNOWLEDGE_DIR_DEFECTO, MANIFIESTO_DEFECTO, _tabla
from sgca.core.database import get_session
from sgca.rag.embeddings import vectorizar
from sgca.rag.store import AlmacenChroma, AlmacenVectorial
from sgca.rag.troceado import Troceador
from sgca.services.conocimiento import Troceadora, Vectorizadora, registrar_documento

log = logging.getLogger(__name__)

# Tamaño de lote para embeddings durante la ingesta (consigna: 32–64).
LOTE_INGESTA = 64

# Estados posibles de un documento tras intentar ingerirlo.
ESTADO_NUEVO = "NUEVO"
ESTADO_ACTUALIZADO = "ACTUALIZADO"
ESTADO_SIN_CAMBIOS = "SIN CAMBIOS"
ESTADO_AUSENTE = "AUSENTE"
ESTADO_ERROR = "ERROR"


@dataclass
class ResultadoIngesta:
    """Resultado de ingerir un documento (una fila del resumen final)."""

    documento: str
    fragmentos: int
    omitido: bool
    estado: str


def cargar_documentos(manifiesto_path: Path) -> list[dict[str, Any]]:
    """Devuelve las entradas completas del manifiesto (titulo, doc_type, …)."""
    datos = yaml.safe_load(manifiesto_path.read_text(encoding="utf-8")) or {}
    documentos = datos.get("documentos") or []
    return [entrada for entrada in documentos if entrada and entrada.get("ruta")]


def _coincide_solo(ruta: str, solo: str) -> bool:
    """¿La entrada ``ruta`` corresponde al filtro ``--solo`` (ruta o nombre)?"""
    ruta_norm = ruta.replace("\\", "/")
    solo_norm = solo.replace("\\", "/")
    return ruta_norm == solo_norm or Path(ruta_norm).name == solo_norm


def _vectorizar_por_lotes(textos: list[str]) -> list[list[float]]:
    """Vectoriza con el tamaño de lote de la ingesta (no el defecto del módulo)."""
    return vectorizar(textos, lote=LOTE_INGESTA)


def ingestar(
    documentos: list[dict[str, Any]],
    knowledge_dir: Path,
    almacen: AlmacenVectorial,
    db: Session,
    *,
    solo: str | None = None,
    trocear: Troceadora | None = None,
    vectorizar_fn: Vectorizadora = _vectorizar_por_lotes,
) -> list[ResultadoIngesta]:
    """Recorre el manifiesto y registra cada documento, resiliente a fallos.

    Un fallo en un documento se captura y se marca ERROR sin abortar el resto.
    ``trocear``/``vectorizar_fn`` se inyectan en pruebas para aislar spaCy/Ollama;
    en producción se usa el ``Troceador`` real (cargado una sola vez) y Ollama.
    """
    # El modelo spaCy se carga UNA vez para todo el lote (no por documento).
    trocea: Troceadora = trocear if trocear is not None else Troceador().trocear

    resultados: list[ResultadoIngesta] = []
    for entrada in documentos:
        ruta_rel = str(entrada["ruta"]).replace("\\", "/")
        if solo is not None and not _coincide_solo(ruta_rel, solo):
            continue

        ruta_abs = (knowledge_dir / ruta_rel).resolve()
        if not ruta_abs.is_file():
            log.error("Ingesta: documento ausente en disco: %s", ruta_abs)
            resultados.append(ResultadoIngesta(ruta_rel, 0, True, ESTADO_AUSENTE))
            continue

        try:
            documento = registrar_documento(
                db,
                str(ruta_abs),
                entrada,
                almacen,
                trocear=trocea,
                vectorizar_fn=vectorizar_fn,
            )
        except Exception:
            # Resiliencia por lotes: se registra con traza y se sigue.
            log.exception("Ingesta: fallo al procesar %s; se continúa", ruta_rel)
            resultados.append(ResultadoIngesta(ruta_rel, 0, False, ESTADO_ERROR))
            continue

        if documento is None:
            resultados.append(ResultadoIngesta(ruta_rel, 0, True, ESTADO_SIN_CAMBIOS))
        else:
            estado = ESTADO_NUEVO if documento.version == "1" else ESTADO_ACTUALIZADO
            resultados.append(
                ResultadoIngesta(ruta_rel, documento.chunk_count, False, estado)
            )

    return resultados


def formatear_resumen(resultados: list[ResultadoIngesta]) -> str:
    """Renderiza la tabla ``Documento | Fragmentos | Omitidos | Estado`` con totales."""
    filas = [
        (r.documento, str(r.fragmentos), "sí" if r.omitido else "no", r.estado)
        for r in resultados
    ]
    total_frag = sum(r.fragmentos for r in resultados)
    total_omit = sum(1 for r in resultados if r.omitido)
    total_err = sum(1 for r in resultados if r.estado == ESTADO_ERROR)
    filas.append(("TOTAL", str(total_frag), str(total_omit), f"{total_err} error(es)"))
    return _tabla(
        "Resumen de ingesta:",
        ("Documento", "Fragmentos", "Omitidos", "Estado"),
        filas,
    )


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    parser = argparse.ArgumentParser(description="Ingesta del corpus de conocimiento.")
    parser.add_argument(
        "--solo",
        metavar="ARCHIVO",
        help="Ingerir solo este documento (ruta del manifiesto o nombre de archivo).",
    )
    parser.add_argument(
        "--manifiesto",
        type=Path,
        default=MANIFIESTO_DEFECTO,
        help="Ruta del manifiesto.",
    )
    parser.add_argument(
        "--knowledge",
        type=Path,
        default=KNOWLEDGE_DIR_DEFECTO,
        help="Raíz de knowledge/.",
    )
    args = parser.parse_args(argv)

    if not args.manifiesto.is_file():
        log.error("No se encontró el manifiesto en %s", args.manifiesto)
        return 1

    documentos = cargar_documentos(args.manifiesto)
    almacen = AlmacenChroma()
    with get_session() as db:
        resultados = ingestar(documentos, args.knowledge, almacen, db, solo=args.solo)

    log.info("\n%s", formatear_resumen(resultados))
    huboerror = any(r.estado == ESTADO_ERROR for r in resultados)
    return 1 if huboerror else 0


if __name__ == "__main__":
    sys.exit(main())
