"""Orquestador de ingesta del corpus RAG y puente de trazabilidad.

Une los módulos de ``sgca/rag`` (lectores → troceado → embeddings → store) y
crea el puente relacional-vectorial: cada documento ingerido deja una fila en
KNOWLEDGE_DOCUMENTS (procedencia, versión, checksum, alcance RBAC y nº de
fragmentos) y cada fragmento del almacén vectorial queda etiquetado con esos
metadatos. Así una cita del chat puede remontarse hasta el documento y versión
exactos, y el filtrado RBAC dispone de ``role_scope``/``tlp``.

Control de versiones por checksum (SHA-256 del archivo físico):
- Mismo checksum que el registrado -> no-op (no se reprocesa nada).
- Checksum distinto (nueva versión) -> se PURGAN los fragmentos viejos del
  almacén (``eliminar_documento``) ANTES de reinsertar, y se incrementa la
  versión. Reusar el índice con fragmentos de dos versiones daría citas falsas.
- Sin registro previo -> alta nueva.

Transaccionalidad best-effort: ChromaDB no participa de la transacción de
SQLite, así que no hay atomicidad real entre ambos. Se ordena el trabajo para
que el único estado inconsistente posible se auto-cure en la siguiente ingesta:
si la inserción vectorial falla, se hace ``rollback`` en SQLite (la versión y el
``chunk_count`` no avanzan), de modo que el documento se detecta de nuevo como
"cambiado" y se reprocesa por completo. El error se registra y se re-lanza para
que la ingesta por lotes lo atrape, lo cuente y siga con el resto
del corpus sin romperse.

Sin estado global ni ``print``: las dependencias del pipeline se inyectan (con
valores por defecto reales) para poder doblarlas en pruebas.
"""

from __future__ import annotations

import hashlib
import logging
import re
import unicodedata
from collections.abc import Callable
from pathlib import Path
from typing import Any

from sqlmodel import Session, col, select

from sgca.models import DocumentoConocimiento
from sgca.models.conocimiento import FUENTES_VALIDAS
from sgca.rag.embeddings import vectorizar
from sgca.rag.lectores import leer_documento
from sgca.rag.store import AlmacenVectorial
from sgca.rag.troceado import Fragmento, Troceador

log = logging.getLogger(__name__)

# Este archivo vive en sgca/services/: dos niveles arriba es la raíz del repo
# (mismo patrón que sgca/detection/motor_yara.py para resolver rutas).
_RAIZ_REPO = Path(__file__).resolve().parents[2]
# Fuentes que un analista PUEDE dar de alta desde la interfaz: contenido interno
# propio (lecciones capitalizadas y manuales/procedimientos internos, ADR-010).
# Las normativas (ISO/CCN-CERT/NIST/MITRE/OWASP) siguen curándose por script
# sobre ``knowledge/manifiesto.yaml`` y NO se crean desde aquí.
DIR_LECCIONES = "knowledge/lessons"
DIR_MANUALES = "knowledge/manuals"
FUENTE_LECCION = "leccion_incidente"
FUENTE_MANUAL = "manual_interno"
# fuente -> (subcarpeta en disco, doc_type de KNOWLEDGE_DOCUMENTS).
_ALTA_UI: dict[str, tuple[str, str]] = {
    FUENTE_LECCION: (DIR_LECCIONES, "leccion"),
    FUENTE_MANUAL: (DIR_MANUALES, "manual"),
}

# Tamaño de bloque para leer el archivo al calcular el checksum (no carga todo
# el PDF en memoria de golpe).
_BLOQUE_CHECKSUM = 1 << 16  # 64 KiB

# Firmas de las dependencias inyectables del pipeline.
Lector = Callable[[Path], str]
Troceadora = Callable[[str, str], list[Fragmento]]
Vectorizadora = Callable[[list[str]], list[list[float]]]


def calcular_checksum(ruta: Path) -> str:
    """Devuelve el SHA-256 del archivo en ``ruta`` leyéndolo por bloques."""
    digest = hashlib.sha256()
    with ruta.open("rb") as fichero:
        for bloque in iter(lambda: fichero.read(_BLOQUE_CHECKSUM), b""):
            digest.update(bloque)
    return digest.hexdigest()


def _fuente_del_manifiesto(metadatos: dict[str, Any]) -> str:
    """Resuelve y valida la ``fuente`` (ADR-010) declarada en el manifiesto.

    Sin declarar, degrada al valor por defecto del modelo (``manual_interno``);
    un valor fuera de los 7 tipos canónicos se rechaza (la ingesta por lotes lo
    marca ERROR y sigue con el resto del corpus).
    """
    fuente = str(metadatos.get("fuente") or "manual_interno")
    if fuente not in FUENTES_VALIDAS:
        raise ValueError(
            f"fuente '{fuente}' fuera de la taxonomía ADR-010 "
            f"({sorted(FUENTES_VALIDAS)})"
        )
    return fuente


def _siguiente_version(version: str) -> str:
    """Incrementa una versión entera ('1' -> '2'); si no es entera, no asume nada.

    Las versiones las crea este módulo como enteros en texto, pero un registro
    sembrado a mano podría traer otro formato: en ese caso se le añade un sufijo
    en vez de fallar.
    """
    try:
        return str(int(version) + 1)
    except ValueError:
        return f"{version}+1"


def registrar_documento(
    db: Session,
    ruta_archivo: str,
    metadatos_manifiesto: dict[str, Any],
    almacen: AlmacenVectorial,
    *,
    leer: Lector = leer_documento,
    trocear: Troceadora | None = None,
    vectorizar_fn: Vectorizadora = vectorizar,
) -> DocumentoConocimiento | None:
    """Ingiere (o reingiere) un documento del corpus y mantiene el puente a SQLite.

    Devuelve la fila de KNOWLEDGE_DOCUMENTS resultante, o ``None`` si el checksum
    no cambió (no-op). ``leer``/``trocear``/``vectorizar_fn`` se inyectan en
    pruebas; por defecto usan el pipeline real de ``sgca.rag``.
    """
    ruta = Path(ruta_archivo)
    checksum = calcular_checksum(ruta)
    fuente = _fuente_del_manifiesto(metadatos_manifiesto)

    # --- PASO 1: checksum y control de versiones ---
    documento = db.exec(
        select(DocumentoConocimiento).where(
            DocumentoConocimiento.source_path == ruta_archivo
        )
    ).first()

    if documento is not None and documento.checksum == checksum:
        log.info("Ingesta: %s sin cambios (checksum idéntico); no-op", ruta_archivo)
        return None

    if documento is not None:
        # Nueva versión: purga los fragmentos viejos del almacén ANTES de
        # reinsertar, para que no convivan dos versiones en el índice.
        assert documento.id is not None
        almacen.eliminar_documento(str(documento.id))
        documento.version = _siguiente_version(documento.version)
        documento.checksum = checksum
        documento.role_scope = metadatos_manifiesto["role_scope"]
        documento.tlp = metadatos_manifiesto["tlp"]
        documento.title = metadatos_manifiesto["titulo"]
        documento.doc_type = metadatos_manifiesto["doc_type"]
        documento.fuente = fuente
    else:
        documento = DocumentoConocimiento(
            title=metadatos_manifiesto["titulo"],
            doc_type=metadatos_manifiesto["doc_type"],
            source_path=ruta_archivo,
            version="1",
            checksum=checksum,
            role_scope=metadatos_manifiesto["role_scope"],
            tlp=metadatos_manifiesto["tlp"],
            fuente=fuente,
        )
        db.add(documento)

    db.flush()  # asigna/confirma el id sin cerrar la transacción
    assert documento.id is not None
    doc_id = str(documento.id)

    # --- PASO 2: pipeline RAG (solo se llega aquí si es nuevo o cambió) ---
    try:
        texto = leer(ruta)
        trocea = trocear if trocear is not None else Troceador().trocear
        fragmentos = trocea(texto, doc_id)

        textos = [fragmento.texto for fragmento in fragmentos]
        vectores = vectorizar_fn(textos)

        metadatos = [
            {
                "doc_id": doc_id,
                "seccion": fragmento.seccion,
                "indice_fragmento": fragmento.indice_fragmento,
                "role_scope": documento.role_scope,
                "tlp": documento.tlp,
                "fuente": documento.fuente,
                "version": documento.version,
                "checksum": checksum,
            }
            for fragmento in fragmentos
        ]
        ids = [f"{doc_id}#{fragmento.indice_fragmento}" for fragmento in fragmentos]

        almacen.insertar(
            fragmentos=textos,
            vectores=vectores,
            metadatos=metadatos,
            ids=ids,
        )
    except Exception:
        # Si el pipeline o la inserción vectorial fallan, deshacemos la fila (y el
        # avance de versión) para no quedar desincronizados con el almacén.
        db.rollback()
        log.error("Ingesta: fallo al procesar %s; rollback de SQLite", ruta_archivo)
        raise

    # --- PASO 3: sincronización final ---
    documento.chunk_count = len(fragmentos)
    db.add(documento)
    db.commit()
    db.refresh(documento)
    log.info(
        "Ingesta: %s registrado (id=%s, versión=%s, %d fragmento(s))",
        ruta_archivo,
        doc_id,
        documento.version,
        documento.chunk_count,
    )
    return documento


def _slug(texto: str) -> str:
    """Slug ASCII simple (minúsculas, guiones) para el nombre del archivo."""
    normalizado = (
        unicodedata.normalize("NFKD", texto).encode("ascii", "ignore").decode()
    )
    recortado = re.sub(r"[^a-z0-9]+", "-", normalizado.lower()).strip("-")
    return recortado or "leccion"


def agregar_leccion(
    db: Session,
    *,
    titulo: str,
    contenido: str,
    tlp: str,
    role_scope: str,
    almacen: AlmacenVectorial,
    fuente: str = FUENTE_LECCION,
    incident_id: int | None = None,
    raiz: Path = _RAIZ_REPO,
    leer: Lector = leer_documento,
    trocear: Troceadora | None = None,
    vectorizar_fn: Vectorizadora = vectorizar,
) -> DocumentoConocimiento:
    """Da de alta contenido interno propio (lección o manual) al corpus del RAG.

    Escribe ``contenido`` como Markdown bajo la carpeta de su ``fuente`` (nombre
    único por slug del título) y reutiliza el pipeline REAL de ingesta
    (``registrar_documento``: chunking + embeddings + fila en KNOWLEDGE_DOCUMENTS).

    ``fuente`` solo admite las dos fuentes internas que se dan de alta desde la
    interfaz: ``leccion_incidente`` (resolución o patrón ya visto) o
    ``manual_interno`` (procedimiento/política/guía propia). Las normativas
    (ISO/CCN-CERT/NIST/MITRE/OWASP) NO se crean aquí: se curan por script sobre el
    manifiesto. Cualquier otra ``fuente`` se rechaza con ``ValueError``.
    """
    if not titulo.strip():
        raise ValueError("El título es obligatorio.")
    if not contenido.strip():
        raise ValueError("El contenido es obligatorio.")
    if fuente not in _ALTA_UI:
        raise ValueError(
            "Solo se pueden dar de alta lecciones o manuales internos desde la "
            "interfaz; las fuentes normativas se curan por script."
        )

    subcarpeta, doc_type = _ALTA_UI[fuente]
    directorio = raiz / subcarpeta
    directorio.mkdir(parents=True, exist_ok=True)
    base = _slug(titulo)
    ruta = directorio / f"{base}.md"
    sufijo = 2
    while ruta.exists():
        ruta = directorio / f"{base}-{sufijo}.md"
        sufijo += 1
    ruta.write_text(f"# {titulo}\n\n{contenido.strip()}\n", encoding="utf-8")

    documento = registrar_documento(
        db,
        str(ruta),
        {
            "titulo": titulo,
            "doc_type": doc_type,
            "role_scope": role_scope,
            "tlp": tlp,
            "fuente": fuente,
        },
        almacen,
        leer=leer,
        trocear=trocear,
        vectorizar_fn=vectorizar_fn,
    )
    # No puede dar None (checksum sin cambios): el archivo se acaba de crear con
    # un nombre único, así que jamás coincide con un registro previo.
    assert documento is not None
    if incident_id is not None:
        documento.incident_id = incident_id
        db.add(documento)
        db.flush()
    return documento


# --------------------------------------------------------------------------- #
# Consulta de solo lectura del corpus (catálogo de la Base de Conocimiento).
# --------------------------------------------------------------------------- #
def listar_documentos(session: Session) -> list[DocumentoConocimiento]:
    """Lista el corpus ingerido, ordenado por fuente y título (solo lectura).

    Devuelve las filas de KNOWLEDGE_DOCUMENTS tal cual (metadatos de curaduría:
    título, fuente/marco, tipo, versión, nº de fragmentos, alcance RBAC y TLP);
    no toca el almacén vectorial ni el LLM.
    """
    return list(
        session.exec(
            select(DocumentoConocimiento).order_by(
                col(DocumentoConocimiento.fuente),
                col(DocumentoConocimiento.title),
            )
        ).all()
    )


def resumen_corpus(session: Session) -> tuple[int, int]:
    """Devuelve ``(nº de documentos, nº total de fragmentos)`` del corpus ingerido.

    El total de fragmentos se toma de ``chunk_count`` (autoridad relacional del
    puente relacional-vectorial), no del almacén vectorial.
    """
    documentos = list(session.exec(select(DocumentoConocimiento)).all())
    return len(documentos), sum(d.chunk_count for d in documentos)
