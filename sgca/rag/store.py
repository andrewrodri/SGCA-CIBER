"""Almacén vectorial tras una interfaz.

Oculta la base vectorial (ChromaDB) detrás de ``AlmacenVectorial`` para poder
cambiarla después (sqlite-vec, LanceDB…) sin tocar el resto del RAG. **chromadb
solo se importa aquí**: ningún otro módulo del proyecto debe importarlo.

Corrige lo que *sovereign-rag* hace mal (ver su ingest.py):
- Sin ``global collection`` (líneas 270-272 de aquel): ``AlmacenChroma`` es
  instanciable y guarda la colección como estado de instancia.
- Los embeddings se pasan SIEMPRE explícitos a Chroma (no su función por
  defecto): ya vectorizamos con bge-m3 en la . La colección se crea con
  ``embedding_function=None`` para que Chroma jamás intente vectorizar por su
  cuenta (mezclar dimensiones corrompería el índice).
- Los IDs únicos (idea de la línea 233 de aquel, ``doc_id`` + índice) llegan en
  la lista ``ids``; no se generan aquí dentro.
- Los errores de Chroma se registran y se re-lanzan; nunca ``except: return []``.

Contrato de metadatos (puente hacia SQLite, ): cada diccionario de
``metadatos`` contendrá los campos obligatorios ``doc_id``, ``seccion``,
``indice_fragmento``, ``role_scope``, ``tlp``, ``version`` y ``checksum``. El
almacén los guarda tal cual; el filtrado RBAC (``role_scope``/``tlp``) lo aplica
el recuperador pasándolos en ``filtros``.
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, cast

import chromadb

from sgca.core.config import config

log = logging.getLogger(__name__)

# Nombre único de la colección del corpus de conocimiento.
NOMBRE_COLECCION = "conocimiento"


class AlmacenVectorial(ABC):
    """Interfaz del almacén vectorial: insertar, consultar y eliminar por documento."""

    @abstractmethod
    def insertar(
        self,
        fragmentos: list[str],
        vectores: list[list[float]],
        metadatos: list[dict[str, Any]],
        ids: list[str],
    ) -> None:
        """Inserta fragmentos con sus vectores, metadatos e IDs (mismas longitudes).

        ``ids`` son únicos y los aporta quien llama (p. ej. ``f"{doc_id}#{i}"``);
        no se generan aquí. ``vectores`` es obligatorio: el almacén nunca
        vectoriza por su cuenta. Cada metadato cumple el contrato del módulo
        (``doc_id``, ``seccion``, ``indice_fragmento``, ``role_scope``, ``tlp``,
        ``version``, ``checksum``).
        """

    @abstractmethod
    def consultar(
        self,
        vector: list[float],
        k: int = 5,
        filtros: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Devuelve los ``k`` fragmentos más cercanos a ``vector``.

        ``filtros`` se aplica como filtro de metadatos (p. ej.
        ``{"role_scope": "analista"}``). Cada resultado es un dict con ``id``,
        ``documento``, ``metadatos`` y ``distancia``.
        """

    @abstractmethod
    def eliminar_documento(self, doc_id: str) -> None:
        """Elimina todos los fragmentos cuyo metadato ``doc_id`` coincide."""


class AlmacenChroma(AlmacenVectorial):
    """Implementación de ``AlmacenVectorial`` sobre ChromaDB persistente local."""

    def __init__(
        self,
        ruta: Path = config.chroma_dir,
        coleccion: str = NOMBRE_COLECCION,
    ) -> None:
        try:
            cliente = chromadb.PersistentClient(path=str(ruta))
            # embedding_function=None: Chroma NUNCA vectoriza; los embeddings los
            # aportamos nosotros (bge-m3). Evita que use su modelo por defecto.
            self._coleccion = cliente.get_or_create_collection(
                coleccion, embedding_function=None
            )
        except Exception:
            log.exception("AlmacenChroma: no se pudo abrir la colección en %s", ruta)
            raise
        log.info("AlmacenChroma listo: colección %r en %s", coleccion, ruta)

    def insertar(
        self,
        fragmentos: list[str],
        vectores: list[list[float]],
        metadatos: list[dict[str, Any]],
        ids: list[str],
    ) -> None:
        if not (len(fragmentos) == len(vectores) == len(metadatos) == len(ids)):
            raise ValueError(
                "insertar: fragmentos, vectores, metadatos e ids deben tener "
                f"la misma longitud ({len(fragmentos)}/{len(vectores)}/"
                f"{len(metadatos)}/{len(ids)})"
            )
        if not ids:
            return
        try:
            # cast(Any, …): los tipos estrictos de chromadb chocan con la
            # invarianza de list[list[float]]/list[dict]; en runtime son válidos.
            self._coleccion.add(
                ids=ids,
                embeddings=cast(Any, vectores),
                documents=fragmentos,
                metadatas=cast(Any, metadatos),
            )
        except Exception:
            log.exception("AlmacenChroma: fallo al insertar %d fragmento(s)", len(ids))
            raise

    def consultar(
        self,
        vector: list[float],
        k: int = 5,
        filtros: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        try:
            resultado = cast(
                dict[str, Any],
                self._coleccion.query(
                    query_embeddings=cast(Any, [vector]),
                    n_results=k,
                    where=filtros or None,
                ),
            )
        except Exception:
            log.exception("AlmacenChroma: fallo al consultar")
            raise

        # Chroma devuelve listas-de-listas (una por consulta); usamos la única.
        ids = resultado["ids"][0]
        documentos = resultado["documents"][0]
        metas = resultado["metadatas"][0]
        distancias = resultado["distances"][0]
        return [
            {
                "id": id_,
                "documento": documento,
                "metadatos": meta,
                "distancia": distancia,
            }
            for id_, documento, meta, distancia in zip(
                ids, documentos, metas, distancias, strict=True
            )
        ]

    def eliminar_documento(self, doc_id: str) -> None:
        try:
            self._coleccion.delete(where={"doc_id": doc_id})
        except Exception:
            log.exception("AlmacenChroma: fallo al eliminar el documento %s", doc_id)
            raise
        log.info("AlmacenChroma: eliminados los fragmentos de doc_id=%s", doc_id)
