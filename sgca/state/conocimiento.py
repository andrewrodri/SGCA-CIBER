"""Estado de la Base de Conocimiento del analista (catálogo del corpus RAG).

Lista los documentos ingeridos (KNOWLEDGE_DOCUMENTS) con su metadato de
curaduría (título, fuente/marco, tipo, versión, nº de fragmentos, TLP) y el
resumen del corpus; delega en el servicio ``conocimiento``. La ingesta de las
fuentes normativas (ISO/CCN-CERT/NIST/MITRE/OWASP/manuales) sigue siendo un
paso de curaduría por script sobre ``knowledge/manifiesto.yaml`` — ESTA pantalla
no la reemplaza. La única alta posible desde aquí son las "lecciones
capitalizadas" (``leccion_incidente``, ADR-010): patrones de ataque o
resoluciones de incidentes que el analista quiere sumar al corpus, vía
``agregar_leccion`` (mismo pipeline real de ingesta: chunking + embeddings).
"""

from __future__ import annotations

import asyncio
import dataclasses
import logging
from collections.abc import AsyncGenerator
from functools import lru_cache
from pathlib import Path

import reflex as rx

from sgca.core.config import config
from sgca.core.database import get_session
from sgca.models import DocumentoConocimiento
from sgca.rag.lectores import leer_para_visor
from sgca.rag.store import AlmacenChroma, AlmacenVectorial
from sgca.services.conocimiento import (
    agregar_leccion,
    listar_documentos,
    resumen_corpus,
)

log = logging.getLogger(__name__)

# Etiqueta legible de cada fuente/marco (7 tipos canónicos del corpus, ADR-010).
_ETIQUETA_FUENTE: dict[str, str] = {
    "iso": "ISO",
    "ccn_cert": "CCN-CERT",
    "nist": "NIST",
    "mitre": "MITRE",
    "owasp": "OWASP",
    "manual_interno": "Manual interno",
    "leccion_incidente": "Lección de incidente",
}


@lru_cache(maxsize=1)
def _almacen() -> AlmacenVectorial:
    """Almacén vectorial del proceso (perezoso, mismo patrón que ``state.chat``)."""
    return AlmacenChroma()


def _precalentar_embed() -> None:
    """Fuerza la carga del modelo de embeddings (bge-m3) en memoria.

    Mismo propósito que ``ConsolaState._precalentar_llm`` pero para el modelo de
    embeddings: su *cold-load* satura la máquina y puede tirar el WebSocket de
    Reflex (memoria ``ollama-cold-load-websocket-drop``) durante el PRIMER
    «Cargar» de la sesión — el documento SÍ se guarda (la tarea sigue en
    segundo plano) pero el botón se queda en «Guardando…» porque la mutación
    final de estado no llega al cliente. Al precalentar el modelo cuando se abre
    la Base de Conocimiento, ese cold-load pasa mientras el analista redacta el
    documento. Best-effort: cualquier fallo (Ollama caído) se ignora.
    """
    from sgca.rag.embeddings import vectorizar

    vectorizar(["ok"])


@dataclasses.dataclass
class DocumentoVista:
    """Proyección de un documento del corpus para el catálogo de la interfaz."""

    title: str
    fuente: str  # etiqueta legible de la fuente/marco
    fuente_clave: str  # clave cruda (para el color del badge)
    doc_type: str
    version: str
    chunk_count: int
    tlp: str
    source_path: str  # ruta absoluta en disco (para el visor de contenido)


def _proyectar(doc: DocumentoConocimiento) -> DocumentoVista:
    """Adapta una fila de KNOWLEDGE_DOCUMENTS a su vista con la fuente legible."""
    return DocumentoVista(
        title=doc.title,
        fuente=_ETIQUETA_FUENTE.get(doc.fuente, doc.fuente),
        fuente_clave=doc.fuente,
        doc_type=doc.doc_type,
        version=doc.version,
        chunk_count=doc.chunk_count,
        tlp=doc.tlp,
        source_path=doc.source_path,
    )


def _guardar_leccion_bloqueante(
    titulo: str,
    contenido: str,
    tlp: str,
    role_scope: str,
    fuente: str,
    incident_id: int | None,
) -> None:
    """Ejecuta ``agregar_leccion`` (archivo + pipeline RAG) fuera del bucle de eventos.

    Función de módulo (no un método ligado a ``self``) a propósito: corre en un
    hilo aparte y no debe mutar estado de Reflex directamente (mismo patrón que
    los helpers bloqueantes de ``state.consola``).
    """
    with get_session() as db:
        agregar_leccion(
            db,
            titulo=titulo,
            contenido=contenido,
            tlp=tlp,
            role_scope=role_scope,
            almacen=_almacen(),
            fuente=fuente,
            incident_id=incident_id,
        )


class ConocimientoState(rx.State):
    """Catálogo del corpus del RAG (Base de Conocimiento) + alta de lecciones."""

    documentos: list[DocumentoVista] = []
    filtro: str = ""
    total_docs: int = 0
    total_chunks: int = 0
    modelo_embed: str = ""

    # --- Visor de contenido (leer lo que realmente se indexó de un documento) ---
    mostrando_visor: bool = False
    titulo_visor: str = ""
    meta_visor: str = ""
    contenido_visor: str = ""
    # Los .md (lecciones y manuales) se renderizan con formato; el resto, plano.
    visor_es_markdown: bool = False
    cargando_visor: bool = False
    error_visor: str = ""

    # --- Alta de lección capitalizada (única fuente que se sube desde la UI) ---
    mostrando_form: bool = False
    guardando: bool = False
    error_form: str = ""

    @rx.event
    def cargar(self) -> None:
        """on_load: carga el catálogo y el resumen del corpus desde la base."""
        self.modelo_embed = config.embed_model
        with get_session() as db:
            filas = listar_documentos(db)
            self.total_docs, self.total_chunks = resumen_corpus(db)
            # La proyección debe leer los atributos de ``filas`` DENTRO del
            # ``with``: al salir, ``get_session`` confirma (expirando los
            # atributos ORM) y cierra la sesión, y leerlos después lanza
            # ``DetachedInstanceError``.
            self.documentos = [_proyectar(d) for d in filas]

    @rx.event(background=True)  # type: ignore[operator]
    async def precalentar(self) -> None:
        """on_load: precalienta el modelo de embeddings en segundo plano.

        Evita que el primer «Cargar» de la sesión cargue el modelo en frío a
        mitad del guardado (ver ``_precalentar_embed``). Best-effort.
        """
        try:
            await asyncio.to_thread(_precalentar_embed)
        except Exception:
            log.debug("conocimiento: precalentado de embeddings omitido", exc_info=True)

    @rx.event
    def set_filtro(self, valor: str) -> None:
        """Liga el buscador al filtro de título/fuente (filtrado en cliente)."""
        self.filtro = valor

    @rx.var
    def documentos_filtrados(self) -> list[DocumentoVista]:
        """Documentos que casan con el filtro (por título o fuente); todos si vacío."""
        criterio = self.filtro.strip().lower()
        if not criterio:
            return self.documentos
        return [
            d
            for d in self.documentos
            if criterio in d.title.lower() or criterio in d.fuente.lower()
        ]

    # --------------------------------------------------------------------- #
    # Visor: abre el contenido real de un documento (mismo lector que ingesta).
    # --------------------------------------------------------------------- #
    @rx.event
    async def ver_documento(
        self, titulo: str, fuente: str, version: str, chunk_count: int, source_path: str
    ) -> AsyncGenerator[None, None]:
        """Lee y muestra el contenido LEGIBLE del documento (no el texto del RAG).

        Usa ``leer_para_visor`` (conserva párrafos; devuelve el markdown intacto),
        no el lector de ingesta que aplana el texto para embeber. Los ``.md`` se
        renderizan con formato en la página; el resto, como texto plano.
        """
        self.titulo_visor = titulo
        self.meta_visor = f"{fuente} · v{version} · {chunk_count} fragmentos"
        self.visor_es_markdown = Path(source_path).suffix.lower() in (
            ".md",
            ".markdown",
        )
        self.error_visor = ""
        self.contenido_visor = ""
        self.cargando_visor = True
        self.mostrando_visor = True
        yield  # pinta el modal con el spinner antes de leer el archivo (puede ser PDF)

        try:
            contenido = await asyncio.to_thread(leer_para_visor, Path(source_path))
        except Exception:
            log.exception("conocimiento: fallo al leer %s", source_path)
            contenido = ""
            self.error_visor = "No se pudo leer el archivo de este documento."
        self.contenido_visor = contenido
        self.cargando_visor = False

    @rx.event
    def cerrar_visor(self) -> None:
        self.mostrando_visor = False

    # --------------------------------------------------------------------- #
    # Alta de lección: escribe el archivo + corre el pipeline RAG real.
    # --------------------------------------------------------------------- #
    @rx.event
    def abrir_form(self) -> None:
        self.error_form = ""
        self.mostrando_form = True

    @rx.event
    def cerrar_form(self) -> None:
        self.mostrando_form = False

    @rx.event(background=True)  # type: ignore[operator]
    async def guardar_leccion(self, form_data: dict) -> None:
        """Capitaliza una lección (resolución de incidente / patrón de ataque).

        Tarea de fondo: la vectorización con Ollama puede tardar y no debe
        perderse si el WebSocket se cae a mitad (mismo patrón que
        ``ConsolaState.investigar``; ver memoria del proyecto sobre cold-load).
        """
        titulo = str(form_data.get("titulo", "")).strip()
        contenido = str(form_data.get("contenido", "")).strip()
        tlp = str(form_data.get("tlp", "")).strip() or "amber"
        role_scope = str(form_data.get("role_scope", "")).strip() or "analista"
        fuente = str(form_data.get("fuente", "")).strip() or "leccion_incidente"
        incidente_raw = str(form_data.get("incident_id", "")).strip()
        incident_id = int(incidente_raw) if incidente_raw.isdigit() else None

        async with self:
            self.error_form = ""
            if not titulo:
                self.error_form = "El título es obligatorio."
                return
            if not contenido:
                self.error_form = "El contenido es obligatorio."
                return
            self.guardando = True

        try:
            await asyncio.to_thread(
                _guardar_leccion_bloqueante,
                titulo,
                contenido,
                tlp,
                role_scope,
                fuente,
                incident_id,
            )
        except Exception:
            log.exception("conocimiento: fallo al guardar la lección")
            async with self:
                self.error_form = "No se pudo guardar la lección (¿servicio caído?)."
                self.guardando = False
            return

        async with self:
            self.guardando = False
            self.mostrando_form = False
            self.cargar()  # type: ignore[operator]  # refresca el catálogo
