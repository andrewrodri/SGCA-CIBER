"""Recuperador con RBAC y armado de citas.

Es la función que usa el chatbot para buscar conocimiento. Garantiza dos cosas:

- **Seguridad (RBAC):** el filtrado por alcance (``role_scope``) se hace en la
  base vectorial mediante el parámetro ``filtros`` de ``almacen.consultar``,
  NUNCA recuperando todo y filtrando en memoria. Un fragmento "solo analista"
  jamás puede llegar al chat de un Usuario Final, porque la base ni siquiera lo
  devuelve.
- **Trazabilidad (citas):** absorbe de *sovereign-rag* (``query.py`` 109-119) la
  idea de etiquetar la procedencia de cada fragmento, pero con NUESTRO formato y
  SIN ``llama_index``. La etiqueta ``[Source: <archivo>]`` de aquel se sustituye
  por una cita estructurada ``(titulo_documento, seccion, indice_fragmento)``,
  resolviendo el título real desde KNOWLEDGE_DOCUMENTS (SQLite) con el ``doc_id``
  guardado en los metadatos del fragmento (puente de la ).

Errores: si Ollama (vectorización) o Chroma (consulta) fallan, el error se
propaga; no se devuelven resultados parciales ni vacíos silenciosos.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

from sqlmodel import Session

from sgca.models import DocumentoConocimiento
from sgca.rag.embeddings import vectorizar
from sgca.rag.presupuesto import PresupuestoContexto
from sgca.rag.store import AlmacenVectorial

log = logging.getLogger(__name__)

# Alcances (role_scope) que cada rol puede recuperar. ``None`` = sin restricción
# (el administrador ve todo el corpus). Las claves son los nombres canónicos de
# ROLES; los alias de entrada se normalizan en ``_alcances_de_rol``.
ALCANCES_POR_ROL: dict[str, list[str] | None] = {
    "usuario_final": ["publico"],
    "analista": ["publico", "analista"],
    "administrador": None,
}

# Alias de entrada -> nombre canónico (tolera "Usuario Final", "Admin", etc.).
_ALIAS_ROL: dict[str, str] = {
    "admin": "administrador",
}

# Firma de la vectorización inyectable (real por defecto, doblable en pruebas).
Vectorizadora = Callable[[list[str]], list[list[float]]]


def _alcances_de_rol(rol: str) -> list[str] | None:
    """Devuelve los ``role_scope`` permitidos para ``rol`` (``None`` = todos).

    Normaliza el nombre (minúsculas, espacios -> ``_``) y aplica alias, de modo
    que tanto los nombres canónicos de ROLES como las variantes de presentación
    ("Usuario Final", "Admin") se resuelven igual. Un rol desconocido se rechaza
    (fail-closed): el rol proviene de una sesión autenticada, así que un valor no
    reconocido es un error de programación, no entrada de usuario.
    """
    clave = rol.strip().lower().replace(" ", "_")
    clave = _ALIAS_ROL.get(clave, clave)
    if clave not in ALCANCES_POR_ROL:
        raise ValueError(f"rol desconocido para RBAC del recuperador: {rol!r}")
    return ALCANCES_POR_ROL[clave]


def _filtros_rbac(rol: str) -> dict[str, Any] | None:
    """Construye el filtro de metadatos por alcance para la base vectorial.

    Devuelve ``None`` (sin filtro) para el administrador; en otro caso, un filtro
    ``{"role_scope": {"$in": [...]}}`` que la base aplica ANTES de devolver nada.
    """
    alcances = _alcances_de_rol(rol)
    if alcances is None:
        return None
    return {"role_scope": {"$in": alcances}}


def recuperar(
    consulta: str,
    rol: str,
    k: int,
    almacen: AlmacenVectorial,
    db: Session,
    *,
    presupuesto: PresupuestoContexto | None = None,
    vectorizar_fn: Vectorizadora = vectorizar,
) -> list[dict[str, Any]]:
    """Recupera los ``k`` fragmentos más relevantes para ``consulta`` según ``rol``.

    Cada resultado es un dict con ``texto``, ``cita`` (tupla
    ``(titulo, seccion, indice_fragmento)``), ``metadatos`` crudos y
    ``distancia``. ``vectorizar_fn`` se inyecta en pruebas; por defecto usa
    Ollama (``bge-m3``).

    Si se pasa ``presupuesto``, los fragmentos recuperados se
    recortan a los que caben en la ventana de contexto del LLM, SIEMPRE por
    fragmentos completos (nunca se parte uno, lo que rompería su cita).
    """
    # PASO 1: vectorizar la consulta (un texto -> un vector).
    vector = vectorizar_fn([consulta])[0]

    # PASO 2: RBAC en la base vectorial (filtro de metadatos, jamás en memoria).
    filtros = _filtros_rbac(rol)
    crudos = almacen.consultar(vector, k, filtros)

    # PASO 3: armar las citas resolviendo el título real desde SQLite.
    titulos: dict[str, str] = {}  # cache por doc_id dentro de esta llamada
    resultados: list[dict[str, Any]] = []
    for fragmento in crudos:
        metadatos = fragmento["metadatos"]
        doc_id = str(metadatos["doc_id"])
        if doc_id not in titulos:
            titulos[doc_id] = _titulo_documento(db, doc_id)
        cita = (
            titulos[doc_id],
            metadatos.get("seccion", ""),
            metadatos.get("indice_fragmento", -1),
        )
        resultados.append(
            {
                "texto": fragmento["documento"],
                "cita": cita,
                "metadatos": metadatos,
                "distancia": fragmento.get("distancia"),
            }
        )
    # PASO 4: recortar al presupuesto de contexto, por fragmentos
    # completos. Se registra cuántos se excluyen para no truncar en silencio.
    if presupuesto is not None:
        resultados, excluidos = presupuesto.ajustar(
            resultados, tamano=lambda r: presupuesto.contar(r["texto"])
        )
        if excluidos:
            log.info(
                "recuperar: %d fragmento(s) excluidos por presupuesto de contexto",
                len(excluidos),
            )

    log.info(
        "recuperar: rol=%s consulta=%d car. -> %d fragmento(s)",
        rol,
        len(consulta),
        len(resultados),
    )
    return resultados


def _titulo_documento(db: Session, doc_id: str) -> str:
    """Resuelve el título de KNOWLEDGE_DOCUMENTS por ``doc_id`` (PK en texto).

    Si el documento no existe en SQLite (puente roto), devuelve un marcador en
    vez de fallar: el fragmento se cita igual, pero el desajuste queda registrado.
    """
    try:
        pk = int(doc_id)
    except ValueError:
        log.warning("recuperar: doc_id no numérico en metadatos: %r", doc_id)
        return "documento desconocido"
    documento = db.get(DocumentoConocimiento, pk)
    if documento is None:
        log.warning("recuperar: doc_id %s sin fila en KNOWLEDGE_DOCUMENTS", doc_id)
        return "documento desconocido"
    return documento.title
