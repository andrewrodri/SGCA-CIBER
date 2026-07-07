"""Generación de embeddings del corpus RAG.

Único punto del sistema que pide embeddings a Ollama. NADIE fuera de este módulo
debe llamar a Ollama para vectorizar: así el modelo, el procesado por lotes, el
reintento y la validación de dimensión viven en un solo sitio.

No adapta código de *sovereign-rag*: aquel usa ``sentence-transformers`` con
``all-MiniLM-L6-v2`` (solo inglés), que degrada la recuperación sobre normas ISO
en español. Aquí usamos Ollama con ``bge-m3`` (multilingüe, 1024 dimensiones).

Cinturón de seguridad de dimensión: la primera vectorización guarda la dimensión
del modelo en ``data/embed_dim.json``; las siguientes la verifican. Cambiar de
modelo de embeddings sin reconstruir el índice produciría vectores de otra
dimensión y corromper ChromaDB; por eso un desajuste lanza un error claro.
"""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any, Protocol, cast

import httpx
import ollama

from sgca.core.config import config

log = logging.getLogger(__name__)

# Tamaño de lote: vectoriza varios textos por llamada sin saturar memoria.
LOTE_DEFECTO = 16
# Reintento ante fallos transitorios de Ollama (red/servicio).
INTENTOS_DEFECTO = 3
ESPERA_BASE_SEG = 1.0
# Dimensión esperada de bge-m3 (informativa; la real se descubre y se persiste).
DIM_BGE_M3 = 1024
# Fichero donde se fija la dimensión del índice (cinturón de seguridad).
RUTA_DIM_DEFECTO = config.data_dir / "embed_dim.json"

# Errores que justifican reintento (no un fallo de programación).
_ERRORES_TRANSITORIOS: tuple[type[Exception], ...] = (
    ollama.ResponseError,
    ollama.RequestError,
    httpx.HTTPError,
    ConnectionError,
)


class ClienteEmbed(Protocol):
    """Interfaz mínima del cliente de embeddings (permite inyectar dobles)."""

    def embed(self, *, model: str, input: list[str]) -> Any: ...


def _construir_cliente() -> ClienteEmbed:
    """Crea el cliente Ollama apuntando a la URL del servicio configurada."""
    return cast(ClienteEmbed, ollama.Client(host=config.ollama_url))


def _embeber_lote(
    cliente: ClienteEmbed,
    modelo: str,
    lote: list[str],
    *,
    intentos: int,
    espera_base: float,
) -> list[list[float]]:
    """Vectoriza un lote con reintento exponencial ante fallos transitorios."""
    for intento in range(1, intentos + 1):
        try:
            respuesta = cliente.embed(model=modelo, input=lote)
            return [list(vector) for vector in respuesta.embeddings]
        except _ERRORES_TRANSITORIOS:
            if intento == intentos:
                log.exception(
                    "Embeddings: Ollama falló tras %d intento(s) (modelo %s)",
                    intentos,
                    modelo,
                )
                raise
            espera = espera_base * 2 ** (intento - 1)
            log.warning(
                "Embeddings: fallo transitorio de Ollama (intento %d/%d); "
                "reintento en %.1fs",
                intento,
                intentos,
                espera,
            )
            time.sleep(espera)
    raise AssertionError("inalcanzable: el bucle de reintento siempre retorna o lanza")


def _validar_dimension(dim: int, ruta_dim: Path, modelo: str) -> None:
    """Fija la dimensión del índice en la primera llamada y la verifica después.

    Lanza ``ValueError`` con un mensaje explicativo si la dimensión no coincide
    con la persistida: indica un cambio de modelo de embeddings que corrompería
    el índice vectorial si se continuara.
    """
    if ruta_dim.exists():
        datos = json.loads(ruta_dim.read_text(encoding="utf-8"))
        esperada = int(datos["dim"])
        if dim != esperada:
            raise ValueError(
                f"Dimensión de embedding inconsistente: el modelo {modelo!r} "
                f"produce vectores de {dim}, pero el índice se construyó con "
                f"{esperada} (modelo previo {datos.get('model')!r}). Cambiar de "
                f"modelo sin reconstruir el índice corrompería ChromaDB. Borra "
                f"{ruta_dim} y reingiere todo el corpus para usar el nuevo modelo."
            )
        return
    ruta_dim.parent.mkdir(parents=True, exist_ok=True)
    ruta_dim.write_text(json.dumps({"model": modelo, "dim": dim}), encoding="utf-8")
    log.info("Embeddings: dimensión del índice fijada en %d (modelo %s)", dim, modelo)


def vectorizar(
    textos: list[str],
    *,
    cliente: ClienteEmbed | None = None,
    modelo: str = config.embed_model,
    lote: int = LOTE_DEFECTO,
    ruta_dim: Path = RUTA_DIM_DEFECTO,
    intentos: int = INTENTOS_DEFECTO,
    espera_base: float = ESPERA_BASE_SEG,
) -> list[list[float]]:
    """Vectoriza ``textos`` con Ollama (``bge-m3``), por lotes y con reintento.

    Devuelve un vector por texto, en el mismo orden. Valida la dimensión contra
    ``ruta_dim`` (cinturón de seguridad). ``cliente`` se inyecta en pruebas.
    """
    if not textos:
        return []
    if lote <= 0:
        raise ValueError("lote debe ser positivo")

    cliente = cliente if cliente is not None else _construir_cliente()

    vectores: list[list[float]] = []
    for inicio in range(0, len(textos), lote):
        vectores.extend(
            _embeber_lote(
                cliente,
                modelo,
                textos[inicio : inicio + lote],
                intentos=intentos,
                espera_base=espera_base,
            )
        )

    _validar_dimension(len(vectores[0]), ruta_dim, modelo)
    return vectores
