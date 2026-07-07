"""Migración de la base SQLite de texto plano a SQLCipher (ADR-008).

Convierte un ``data/sgca.db`` en claro a una copia CIFRADA sin perder datos,
usando ``sqlcipher_export`` de SQLCipher (copia página a página a una base
cifrada adjunta). El original NO se borra: se genera ``<db>.cifrada`` y, tras
verificar el round-trip, se intercambia de forma atómica dejando un respaldo
``<db>.plano.bak``.

La clave se toma de ``SGCA_DB_KEY`` (``.env``): sin ella no hay nada que cifrar.
Idempotente: si la base ya está cifrada con esa clave, no hace nada.

Uso (dentro del contenedor o en local, con SGCA_DB_KEY en el entorno):
    python -m scripts.cifrar_base
"""

from __future__ import annotations

import sys
from pathlib import Path

import sqlcipher3

from sgca.core.config import config


def _es_sqlite_plano(ruta: Path) -> bool:
    """Indica si el archivo empieza por la cabecera de SQLite en claro."""
    if not ruta.is_file():
        return False
    return ruta.read_bytes()[:16].startswith(b"SQLite format 3")


def cifrar(origen: Path, destino: Path, clave: str) -> None:
    """Exporta la base en claro ``origen`` a una base cifrada ``destino``.

    Usa ``sqlcipher_export`` sobre una base adjunta con la clave: copia el
    esquema y los datos a la base cifrada. ``destino`` se sobreescribe.
    """
    destino.unlink(missing_ok=True)
    con = sqlcipher3.connect(str(origen))
    try:
        clave_sql = clave.replace("'", "''")
        cur = con.cursor()
        cur.execute(f"ATTACH DATABASE '{destino}' AS cifrada KEY '{clave_sql}'")
        cur.execute("SELECT sqlcipher_export('cifrada')")
        cur.execute("DETACH DATABASE cifrada")
        con.commit()
    finally:
        con.close()


def _verifica_round_trip(ruta: Path, clave: str) -> int:
    """Abre la base cifrada con la clave y devuelve el nº de tablas (prueba viva)."""
    con = sqlcipher3.connect(str(ruta))
    try:
        clave_sql = clave.replace("'", "''")
        cur = con.cursor()
        cur.execute(f"PRAGMA key='{clave_sql}'")
        cur.execute("SELECT count(*) FROM sqlite_master WHERE type='table'")
        return int(cur.fetchone()[0])
    finally:
        con.close()


def main() -> int:
    clave = config.db_key
    if not clave:
        print("ERROR: SGCA_DB_KEY no está definida; no hay clave para cifrar.")
        return 1

    db = config.db_path
    if not db.is_file():
        print(f"ERROR: no existe la base {db}.")
        return 1

    if not _es_sqlite_plano(db):
        print(f"La base {db} no está en texto plano (¿ya cifrada?). Nada que hacer.")
        return 0

    cifrada = db.with_suffix(db.suffix + ".cifrada")
    print(f"Cifrando {db} -> {cifrada} …")
    cifrar(db, cifrada, clave)

    tablas = _verifica_round_trip(cifrada, clave)
    if tablas == 0:
        print("ERROR: la base cifrada no contiene tablas; se aborta el intercambio.")
        cifrada.unlink(missing_ok=True)
        return 1

    respaldo = db.with_suffix(db.suffix + ".plano.bak")
    db.replace(respaldo)
    cifrada.replace(db)
    print(f"Listo: {tablas} tabla(s) verificadas. Respaldo en claro: {respaldo}")
    print("Recuerda: borra el respaldo en claro cuando confirmes que todo funciona.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
