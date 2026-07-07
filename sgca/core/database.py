"""Conexión a la base de datos: motor único, PRAGMAs de concurrencia y sesión.

 — concurrencia. Configura SQLite para que el Vigilante pueda escribir
mientras los analistas leen, sin bloqueos:
- ``journal_mode=WAL``    registro de escritura anticipada (lectores y un escritor
                          concurrentes).
- ``busy_timeout=5000``   ante contención, espera hasta 5 s en vez de fallar con
                          "database is locked".
- ``foreign_keys=ON``     integridad referencial (SQLite la desactiva por defecto).
- ``synchronous=NORMAL``  durabilidad razonable y buen rendimiento bajo WAL.
Los PRAGMA se aplican en CADA conexión nueva mediante un listener de evento
(salvo journal_mode, que es persistente a nivel de base).

``get_session()`` es la ÚNICA vía de acceso: abre una sesión, confirma al salir
sin error, revierte ante excepción y siempre cierra (transacciones cortas).

Contrato de convivencia ADR-002 (crítico):
- ``app`` y ``vigilante`` comparten EXACTAMENTE el mismo volumen local ``./data``
  (verificado desde la ). El modo WAL de SQLite depende de memoria
  compartida entre procesos y **NO funciona sobre sistemas de archivos de red**
  (NFS, SMB) ni con los contenedores en anfitriones distintos.
- Una sola conexión de ESCRITURA por proceso y transacciones cortas: SQLite
  serializa a un único escritor; ``busy_timeout`` absorbe la contención.

Cifrado en reposo — SQLCipher (ADR-008, /SQLCipher):
- Si ``config.db_key`` está definida, el motor usa SQLCipher: el archivo ``.db``
  queda cifrado (AES-256) en disco y se abre con ``PRAGMA key`` como PRIMERA
  sentencia de cada conexión, antes de ``journal_mode=WAL``. Sin clave, el motor
  es SQLite en texto plano (comportamiento por defecto para desarrollo/pruebas).
- Compatibilidad: SQLCipher respeta el modo WAL y el ADR-002 (archivo local del
  mismo anfitrión; la clave vive solo en ``.env``).
- LÍMITES HONESTOS: la clave co-ubicada en ``.env`` protege el escenario "roban
  el archivo ``.db`` suelto" (backup extraviado, snapshot, disco perdido), NO un
  host comprometido en caliente. Además ChromaDB (``data/chroma``), los feeds de
  intel y los logs quedan FUERA de este cifrado: el complemento correcto para
  "todo el dato en reposo" es cifrado de volumen (LUKS/BitLocker).
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from sqlalchemy import event, text
from sqlalchemy.engine import Engine
from sqlmodel import Session, SQLModel, create_engine

import sgca.models  # noqa: F401  (registra las 15 tablas en SQLModel.metadata)
from sgca.core.config import config

# Índice único PARCIAL: impide DOS alertas ABIERTAS (new/triaged) con el mismo
# dedup_hash, pero permite reutilizar el hash si la alerta previa quedó cerrada
# (dismissed, validated, escalated). La cláusula WHERE debe mantenerse
# sincronizada con ESTADOS_ALERTA_ABIERTOS (sgca/models/enums.py).
DDL_INDICE_DEDUP = (
    "CREATE UNIQUE INDEX IF NOT EXISTS ux_agent_alerts_dedup_abiertas "
    "ON agent_alerts (dedup_hash) "
    "WHERE status IN ('new', 'triaged')"
)


def crear_engine(ruta: Path, *, clave: str | None = None) -> Engine:
    """Crea un motor SQLite (o SQLCipher si hay ``clave``) con los PRAGMA por conexión.

    ``check_same_thread=False`` permite que distintos hilos (Vigilante/app) usen
    el pool; cada sesión toma su propia conexión, así que no se comparte una
    conexión entre hilos simultáneamente.

    Con ``clave``, el motor usa el DBAPI de ``sqlcipher3`` (SQLCipher embebido) y
    la conexión se abre con ``PRAGMA key`` ANTES de cualquier otra sentencia; sin
    ella, el motor es SQLite en texto plano. En ambos casos se aplican los mismos
    PRAGMA de concurrencia (WAL, busy_timeout, foreign_keys, synchronous).
    """
    if clave:
        import sqlcipher3

        motor = create_engine(
            "sqlite://",
            module=sqlcipher3.dbapi2,
            creator=lambda: sqlcipher3.connect(str(ruta), check_same_thread=False),
        )
    else:
        motor = create_engine(
            f"sqlite:///{ruta}", connect_args={"check_same_thread": False}
        )

    @event.listens_for(motor, "connect")
    def _aplicar_pragmas(dbapi_connection, connection_record):
        cursor = dbapi_connection.cursor()
        # La clave debe ser la PRIMERA sentencia de la conexión cifrada: sin ella
        # SQLCipher no puede ni leer la cabecera para aplicar los demás PRAGMA.
        if clave:
            cursor.execute(f"PRAGMA key='{clave.replace(chr(39), chr(39) * 2)}'")
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA busy_timeout=5000")
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA synchronous=NORMAL")
        cursor.close()

    return motor


# Motor único del proceso (cifrado si SGCA_DB_KEY está definida en el entorno).
engine = crear_engine(config.db_path, clave=config.db_key or None)


def crear_esquema(motor: Engine) -> None:
    """Crea las 15 tablas y el índice parcial en el motor indicado.

    Se separa de ``init_db`` para que las pruebas puedan crear el esquema sobre
    un motor temporal propio reutilizando exactamente el mismo DDL.
    """
    SQLModel.metadata.create_all(motor)
    with motor.begin() as conn:
        conn.execute(text(DDL_INDICE_DEDUP))


def init_db() -> None:
    """Inicializa la base de datos real (crea el directorio data/ y el esquema)."""
    config.db_path.parent.mkdir(parents=True, exist_ok=True)
    crear_esquema(engine)


@contextmanager
def get_session() -> Iterator[Session]:
    """Única vía de acceso a la base de datos.

    Abre una sesión sobre el motor único, confirma al salir sin error, revierte
    ante excepción y siempre cierra (transacciones cortas, ADR-002).
    """
    session = Session(engine)
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
