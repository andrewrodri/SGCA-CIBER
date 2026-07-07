"""Pruebas del cifrado en reposo con SQLCipher (ADR-008).

Verifican que, con clave, el motor cifra el archivo en disco (la cabecera deja
de ser la de SQLite en claro), que se puede leer con la clave correcta y no con
otra, y que la migración plano->cifrado conserva los datos. Todo bajo WAL.

Se omiten si ``sqlcipher3`` no está instalado (entornos sin la rueda nativa).
"""

from __future__ import annotations

from pathlib import Path

import pytest
from sqlalchemy import text
from sqlmodel import Session, select

pytest.importorskip("sqlcipher3")

from scripts.cifrar_base import cifrar  # noqa: E402
from sgca.core.database import crear_engine, crear_esquema  # noqa: E402
from sgca.models import Rol  # noqa: E402

_CLAVE = "clave-de-prueba-muy-fuerte-987"


def _cabecera(ruta: Path) -> bytes:
    return ruta.read_bytes()[:16]


def test_archivo_cifrado_no_es_sqlite_plano(tmp_path: Path) -> None:
    ruta = tmp_path / "cifrada.db"
    eng = crear_engine(ruta, clave=_CLAVE)
    crear_esquema(eng)
    with Session(eng) as s:
        s.add(Rol(name="administrador", description=""))
        s.commit()
    eng.dispose()
    assert not _cabecera(ruta).startswith(b"SQLite format 3")


def test_lectura_con_clave_correcta(tmp_path: Path) -> None:
    ruta = tmp_path / "cifrada.db"
    eng = crear_engine(ruta, clave=_CLAVE)
    crear_esquema(eng)
    with Session(eng) as s:
        s.add(Rol(name="analista", description="x"))
        s.commit()
    eng.dispose()

    eng2 = crear_engine(ruta, clave=_CLAVE)
    with Session(eng2) as s:
        roles = s.exec(select(Rol)).all()
    eng2.dispose()
    assert [r.name for r in roles] == ["analista"]


def test_clave_incorrecta_falla(tmp_path: Path) -> None:
    ruta = tmp_path / "cifrada.db"
    eng = crear_engine(ruta, clave=_CLAVE)
    crear_esquema(eng)
    eng.dispose()

    eng_malo = crear_engine(ruta, clave="clave-equivocada")
    with pytest.raises(Exception):  # noqa: B017 - cualquier fallo de descifrado sirve
        with Session(eng_malo) as s:
            s.exec(select(Rol)).all()
    eng_malo.dispose()


def test_plano_no_se_puede_abrir_como_cifrado(tmp_path: Path) -> None:
    # Una base en claro abierta con clave debe fallar (no es SQLCipher).
    ruta = tmp_path / "plana.db"
    eng = crear_engine(ruta)  # sin clave -> texto plano
    crear_esquema(eng)
    eng.dispose()
    assert _cabecera(ruta).startswith(b"SQLite format 3")

    eng_cif = crear_engine(ruta, clave=_CLAVE)
    with pytest.raises(Exception):  # noqa: B017
        with Session(eng_cif) as s:
            s.exec(select(Rol)).all()
    eng_cif.dispose()


def test_migracion_conserva_datos(tmp_path: Path) -> None:
    plano = tmp_path / "sgca.db"
    eng = crear_engine(plano)
    crear_esquema(eng)
    with Session(eng) as s:
        s.add(Rol(name="usuario_final", description="u"))
        s.commit()
    eng.dispose()

    cifrada = tmp_path / "sgca.cifrada.db"
    cifrar(plano, cifrada, _CLAVE)
    assert not _cabecera(cifrada).startswith(b"SQLite format 3")

    eng_cif = crear_engine(cifrada, clave=_CLAVE)
    with Session(eng_cif) as s:
        roles = s.exec(select(Rol)).all()
    eng_cif.dispose()
    assert [r.name for r in roles] == ["usuario_final"]


def test_wal_activo_en_cifrada(tmp_path: Path) -> None:
    ruta = tmp_path / "cifrada.db"
    eng = crear_engine(ruta, clave=_CLAVE)
    with eng.connect() as c:
        modo = c.execute(text("PRAGMA journal_mode")).scalar()
    eng.dispose()
    assert str(modo).lower() == "wal"
