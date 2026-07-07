"""Pruebas de la capa base de inteligencia.

Sin red: los proveedores son dobles en memoria que cuentan sus llamadas y pueden
forzarse a fallar. Se verifica el contrato del Maestro:
- caché-primero: la 2.ª consulta sale de caché (el proveedor no se vuelve a llamar);
- ttl vencido fuerza reintento (llamada en vivo de nuevo);
- disyuntor: tras N fallos abre y responde ``no_disponible`` instantáneo SIN llamar;
  pasada la ventana, un éxito lo cierra;
- timeout/excepción del proveedor → ``no_disponible`` sin propagar;
- el resultado siempre está bien formado (origen válido).
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlmodel import Session

from sgca.core.database import crear_engine, crear_esquema
from sgca.intel.base import (
    ORIGEN_CACHE,
    ORIGEN_EN_VIVO,
    ORIGEN_NO_DISPONIBLE,
    CapaIntel,
)


@pytest.fixture
def session(tmp_path: Path) -> Iterator[Session]:
    eng = crear_engine(tmp_path / "intel.db")
    crear_esquema(eng)
    with Session(eng) as s:
        yield s


class _ProveedorFalso:
    """Proveedor doble: cuenta llamadas y puede forzarse a fallar."""

    def __init__(
        self, *, nombre: str = "falso", habilitado: bool = True, falla: bool = False
    ) -> None:
        self._nombre = nombre
        self._habilitado = habilitado
        self.falla = falla
        self.llamadas = 0

    @property
    def nombre(self) -> str:
        return self._nombre

    @property
    def habilitado(self) -> bool:
        return self._habilitado

    def consultar(self, indicador: str, tipo: str, *, timeout: float) -> dict[str, Any]:
        self.llamadas += 1
        if self.falla:
            raise TimeoutError("proveedor caído")
        return {"veredicto": "malicioso", "indicador": indicador}


class _Reloj:
    """Reloj inyectable y avanzable para probar el disyuntor y el ttl."""

    def __init__(self, inicio: datetime | None = None) -> None:
        self.ahora = inicio or datetime(2026, 1, 1, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.ahora

    def avanzar(self, segundos: float) -> None:
        self.ahora += timedelta(seconds=segundos)


# --------------------------------------------------------------------------- #
# Caché-primero.
# --------------------------------------------------------------------------- #
def test_segunda_consulta_sale_de_cache(session: Session) -> None:
    capa = CapaIntel(ttl_seg=3600)
    prov = _ProveedorFalso()

    primero = capa.consultar(session, prov, "1.2.3.4", "ip")
    assert primero.origen == ORIGEN_EN_VIVO
    assert prov.llamadas == 1

    segundo = capa.consultar(session, prov, "1.2.3.4", "ip")
    assert segundo.origen == ORIGEN_CACHE
    assert segundo.datos["veredicto"] == "malicioso"
    assert segundo.antiguedad_seg is not None
    # No se volvió a llamar al proveedor: salió de caché.
    assert prov.llamadas == 1


def test_ttl_vencido_fuerza_reintento(session: Session) -> None:
    reloj = _Reloj()
    capa = CapaIntel(ttl_seg=60, reloj=reloj)
    prov = _ProveedorFalso()

    capa.consultar(session, prov, "evil.com", "domain")
    assert prov.llamadas == 1

    # Pasado el ttl, la entrada ya no es fresca: se reintenta en vivo.
    reloj.avanzar(61)
    resultado = capa.consultar(session, prov, "evil.com", "domain")
    assert resultado.origen == ORIGEN_EN_VIVO
    assert prov.llamadas == 2


def test_cache_reporta_antiguedad(session: Session) -> None:
    reloj = _Reloj()
    capa = CapaIntel(ttl_seg=3600, reloj=reloj)
    prov = _ProveedorFalso()

    capa.consultar(session, prov, "9.9.9.9", "ip")
    reloj.avanzar(120)
    resultado = capa.consultar(session, prov, "9.9.9.9", "ip")
    assert resultado.origen == ORIGEN_CACHE
    assert resultado.antiguedad_seg == 120


# --------------------------------------------------------------------------- #
# Disyuntor.
# --------------------------------------------------------------------------- #
def test_disyuntor_abre_tras_n_fallos(session: Session) -> None:
    reloj = _Reloj()
    capa = CapaIntel(umbral_disyuntor=3, ventana_disyuntor_seg=300, reloj=reloj)
    prov = _ProveedorFalso(falla=True)

    # 3 fallos consecutivos abren el disyuntor.
    for _ in range(3):
        assert (
            capa.consultar(session, prov, "1.2.3.4", "ip").origen
            == ORIGEN_NO_DISPONIBLE
        )
    assert prov.llamadas == 3

    # Con el disyuntor abierto ya NO se intenta: respuesta instantánea.
    resultado = capa.consultar(session, prov, "1.2.3.4", "ip")
    assert resultado.origen == ORIGEN_NO_DISPONIBLE
    assert prov.llamadas == 3  # no hubo nueva llamada


def test_disyuntor_cierra_tras_ventana_con_exito(session: Session) -> None:
    reloj = _Reloj()
    capa = CapaIntel(umbral_disyuntor=2, ventana_disyuntor_seg=300, reloj=reloj)
    prov = _ProveedorFalso(falla=True)

    for _ in range(2):
        capa.consultar(session, prov, "5.5.5.5", "ip")
    assert prov.llamadas == 2  # abierto

    # Dentro de la ventana: no intenta.
    reloj.avanzar(100)
    capa.consultar(session, prov, "5.5.5.5", "ip")
    assert prov.llamadas == 2

    # Pasada la ventana: media-apertura; el proveedor ya responde bien → cierra.
    reloj.avanzar(250)
    prov.falla = False
    resultado = capa.consultar(session, prov, "5.5.5.5", "ip")
    assert resultado.origen == ORIGEN_EN_VIVO
    assert prov.llamadas == 3


def test_disyuntor_es_por_proveedor(session: Session) -> None:
    capa = CapaIntel(umbral_disyuntor=1, ventana_disyuntor_seg=300)
    caido = _ProveedorFalso(nombre="caido", falla=True)
    sano = _ProveedorFalso(nombre="sano")

    capa.consultar(session, caido, "1.1.1.1", "ip")  # abre "caido"
    # "sano" no se ve afectado por el disyuntor de "caido".
    resultado = capa.consultar(session, sano, "1.1.1.1", "ip")
    assert resultado.origen == ORIGEN_EN_VIVO
    assert sano.llamadas == 1


# --------------------------------------------------------------------------- #
# Degradación sin excepción.
# --------------------------------------------------------------------------- #
def test_proveedor_deshabilitado_no_disponible(session: Session) -> None:
    capa = CapaIntel()
    prov = _ProveedorFalso(habilitado=False)
    resultado = capa.consultar(session, prov, "1.2.3.4", "ip")
    assert resultado.origen == ORIGEN_NO_DISPONIBLE
    assert prov.llamadas == 0  # ni se intenta


def test_fallo_del_proveedor_no_propaga(session: Session) -> None:
    capa = CapaIntel()
    prov = _ProveedorFalso(falla=True)
    # No debe lanzar: se traduce a no_disponible.
    resultado = capa.consultar(session, prov, "1.2.3.4", "ip")
    assert resultado.origen == ORIGEN_NO_DISPONIBLE
    assert resultado.datos == {}
    assert resultado.antiguedad_seg is None
