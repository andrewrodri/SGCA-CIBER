"""Pruebas del comportamiento sin conexión de la capa de intel.

La política de degradación: si no se puede ir en vivo, se sirve la caché VENCIDA
marcando su antigüedad; solo ``no_disponible`` si no hay ninguna. Jamás una
excepción hacia el llamador. Cero red (proveedor doble avanzable).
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
    ResultadoIntel,
)


@pytest.fixture
def session(tmp_path: Path) -> Iterator[Session]:
    eng = crear_engine(tmp_path / "intel.db")
    crear_esquema(eng)
    with Session(eng) as s:
        yield s


class _ProveedorFalso:
    """Proveedor doble: cuenta llamadas y puede forzarse a fallar."""

    def __init__(self, *, habilitado: bool = True, falla: bool = False) -> None:
        self._habilitado = habilitado
        self.falla = falla
        self.llamadas = 0

    @property
    def nombre(self) -> str:
        return "falso"

    @property
    def habilitado(self) -> bool:
        return self._habilitado

    def consultar(self, indicador: str, tipo: str, *, timeout: float) -> dict[str, Any]:
        self.llamadas += 1
        if self.falla:
            raise TimeoutError("proveedor caído")
        return {"veredicto": "malicioso", "indicador": indicador}


class _Reloj:
    """Reloj inyectable y avanzable."""

    def __init__(self) -> None:
        self.ahora = datetime(2026, 1, 1, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.ahora

    def avanzar(self, segundos: float) -> None:
        self.ahora += timedelta(seconds=segundos)


# --------------------------------------------------------------------------- #
# Fallback a caché vencida.
# --------------------------------------------------------------------------- #
def test_cache_vencida_se_sirve_si_el_proveedor_falla(session: Session) -> None:
    reloj = _Reloj()
    capa = CapaIntel(ttl_seg=60, reloj=reloj)
    prov = _ProveedorFalso()

    capa.consultar(session, prov, "1.2.3.4", "ip")  # cachea (en vivo)
    reloj.avanzar(200)  # vence el ttl
    prov.falla = True

    r = capa.consultar(session, prov, "1.2.3.4", "ip")
    assert r.origen == ORIGEN_CACHE
    assert r.antiguedad_seg == 200  # antigüedad real, honesta (> ttl)
    assert r.datos["veredicto"] == "malicioso"


def test_sin_cache_y_proveedor_caido_es_no_disponible(session: Session) -> None:
    capa = CapaIntel()
    prov = _ProveedorFalso(falla=True)
    r = capa.consultar(session, prov, "9.9.9.9", "ip")
    assert r.origen == ORIGEN_NO_DISPONIBLE


def test_disyuntor_abierto_sigue_sirviendo_cache_vencida(session: Session) -> None:
    reloj = _Reloj()
    capa = CapaIntel(
        umbral_disyuntor=2, ventana_disyuntor_seg=300, ttl_seg=60, reloj=reloj
    )
    prov = _ProveedorFalso()

    capa.consultar(session, prov, "1.2.3.4", "ip")  # cachea
    reloj.avanzar(100)  # vence
    prov.falla = True
    capa.consultar(session, prov, "1.2.3.4", "ip")  # fallo 1
    capa.consultar(session, prov, "1.2.3.4", "ip")  # fallo 2 → abre disyuntor

    llamadas = prov.llamadas
    r = capa.consultar(session, prov, "1.2.3.4", "ip")
    assert r.origen == ORIGEN_CACHE  # degrada a caché aun con disyuntor abierto
    assert prov.llamadas == llamadas  # no intentó llamar (disyuntor abierto)


# --------------------------------------------------------------------------- #
# Indicador de origen para la UI.
# --------------------------------------------------------------------------- #
def test_descripcion_origen() -> None:
    assert ResultadoIntel(ORIGEN_EN_VIVO, {}, 0).descripcion_origen() == "en vivo"
    assert (
        ResultadoIntel(ORIGEN_NO_DISPONIBLE, {}, None).descripcion_origen()
        == "sin inteligencia disponible"
    )
    assert "3 días" in ResultadoIntel(ORIGEN_CACHE, {}, 3 * 86400).descripcion_origen()
    assert "5 h" in ResultadoIntel(ORIGEN_CACHE, {}, 5 * 3600).descripcion_origen()
    assert "10 min" in ResultadoIntel(ORIGEN_CACHE, {}, 10 * 60).descripcion_origen()


# --------------------------------------------------------------------------- #
# Lookup masivo sin excepciones.
# --------------------------------------------------------------------------- #
def test_lookup_masivo_no_lanza_con_proveedor_caido(session: Session) -> None:
    capa = CapaIntel()
    prov = _ProveedorFalso(falla=True)
    resultados = capa.consultar_varios(
        session, prov, ["1.1.1.1", "2.2.2.2", "3.3.3.3"], "ip"
    )
    assert len(resultados) == 3
    # Sin caché y con la red caída: todos no_disponible, ninguna excepción.
    assert all(r.origen == ORIGEN_NO_DISPONIBLE for r in resultados)
