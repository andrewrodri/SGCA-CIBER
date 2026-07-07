"""Modo sin conexión total — ADR-005, toca STRIDE #7.

El núcleo opera SIN red. La capa de intel (único punto que sale a Internet) es
enriquecimiento opcional tras disyuntor + caché + timeout: si el proveedor está
deshabilitado o la red cae, degrada a caché-o-``no_disponible`` **sin propagar
excepción** y **sin llamar a la red** cuando está deshabilitado. Las piezas del
núcleo (políticas, catálogo de Opción B, envoltorio anti-inyección) son puras y
no abren sockets.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from sqlmodel import Session

from sgca.agent.orquestador import envolver_no_confiable
from sgca.agent.politicas import MotorPoliticas
from sgca.core.database import crear_engine, crear_esquema
from sgca.intel.base import ORIGEN_NO_DISPONIBLE, CapaIntel
from sgca.services.acciones_b import referencia


@pytest.fixture
def session(tmp_path: Path) -> Iterator[Session]:
    eng = crear_engine(tmp_path / "offline.db")
    crear_esquema(eng)
    with Session(eng) as s:
        yield s


class _ProveedorFalso:
    """Proveedor doble: cuenta llamadas de red y puede forzarse a fallar."""

    def __init__(self, *, habilitado: bool = True, falla: bool = False) -> None:
        self._habilitado = habilitado
        self._falla = falla
        self.llamadas = 0

    @property
    def nombre(self) -> str:
        return "falso"

    @property
    def habilitado(self) -> bool:
        return self._habilitado

    def consultar(self, indicador: str, tipo: str, *, timeout: float) -> dict[str, Any]:
        self.llamadas += 1
        if self._falla:
            raise ConnectionError("sin red")
        return {"ok": True}


def test_proveedor_deshabilitado_no_toca_la_red(session: Session) -> None:
    prov = _ProveedorFalso(habilitado=False)
    resultado = CapaIntel().consultar(session, prov, "1.2.3.4", "ip")
    assert resultado.origen == ORIGEN_NO_DISPONIBLE
    assert prov.llamadas == 0  # cero red: ni se intentó salir


def test_caida_de_red_no_propaga_excepcion(session: Session) -> None:
    prov = _ProveedorFalso(falla=True)
    # No debe lanzar: degrada a no_disponible sin romper el flujo.
    resultado = CapaIntel().consultar(session, prov, "1.2.3.4", "ip")
    assert resultado.origen == ORIGEN_NO_DISPONIBLE


def test_nucleo_opera_sin_red() -> None:
    # Piezas del núcleo, todas puras (sin sockets): política, catálogo B, envoltorio.
    politica = MotorPoliticas()
    assert politica.evaluar("search_rag").permitido is True
    assert politica.evaluar("block_ip").permitido is False  # acción mutante denegada

    ref = referencia("block_ip", ip="1.2.3.4")
    assert '"block_ip"' in ref and "1.2.3.4" in ref

    envuelto = envolver_no_confiable("dato externo")
    assert "dato externo" in envuelto
