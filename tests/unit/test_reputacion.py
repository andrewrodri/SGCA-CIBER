"""Pruebas de la reputación estructurada de la búsqueda manual (Consola).

Variante estructurada de ``enriquecer`` para la barra de búsqueda: combina el piso
local (offline) con proveedores online envueltos por ``CapaIntel`` y devuelve un
veredicto por fuente + el combinado. Sin red: proveedores dobles + sesión en
memoria. Se verifica el combinado, la degradación honesta y el piso local offline.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from sqlmodel import Session

from sgca.core.database import crear_engine, crear_esquema
from sgca.intel.base import CapaIntel
from sgca.intel.consulta import reputacion
from sgca.intel.veredicto import DESCONOCIDO, MALICIOSO, SOSPECHOSO


@pytest.fixture
def session(tmp_path: Path) -> Iterator[Session]:
    eng = crear_engine(tmp_path / "rep.db")
    crear_esquema(eng)
    with Session(eng) as s:
        yield s


class _Local:
    """Piso local doble: devuelve un veredicto fijo (sin red)."""

    def __init__(self, veredicto: str, fuente: str = "Spamhaus DROP") -> None:
        self._v = veredicto
        self._f = fuente

    nombre = "local"

    @property
    def habilitado(self) -> bool:
        return True

    def consultar(self, indicador: str, tipo: str, *, timeout: float) -> dict[str, Any]:
        return {"veredicto": self._v, "fuente": self._f, "detalle": {}}


class _Online:
    """Proveedor online doble: da un veredicto o falla."""

    def __init__(
        self,
        *,
        nombre: str = "virustotal",
        veredicto: str = MALICIOSO,
        falla: bool = False,
    ) -> None:
        self._nombre = nombre
        self._v = veredicto
        self.falla = falla

    @property
    def nombre(self) -> str:
        return self._nombre

    @property
    def habilitado(self) -> bool:
        return True

    def consultar(self, indicador: str, tipo: str, *, timeout: float) -> dict[str, Any]:
        if self.falla:
            raise TimeoutError("proveedor caído")
        return {"veredicto": self._v, "fuente": self._nombre, "detalle": {}}


def test_combina_el_veredicto_mas_grave(session: Session) -> None:
    """El combinado es el más grave presente; cada fuente aporta su fila."""
    rep = reputacion(
        "1.2.3.4",
        session=session,
        capa=CapaIntel(),
        local=_Local(SOSPECHOSO, fuente="Tor Exit List"),
        online=[_Online(veredicto=MALICIOSO)],
    )
    assert rep.tipo == "ip"
    assert rep.veredicto == MALICIOSO  # gana el más grave (online)
    nombres = {f.nombre for f in rep.fuentes}
    assert nombres == {"Tor Exit List", "virustotal"}
    vt = next(f for f in rep.fuentes if f.nombre == "virustotal")
    assert vt.veredicto == MALICIOSO
    assert vt.origen == "en vivo"  # cita el origen


def test_degrada_sin_romper_cuando_online_cae(session: Session) -> None:
    """Un proveedor caído no lanza: aparece como 'sin inteligencia', gana el local."""
    rep = reputacion(
        "9.9.9.9",
        session=session,
        capa=CapaIntel(),
        local=_Local(MALICIOSO, fuente="abuse.ch Feodo Tracker"),
        online=[_Online(falla=True)],
    )
    assert rep.veredicto == MALICIOSO  # el piso local mantiene el veredicto
    caido = next(f for f in rep.fuentes if f.nombre == "virustotal")
    assert caido.veredicto == DESCONOCIDO
    assert caido.origen == "sin inteligencia"


def test_offline_sin_coincidencia_es_desconocido(session: Session) -> None:
    """Sin online y con miss local: combinado 'desconocido' (ausencia ≠ limpio)."""
    rep = reputacion(
        "10.0.0.1",
        session=session,
        capa=CapaIntel(),
        local=_Local(DESCONOCIDO),
        online=[],
    )
    assert rep.veredicto == DESCONOCIDO
    assert rep.fuentes == []  # el local en miss no ensucia la lista de fuentes
