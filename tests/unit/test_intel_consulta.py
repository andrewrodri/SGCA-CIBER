"""Pruebas de la orquestación de intel para el agente.

Sin red: proveedores dobles + sesión en memoria. Se verifica que el informe cita
el veredicto cuando hay inteligencia, declara la degradación cuando no la hay, y
funciona offline desde el piso local. También que el nombre de la herramienta
sigue siendo exactamente ``query_threat_intel``.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from sqlmodel import Session

from sgca.core.database import crear_engine, crear_esquema
from sgca.intel.base import CapaIntel
from sgca.intel.consulta import enriquecer, inferir_tipo
from sgca.intel.veredicto import DESCONOCIDO, MALICIOSO


@pytest.fixture
def session(tmp_path: Path) -> Iterator[Session]:
    eng = crear_engine(tmp_path / "intel.db")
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


# --------------------------------------------------------------------------- #
# inferir_tipo.
# --------------------------------------------------------------------------- #
def test_inferir_tipo() -> None:
    assert inferir_tipo("1.2.3.4") == "ip"
    assert inferir_tipo("2001:db8::1") == "ip"
    assert inferir_tipo("http://evil.example/x") == "url"
    assert inferir_tipo("evil.example") == "domain"
    assert inferir_tipo("AS64500") == "asn"
    assert inferir_tipo("d41d8cd98f00b204e9800998ecf8427e") == "hash"  # md5


# --------------------------------------------------------------------------- #
# enriquecer.
# --------------------------------------------------------------------------- #
def test_enriquecer_cita_veredicto_disponible(session: Session) -> None:
    texto = enriquecer(
        "1.2.3.4",
        session=session,
        capa=CapaIntel(),
        local=_Local(DESCONOCIDO),
        online=[_Online(veredicto=MALICIOSO)],
    )
    assert "malicioso" in texto.lower()
    assert "virustotal" in texto
    assert "en vivo" in texto  # cita el origen


def test_enriquecer_declara_degradacion_sin_inteligencia(session: Session) -> None:
    texto = enriquecer(
        "1.2.3.4",
        session=session,
        capa=CapaIntel(),
        local=_Local(DESCONOCIDO),
        online=[_Online(falla=True)],  # cae → no_disponible (sin caché)
    )
    assert "sin inteligencia disponible" in texto.lower()
    assert "continúa el análisis con la información local" in texto.lower()


def test_enriquecer_offline_desde_piso_local(session: Session) -> None:
    # Sin proveedores online y con la red caída: el piso local sigue dando veredicto.
    texto = enriquecer(
        "1.2.3.4",
        session=session,
        capa=CapaIntel(),
        local=_Local(MALICIOSO, fuente="Tor Exit List"),
        online=[],
    )
    assert "malicioso" in texto.lower()
    assert "Tor Exit List" in texto


# --------------------------------------------------------------------------- #
# El nombre canónico de la herramienta no cambia.
# --------------------------------------------------------------------------- #
def test_nombre_de_herramienta_intacto() -> None:
    from sgca.agent.herramientas import NOMBRES_CANONICOS, obtener, validar_catalogo

    validar_catalogo()  # no lanza: sigue siendo exactamente las 7 canónicas
    assert "query_threat_intel" in NOMBRES_CANONICOS
    herramienta = obtener("query_threat_intel")
    assert herramienta is not None
    assert herramienta.solo_lectura is True
