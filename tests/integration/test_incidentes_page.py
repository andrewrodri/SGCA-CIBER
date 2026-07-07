"""Integración básica de las páginas de incidentes del analista.

- Las páginas (lista y detalle) se construyen sin error.
- ``IncidentesState`` consume el servicio sobre una BD temporal (repuntando el
  motor global, igual que en ``test_persistencia_chat``): la lista refleja lo
  creado y los filtros se aplican; el detalle carga el incidente y sus IoCs.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from unittest.mock import patch

import pytest
import reflex as rx
from sqlmodel import Session, select

from scripts.sembrar_base import sembrar
from sgca.agent.triaje import PasoSugerido
from sgca.core.config import config
from sgca.core.database import crear_engine, crear_esquema, get_session
from sgca.models import Usuario
from sgca.models.enums import EstadoMitigacion
from sgca.pages.incidentes import incidentes_detalle_page, incidentes_lista_page
from sgca.services.auditoria import Accion, registrar
from sgca.services.incidentes import archivar_incidente, crear_incidente, crear_ioc
from sgca.services.mitigaciones import persistir_plan
from sgca.state.incidentes import IncidentesState


@pytest.fixture
def bd_temp(tmp_path: Path) -> Iterator[int]:
    """Motor temporal, sembrado y repuntado; devuelve el id del actor."""
    eng = crear_engine(tmp_path / "incidentes_page.db")
    crear_esquema(eng)
    with Session(eng) as s:
        sembrar(s)
        s.commit()
        usuario = s.exec(
            select(Usuario).where(Usuario.username == config.admin_username)
        ).one()
        assert usuario.id is not None
        user_id = usuario.id
    with patch("sgca.core.database.engine", eng):
        yield user_id


def _estado() -> IncidentesState:
    return IncidentesState(_reflex_internal_init=True)  # type: ignore[call-arg]


def test_paginas_se_construyen() -> None:
    assert isinstance(incidentes_lista_page(), rx.Component)
    assert isinstance(incidentes_detalle_page(), rx.Component)


def test_cargar_lista_refleja_creados_y_filtra(bd_temp: int) -> None:
    actor_id = bd_temp
    # Sembrar dos incidentes vía el servicio (en la BD temporal repuntada).
    with get_session() as db:
        crear_incidente(
            db,
            actor_id=actor_id,
            title="Phishing dirigido",
            description="correo malicioso",
            severity="alta",
            category="phishing",
            source="correo",
        )
        crear_incidente(
            db,
            actor_id=actor_id,
            title="Escaneo de puertos",
            description="barrido externo",
            severity="baja",
            category="recon",
            source="firewall",
        )

    estado = _estado()
    estado.cargar_lista()
    assert {i.title for i in estado.incidentes} == {
        "Phishing dirigido",
        "Escaneo de puertos",
    }

    # Filtro por severidad: solo el de severidad alta.
    estado.filtro_severidad = "alta"
    estado.cargar_lista()
    assert [i.title for i in estado.incidentes] == ["Phishing dirigido"]


def test_cargar_detalle_incluye_iocs(bd_temp: int) -> None:
    actor_id = bd_temp
    with get_session() as db:
        inc = crear_incidente(
            db,
            actor_id=actor_id,
            title="Malware en endpoint",
            description="detección YARA",
            severity="critica",
            category="malware",
            source="vigilante",
        )
        incidente_id = inc.id
        assert incidente_id is not None
        crear_ioc(
            db,
            incidente_id,
            actor_id=actor_id,
            type="hash",
            value="abc123",
            tlp="red",
            source="vigilante",
        )

    estado = _estado()
    estado.seleccionado_id = incidente_id
    estado.cargar_detalle()

    assert estado.seleccionado is not None
    assert estado.seleccionado.title == "Malware en endpoint"
    assert [c.value for c in estado.iocs] == ["abc123"]


def test_cargar_detalle_incluye_plan_de_mitigacion_y_analisis_del_agente(
    bd_temp: int,
) -> None:
    """Lo que dijo el flujo de mitigación (pasos) y el análisis del agente
    (severidad/recomendación/razonamiento) quedan en el detalle del incidente,
    persistidos por el servicio (no rellenados a mano)."""
    actor_id = bd_temp
    with get_session() as db:
        inc = crear_incidente(
            db,
            actor_id=actor_id,
            title="Ransomware detectado",
            description="cifrado masivo",
            severity="critica",
            category="malware",
            source="vigilante",
        )
        incidente_id = inc.id
        assert incidente_id is not None
        persistir_plan(
            db,
            incidente_id,
            [PasoSugerido(1, "Aislar el equipo.", "[Fuente: IR-01, §3]")],
        )
        registrar(
            db,
            actor_id=actor_id,
            accion=Accion.AGENTE_COMPLETADO,
            entidad="incidente",
            entidad_id=incidente_id,
            detalle={
                "severidad": "critical",
                "recomendacion": "escalar",
                "razonamiento": "Cifrado masivo compatible con ransomware.",
            },
        )

    estado = _estado()
    estado.seleccionado_id = incidente_id
    estado.cargar_detalle()

    assert len(estado.pasos_mitigacion) == 1
    paso = estado.pasos_mitigacion[0]
    assert paso.descripcion == "Aislar el equipo."
    assert paso.status == str(EstadoMitigacion.SUGGESTED)
    assert paso.referencia_fuente == "Fuente: IR-01, §3"

    assert estado.tiene_analisis_agente is True
    assert estado.severidad_agente == "critical"
    assert estado.recomendacion_agente == "escalar"
    assert "ransomware" in estado.razonamiento_agente.lower()


def test_archivar_saca_el_incidente_de_la_lista_por_defecto(bd_temp: int) -> None:
    actor_id = bd_temp
    with get_session() as db:
        inc = crear_incidente(
            db,
            actor_id=actor_id,
            title="Caso cerrado hace tiempo",
            description="ya resuelto",
            severity="baja",
            category="otro",
            source="manual",
        )
        incidente_id = inc.id
        assert incidente_id is not None
        archivar_incidente(db, incidente_id, actor_id=actor_id)

    estado = _estado()
    estado.cargar_lista()
    assert incidente_id not in {i.id for i in estado.incidentes}

    estado.filtro_estado = "archived"
    estado.cargar_lista()
    assert incidente_id in {i.id for i in estado.incidentes}
