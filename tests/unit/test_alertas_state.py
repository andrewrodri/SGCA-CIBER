"""Pruebas del empuje de alertas en vivo.

Sin navegador ni Ollama: se prueba la unidad de trabajo (consulta de alertas
abiertas + refresco) y el guardián anti-duplicado del poller. El bucle async de
fondo en vivo no se ejecuta aquí (es infraestructura de Reflex); se prueba su
efecto vía ``iniciar``/``_refrescar`` y la bandera de un solo poller por sesión.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from sqlmodel import Session

from sgca.core.database import crear_engine, crear_esquema
from sgca.models import AlertaAgente, FuenteLog, ReglaDeteccion
from sgca.models.enums import EstadoAlerta
from sgca.state.alertas import AlertasState, consultar_abiertas


@pytest.fixture
def session(tmp_path: Path) -> Iterator[Session]:
    eng = crear_engine(tmp_path / "alertas.db")
    crear_esquema(eng)
    with Session(eng) as s:
        # Filas padre para las FK de AGENT_ALERTS (rule_id / log_source_id).
        s.add(ReglaDeteccion(name="r", type="sigma", rule_ref="x", severity="high"))
        s.add(FuenteLog(name="f", path="/x", format="json"))
        s.commit()
        yield s


def _alerta(
    session: Session,
    summary: str,
    *,
    status: EstadoAlerta = EstadoAlerta.NEW,
    count: int = 1,
) -> AlertaAgente:
    a = AlertaAgente(
        rule_id=1,
        log_source_id=1,
        rule_type="sigma",
        severity="high",
        raw_match="{}",
        summary=summary,
        status=status,
        dedup_hash=summary,  # único por prueba
        count=count,
    )
    session.add(a)
    session.commit()
    return a


def _estado() -> AlertasState:
    return AlertasState(_reflex_internal_init=True)  # type: ignore[call-arg]


def _fake_get_session(session: Session):
    @contextmanager
    def _cm() -> Iterator[Session]:
        yield session

    return _cm


# --------------------------------------------------------------------------- #
# Consulta de alertas abiertas.
# --------------------------------------------------------------------------- #
def test_consultar_solo_abiertas_mas_reciente_primero(session: Session) -> None:
    _alerta(session, "vieja")
    _alerta(session, "cerrada", status=EstadoAlerta.DISMISSED)
    _alerta(session, "nueva")

    vistas = consultar_abiertas(session)

    # Solo las abiertas (new/triaged), la más reciente primero.
    assert [v.summary for v in vistas] == ["nueva", "vieja"]


def test_triaged_sigue_visible(session: Session) -> None:
    _alerta(session, "en triaje", status=EstadoAlerta.TRIAGED)
    assert [v.summary for v in consultar_abiertas(session)] == ["en triaje"]


def test_vista_new_expone_incident_id_cero(session: Session) -> None:
    """Una alerta 'new' (sin incidente) expone incident_id 0: la UI muestra
    "Investigar". Una ya triada llevaría su incident_id (>0) y mostraría
    "Ver incidente", evitando re-investigar (que duplicaría los pasos)."""
    _alerta(session, "nueva")
    vista = consultar_abiertas(session)[0]
    assert vista.status == "new"
    assert vista.incident_id == 0


# --------------------------------------------------------------------------- #
# Estado: refresco e inserciones reflejadas.
# --------------------------------------------------------------------------- #
def test_iniciar_refleja_inserciones(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sgca.state.alertas.get_session", _fake_get_session(session))
    _alerta(session, "primera")
    est = _estado()

    AlertasState.iniciar.fn(est)  # type: ignore[attr-defined]

    assert [a.summary for a in est.alertas] == ["primera"]

    # Aparece una alerta nueva; un refresco la refleja sin duplicar.
    _alerta(session, "segunda")
    est._refrescar()
    assert [a.summary for a in est.alertas] == ["segunda", "primera"]


def test_refresco_de_count(session: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sgca.state.alertas.get_session", _fake_get_session(session))
    fila = _alerta(session, "ráfaga", count=1)
    est = _estado()
    est._refrescar()
    assert est.alertas[0].count == 1

    fila.count = 1000  # el Vigilante deduplicó una ráfaga
    session.add(fila)
    session.commit()
    est._refrescar()
    assert est.alertas[0].count == 1000  # el contador late


# --------------------------------------------------------------------------- #
# Guardián anti-duplicado de pollers.
# --------------------------------------------------------------------------- #
def test_guardian_un_solo_poller_por_sesion(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sgca.state.alertas.get_session", _fake_get_session(session))
    est = _estado()

    primero = AlertasState.iniciar.fn(est)  # type: ignore[attr-defined]
    assert primero is not None  # lanzó el poller
    assert est._sondeando is True

    segundo = AlertasState.iniciar.fn(est)  # type: ignore[attr-defined]
    assert segundo is None  # guardián: no lanza un segundo poller


def test_detener_baja_la_bandera(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sgca.state.alertas.get_session", _fake_get_session(session))
    est = _estado()
    AlertasState.iniciar.fn(est)  # type: ignore[attr-defined]
    assert est._sondeando is True

    AlertasState.detener.fn(est)  # type: ignore[attr-defined]
    assert est._sondeando is False
