"""Pruebas del catálogo de herramientas del agente (, v1.3).

Verifican el criterio de aceptación: el catálogo contiene EXACTAMENTE las siete
herramientas canónicas, todas de solo lectura y ninguna acción que modifique
producción; y que el esquema de tool-calling se infiere bien de las firmas.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

import pytest
from sqlmodel import Session, select

from scripts.sembrar_base import sembrar
from sgca.agent import herramientas
from sgca.agent.herramientas import (
    NOMBRES_CANONICOS,
    catalogo,
    esquema_tool_calling,
    obtener,
    validar_catalogo,
)
from sgca.core.config import config
from sgca.core.database import crear_engine, crear_esquema
from sgca.models import (
    AlertaAgente,
    FuenteLog,
    Incidente,
    Ioc,
    RegistroAuditoria,
    ReglaDeteccion,
    Usuario,
)

_ESPERADAS = {
    "search_rag",
    "lookup_ioc",
    "get_history",
    "query_threat_intel",
    "get_alert_context",
    "lookup_detection_rule",
    "search_audit",
}


def test_catalogo_es_exactamente_las_siete() -> None:
    nombres = {h.nombre for h in catalogo()}
    assert nombres == _ESPERADAS
    assert len(catalogo()) == 7
    assert NOMBRES_CANONICOS == _ESPERADAS


def test_todas_son_solo_lectura() -> None:
    assert all(h.solo_lectura for h in catalogo())


def test_no_hay_herramientas_de_ejecucion() -> None:
    """Ningún nombre del catálogo sugiere una acción mutante sobre producción."""
    verbos_ejecucion = (
        "execute",
        "run",
        "block",
        "disable",
        "delete",
        "isolate",
        "write",
        "create",
        "update",
    )
    for h in catalogo():
        assert not any(v in h.nombre.lower() for v in verbos_ejecucion)


def test_validar_catalogo_no_lanza() -> None:
    validar_catalogo()  # el catálogo real cumple el contrato


def test_esquema_tool_calling_bien_formado() -> None:
    esquemas = esquema_tool_calling()
    assert len(esquemas) == 7
    for esq in esquemas:
        assert esq["type"] == "function"
        fn = esq["function"]
        assert fn["name"] in _ESPERADAS
        assert isinstance(fn["description"], str) and fn["description"]
        params = fn["parameters"]
        assert params["type"] == "object"
        assert isinstance(params["properties"], dict)
        assert isinstance(params["required"], list)


def test_search_rag_infiere_requeridos_y_tipos() -> None:
    """``consulta`` (sin default) es requerido y string; ``k`` (con default) no."""
    h = obtener("search_rag")
    assert h is not None
    esquema = h.esquema()["function"]
    props = esquema["parameters"]["properties"]  # type: ignore[index]
    requeridos = esquema["parameters"]["required"]  # type: ignore[index]
    assert props["consulta"]["type"] == "string"
    assert props["k"]["type"] == "integer"
    assert "consulta" in requeridos
    assert "k" not in requeridos


# --------------------------------------------------------------------------- #
# Cuerpos conectados: cada herramienta devuelve un diccionario estructurado.
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class _Semilla:
    """Identificadores de los datos sembrados para las pruebas de herramientas."""

    incidente_id: int
    incidente_relacionado_id: int
    alerta_id: int
    regla_id: int


@pytest.fixture
def datos(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> _Semilla:
    """Siembra una base temporal y redirige ``get_session`` de la herramienta a ella.

    Las herramientas abren su propia sesión con ``get_session`` (motor global);
    el test la sustituye por una que apunta al motor temporal, así el cableado
    real corre contra datos controlados sin tocar la base de producción.
    """
    eng = crear_engine(tmp_path / "herramientas.db")
    crear_esquema(eng)
    with Session(eng) as s:
        sembrar(s)
        s.commit()
        admin = s.exec(
            select(Usuario).where(Usuario.username == config.admin_username)
        ).one()
        assert admin.id is not None

        inc = Incidente(
            title="Cifrado masivo de archivos",
            description="Posible ransomware en el host WS-07.",
            severity="high",
            status="open",
            category="malware",
            created_by=admin.id,
            source="consola",
        )
        inc_rel = Incidente(
            title="Ejecutable sospechoso previo",
            description="Caso anterior de la misma familia.",
            severity="medium",
            status="closed",
            category="malware",
            created_by=admin.id,
            source="consola",
        )
        s.add(inc)
        s.add(inc_rel)
        s.commit()
        assert inc.id is not None and inc_rel.id is not None

        s.add(
            Ioc(
                incident_id=inc.id,
                type="ip",
                value="203.0.113.7",
                tlp="AMBER",
                confidence="high",
                is_malicious=True,
                source="vigilante",
            )
        )
        regla = ReglaDeteccion(
            name="Sospecha de ransomware",
            type="sigma",
            rule_ref="rules/sigma/ransomware.yml",
            severity="high",
            mitre_attack="T1486",
            description="Cifrado masivo detectado por patrón Sigma.",
        )
        fuente = FuenteLog(name="edr", path="/var/log/edr.log", format="json")
        s.add(regla)
        s.add(fuente)
        s.commit()
        assert regla.id is not None and fuente.id is not None

        alerta = AlertaAgente(
            rule_id=regla.id,
            log_source_id=fuente.id,
            rule_type="sigma",
            severity="high",
            raw_match="proc=vssadmin delete shadows",
            summary="Posible borrado de shadow copies",
            dedup_hash="abc123",
            count=3,
        )
        s.add(alerta)
        s.add(
            RegistroAuditoria(
                user_id=admin.id,
                action="incidente_creado",
                entity_type="incidente",
                entity_id=inc.id,
            )
        )
        s.commit()
        assert alerta.id is not None
        semilla = _Semilla(
            incidente_id=inc.id,
            incidente_relacionado_id=inc_rel.id,
            alerta_id=alerta.id,
            regla_id=regla.id,
        )

    @contextmanager
    def _sesion_temporal() -> Iterator[Session]:
        with Session(eng) as s:
            yield s

    monkeypatch.setattr(herramientas, "get_session", _sesion_temporal)
    return semilla


def _invocar(nombre: str, **kwargs: object) -> dict[str, object]:
    h = obtener(nombre)
    assert h is not None
    resultado = h.funcion(**kwargs)
    assert isinstance(resultado, dict)
    return resultado


def test_lookup_ioc_devuelve_datos(datos: _Semilla) -> None:
    r = _invocar("lookup_ioc", valor="203.0.113.7")
    assert r["tipo"] == "ip"
    assert r["tlp"] == "AMBER"
    assert r["malicioso"] is True
    assert "ultimo_avistamiento" in r


def test_lookup_ioc_no_registrado(datos: _Semilla) -> None:
    r = _invocar("lookup_ioc", valor="0.0.0.0")
    assert r == {"resultado": "IoC no registrado localmente"}


def test_get_history_encuentra_relacionado(datos: _Semilla) -> None:
    r = _invocar("get_history", incident_id=datos.incidente_id)
    relacionados = r["relacionados"]
    assert isinstance(relacionados, list)
    ids = {fila["id"] for fila in relacionados}
    assert datos.incidente_relacionado_id in ids  # comparte categoría 'malware'


def test_get_alert_context_devuelve_dedup(datos: _Semilla) -> None:
    r = _invocar("get_alert_context", alert_id=datos.alerta_id)
    assert r["dedup_hash"] == "abc123"
    assert r["count"] == 3
    assert "last_seen" in r


def test_lookup_detection_rule_con_mitre(datos: _Semilla) -> None:
    r = _invocar("lookup_detection_rule", rule_id=datos.regla_id)
    assert r["tipo"] == "sigma"
    assert r["mitre_attack"] == "T1486"


def test_search_audit_lista_eventos(datos: _Semilla) -> None:
    r = _invocar("search_audit", incident_id=datos.incidente_id)
    eventos = r["eventos"]
    assert isinstance(eventos, list) and len(eventos) == 1
    assert eventos[0]["accion"] == "incidente_creado"


def test_search_rag_formatea_fragmentos(
    datos: _Semilla, monkeypatch: pytest.MonkeyPatch
) -> None:
    """search_rag adapta la salida del recuperador a un dict de fragmentos citados.

    Se doblan el recuperador y el almacén para no depender de Chroma ni Ollama.
    """
    import sgca.rag.recuperador as recuperador_mod

    def _recuperar_falso(consulta, rol, k, almacen, db, **_):  # type: ignore[no-untyped-def]
        assert rol == "analista"
        return [
            {
                "texto": "Aislar el host y preservar la evidencia.",
                "cita": ("IR-Playbook", "3.2", 0),
                "metadatos": {},
                "distancia": 0.1,
            }
        ]

    monkeypatch.setattr(herramientas, "_almacen", lambda: object())
    monkeypatch.setattr(recuperador_mod, "recuperar", _recuperar_falso)

    r = _invocar("search_rag", consulta="ransomware")
    fragmentos = r["fragmentos"]
    assert isinstance(fragmentos, list) and len(fragmentos) == 1
    assert fragmentos[0]["titulo"] == "IR-Playbook"
    assert fragmentos[0]["seccion"] == "3.2"


def test_query_threat_intel_envuelve_en_dict(
    datos: _Semilla, monkeypatch: pytest.MonkeyPatch
) -> None:
    """query_threat_intel devuelve el veredicto de la capa de intel en un dict."""
    import sgca.intel.consulta as consulta_mod

    monkeypatch.setattr(
        consulta_mod, "enriquecer", lambda *a, **k: "Sin coincidencias locales."
    )
    r = _invocar("query_threat_intel", indicador="203.0.113.7")
    assert r["indicador"] == "203.0.113.7"
    assert r["inteligencia"] == "Sin coincidencias locales."
