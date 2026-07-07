"""Catálogo declarativo de herramientas del agente (, v1.3).

Las herramientas del agente son TODAS de **solo lectura**: consultan conocimiento,
indicadores, historial, inteligencia, alertas, reglas y auditoría, pero NUNCA
modifican producción (Exclusión #1). Las acciones que tocan producción no son
herramientas del agente: viven en el catálogo de Opción B, fuera del
lazo de razonamiento.

Patrón absorbido de ZAK (``zak/core/tools/substrate.py`` + ``llm_agent.py``,
Apache-2.0, ver NOTICE), adaptado a nuestro stack: un decorador
``@herramienta`` registra cada función en un catálogo único e infiere el esquema
de *tool-calling* (formato OpenAI/Ollama) por introspección de la firma. A
diferencia de ZAK, aquí NO hay herramientas de ejecución ni niveles de autonomía:
el decorador marca cada herramienta como ``solo_lectura=True`` por construcción,
así que el catálogo no puede contener una acción mutante.

Cada herramienta consulta la base con ``get_session`` (solo lectura: únicamente
``select``, jamás ``INSERT/UPDATE/DELETE``) y devuelve un **diccionario de datos
estructurado**; el orquestador lo serializa y lo reinyecta al modelo
delimitado como DATO NO CONFIABLE. ``query_threat_intel`` añade su parte online
tras disyuntor + caché (Fase 6), degradando sin red: el catálogo en sí es local.

Nota: este módulo NO usa ``from __future__ import annotations`` a propósito: la
inferencia del esquema introspecciona las anotaciones de cada herramienta en
tiempo de ejecución, y la importación diferida (PEP 563) las convertiría en
cadenas ('int' en vez de ``int``), rompiendo el mapeo de tipos.
"""

import inspect
from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache
from typing import TYPE_CHECKING

from sqlalchemy import or_
from sqlmodel import col, select

from sgca.core.database import get_session
from sgca.models import (
    AlertaAgente,
    Incidente,
    Ioc,
    RegistroAuditoria,
    ReglaDeteccion,
)

if TYPE_CHECKING:
    from sgca.rag.store import AlmacenVectorial

# Tope de caracteres del fragmento resumido que search_rag devuelve por resultado.
_RESUMEN_MAX = 300

# Mapa de anotaciones Python -> tipos JSON Schema (formato de tool-calling).
_TIPOS_JSON: dict[type, str] = {
    str: "string",
    int: "integer",
    float: "number",
    bool: "boolean",
    list: "array",
    dict: "object",
}

# Parámetros que el ejecutor inyecta y que NO se exponen al LLM.
_PARAMS_INYECTADOS = frozenset({"self", "context", "contexto"})


@dataclass(frozen=True)
class Parametro:
    """Un parámetro de una herramienta, tal como lo ve el LLM."""

    nombre: str
    tipo: str
    requerido: bool


@dataclass(frozen=True)
class Herramienta:
    """Declaración de una herramienta de solo lectura del agente."""

    nombre: str
    descripcion: str
    parametros: tuple[Parametro, ...]
    funcion: Callable[..., dict[str, object]]
    solo_lectura: bool = True

    def esquema(self) -> dict[str, object]:
        """Devuelve el esquema de *tool-calling* (formato OpenAI/Ollama)."""
        propiedades = {
            p.nombre: {"type": p.tipo, "description": f"parámetro {p.nombre}"}
            for p in self.parametros
        }
        requeridos = [p.nombre for p in self.parametros if p.requerido]
        return {
            "type": "function",
            "function": {
                "name": self.nombre,
                "description": self.descripcion,
                "parameters": {
                    "type": "object",
                    "properties": propiedades,
                    "required": requeridos,
                },
            },
        }


# Catálogo único del proceso, indexado por nombre. El registro es idempotente
# (reimportar el módulo no duplica): la última declaración de un nombre gana.
_CATALOGO: dict[str, Herramienta] = {}


def _parametros_de_firma(fn: Callable[..., dict[str, object]]) -> tuple[Parametro, ...]:
    """Infiere los parámetros expuestos al LLM desde la firma de ``fn``.

    Excluye los parámetros inyectados por el ejecutor (``context``); marca como
    requerido el que no tiene valor por defecto. Una anotación desconocida se
    trata como ``string`` (degradación segura, no falla la declaración).
    """
    parametros: list[Parametro] = []
    for nombre, param in inspect.signature(fn).parameters.items():
        if nombre in _PARAMS_INYECTADOS:
            continue
        tipo = _TIPOS_JSON.get(param.annotation, "string")
        requerido = param.default is inspect.Parameter.empty
        parametros.append(Parametro(nombre=nombre, tipo=tipo, requerido=requerido))
    return tuple(parametros)


def herramienta(
    nombre: str, descripcion: str
) -> Callable[[Callable[..., dict[str, object]]], Callable[..., dict[str, object]]]:
    """Registra una función como herramienta de SOLO LECTURA del agente.

    No existe forma de declarar una herramienta de ejecución por este módulo:
    ``solo_lectura`` es siempre ``True``. El esquema de parámetros se infiere de
    la firma de la función.
    """

    def decorador(
        fn: Callable[..., dict[str, object]],
    ) -> Callable[..., dict[str, object]]:
        decl = Herramienta(
            nombre=nombre,
            descripcion=descripcion,
            parametros=_parametros_de_firma(fn),
            funcion=fn,
        )
        _CATALOGO[nombre] = decl
        fn._herramienta = decl  # type: ignore[attr-defined]  # introspección en 4.4
        return fn

    return decorador


@lru_cache(maxsize=1)
def _almacen() -> "AlmacenVectorial":
    """Almacén vectorial del proceso (perezoso: no abre Chroma hasta usarse)."""
    from sgca.rag.store import AlmacenChroma

    return AlmacenChroma()


# --------------------------------------------------------------------------- #
# Las 7 herramientas de SOLO LECTURA (v1.3). Cada una abre su propia sesión con
# ``get_session`` y devuelve un diccionario estructurado; ninguna muta producción.
# --------------------------------------------------------------------------- #
@herramienta(
    "search_rag",
    "Busca en la base de conocimiento (normas ISO, manuales, lecciones) y "
    "devuelve fragmentos pertinentes con su cita de procedencia.",
)
def search_rag(consulta: str, k: int = 3) -> dict[str, object]:
    # Import perezoso: cargar el recuperador arrastra Chroma/embeddings, que no
    # deben cargarse solo por declarar el catálogo (la introspección mira la firma).
    from sgca.rag.recuperador import recuperar

    with get_session() as session:
        resultados = recuperar(consulta, "analista", k, _almacen(), session)
    fragmentos: list[dict[str, object]] = []
    for resultado in resultados:
        titulo, seccion, _indice = resultado["cita"]
        fragmentos.append(
            {
                "titulo": titulo,
                "seccion": seccion,
                "fragmento": str(resultado["texto"])[:_RESUMEN_MAX],
            }
        )
    return {"consulta": consulta, "total": len(fragmentos), "fragmentos": fragmentos}


@herramienta(
    "lookup_ioc",
    "Consulta un indicador de compromiso (IP, dominio, hash, URL) por su valor "
    "y devuelve lo que se sepa de él en los incidentes registrados.",
)
def lookup_ioc(valor: str) -> dict[str, object]:
    with get_session() as session:
        filas = session.exec(
            select(Ioc)
            .where(col(Ioc.value) == valor)
            .order_by(col(Ioc.last_seen).desc())
        ).all()
    if not filas:
        return {"resultado": "IoC no registrado localmente"}
    ioc = filas[0]
    return {
        "valor": valor,
        "tipo": ioc.type,
        "tlp": ioc.tlp,
        "malicioso": ioc.is_malicious,
        "confianza": ioc.confidence,
        "primer_avistamiento": ioc.first_seen.isoformat(),
        "ultimo_avistamiento": ioc.last_seen.isoformat(),
        "incidentes_asociados": len(filas),
    }


@herramienta(
    "get_history",
    "Recupera el historial y el contexto de un incidente (y casos relacionados) "
    "para fundamentar el razonamiento.",
)
def get_history(incident_id: int) -> dict[str, object]:
    with get_session() as session:
        incidente = session.get(Incidente, incident_id)
        if incidente is None:
            return {"resultado": "incidente no encontrado"}
        # IoCs propios -> incidentes que comparten alguno de sus valores.
        propios = session.exec(
            select(Ioc).where(col(Ioc.incident_id) == incident_id)
        ).all()
        valores = [ioc.value for ioc in propios]
        relacionados: set[int] = set()
        if valores:
            comparten = session.exec(
                select(Ioc).where(
                    col(Ioc.value).in_(valores),
                    col(Ioc.incident_id) != incident_id,
                )
            ).all()
            relacionados = {ioc.incident_id for ioc in comparten}
        # Comparten categoría O comparten IoC; los 5 más recientes, excluyéndose.
        condiciones = [col(Incidente.category) == incidente.category]
        if relacionados:
            condiciones.append(col(Incidente.id).in_(relacionados))
        filas = session.exec(
            select(Incidente)
            .where(col(Incidente.id) != incident_id, or_(*condiciones))
            .order_by(col(Incidente.detected_at).desc())
            .limit(5)
        ).all()
        return {
            "incidente": incident_id,
            "categoria": incidente.category,
            "relacionados": [
                {
                    "id": i.id,
                    "titulo": i.title,
                    "severidad": i.severity,
                    "categoria": i.category,
                    "estado": i.status,
                    "detectado": i.detected_at.isoformat(),
                }
                for i in filas
            ],
        }


@herramienta(
    "query_threat_intel",
    "Consulta inteligencia de amenazas sobre un indicador. Lee de la caché local "
    "y, si hay red, enriquece con fuentes externas; sin red, degrada con gracia.",
)
def query_threat_intel(indicador: str) -> dict[str, object]:
    # cableado a la capa de inteligencia. Imports perezosos para no
    # arrastrar la capa al declarar el catálogo. El disyuntor + caché + timeout de
    # ``enriquecer`` garantizan que sin red degrade sin romper el flujo (ADR-005).
    from sgca.intel.base import CapaIntel
    from sgca.intel.consulta import enriquecer, proveedores_online
    from sgca.intel.local import ProveedorLocal

    with get_session() as session:
        texto = enriquecer(
            indicador,
            session=session,
            capa=CapaIntel(),
            local=ProveedorLocal(),
            online=proveedores_online(),
        )
    return {"indicador": indicador, "inteligencia": texto}


@herramienta(
    "get_alert_context",
    "Devuelve la alerta que originó el incidente y su coincidencia cruda "
    "(raw_match) y datos de deduplicación.",
)
def get_alert_context(alert_id: int) -> dict[str, object]:
    with get_session() as session:
        alerta = session.get(AlertaAgente, alert_id)
        if alerta is None:
            return {"resultado": "alerta no encontrada"}
        return {
            "id": alert_id,
            "summary": alerta.summary,
            "severity": alerta.severity,
            "dedup_hash": alerta.dedup_hash,
            "count": alerta.count,
            "last_seen": alerta.last_seen.isoformat(),
            "status": str(alerta.status),
        }


@herramienta(
    "lookup_detection_rule",
    "Devuelve la regla de detección (Sigma/YARA) que disparó la alerta y su "
    "técnica MITRE ATT&CK asociada.",
)
def lookup_detection_rule(rule_id: int) -> dict[str, object]:
    with get_session() as session:
        regla = session.get(ReglaDeteccion, rule_id)
        if regla is None:
            return {"resultado": "regla no encontrada"}
        return {
            "id": rule_id,
            "nombre": regla.name,
            "tipo": regla.type,
            "severidad": regla.severity,
            "mitre_attack": regla.mitre_attack,
            "descripcion": regla.description,
            "habilitada": regla.enabled,
        }


@herramienta(
    "search_audit",
    "Consulta el rastro de auditoría de un incidente (quién hizo qué y cuándo).",
)
def search_audit(incident_id: int) -> dict[str, object]:
    with get_session() as session:
        filas = session.exec(
            select(RegistroAuditoria)
            .where(col(RegistroAuditoria.entity_id) == incident_id)
            .order_by(col(RegistroAuditoria.created_at).desc())
            .limit(10)
        ).all()
        return {
            "incidente": incident_id,
            "total": len(filas),
            "eventos": [
                {
                    "accion": r.action,
                    "entidad": r.entity_type,
                    "actor_id": r.user_id,
                    "fecha": r.created_at.isoformat(),
                }
                for r in filas
            ],
        }


# Nombres canónicos del catálogo: los ÚNICOS válidos en prompts, motor de
# políticas y diagramas. Cualquier divergencia es un error de contrato.
NOMBRES_CANONICOS: frozenset[str] = frozenset(
    {
        "search_rag",
        "lookup_ioc",
        "get_history",
        "query_threat_intel",
        "get_alert_context",
        "lookup_detection_rule",
        "search_audit",
    }
)


def catalogo() -> list[Herramienta]:
    """Devuelve todas las herramientas declaradas (orden de declaración)."""
    return list(_CATALOGO.values())


def obtener(nombre: str) -> Herramienta | None:
    """Devuelve la herramienta de nombre ``nombre`` o ``None`` si no existe."""
    return _CATALOGO.get(nombre)


def esquema_tool_calling() -> list[dict[str, object]]:
    """Esquema de las 7 herramientas en formato OpenAI/Ollama (para 4.4)."""
    return [h.esquema() for h in _CATALOGO.values()]


def validar_catalogo() -> None:
    """Verifica que el catálogo sea EXACTAMENTE las 7 canónicas de solo lectura.

    Barrera de contrato: lanza ``RuntimeError`` si falta o sobra una herramienta,
    o si alguna no es de solo lectura.
    """
    nombres = {h.nombre for h in _CATALOGO.values()}
    if nombres != NOMBRES_CANONICOS:
        faltan = NOMBRES_CANONICOS - nombres
        sobran = nombres - NOMBRES_CANONICOS
        raise RuntimeError(
            f"catálogo de herramientas inválido (faltan={faltan}, sobran={sobran})"
        )
    no_lectura = [h.nombre for h in _CATALOGO.values() if not h.solo_lectura]
    if no_lectura:
        raise RuntimeError(f"herramientas que no son de solo lectura: {no_lectura}")


if __name__ == "__main__":
    # ponytail: autocomprobación de que el catálogo cumple el contrato.
    validar_catalogo()
    assert len(catalogo()) == 7
    assert all(h.solo_lectura for h in catalogo())
    print("catálogo OK:", sorted(NOMBRES_CANONICOS))
