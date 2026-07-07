"""Motor de evaluación Sigma en memoria.

Convierte las reglas Sigma **habilitadas** de DETECTION_RULES en evaluadores
ejecutables UNA sola vez (al cargar el motor) y expone ``evaluar(evento)`` que
devuelve las coincidencias de un evento ya normalizado (``{campo: valor}``). El
Vigilante (5.5) es quien normaliza la línea cruda de log a ese diccionario; este
motor NO parsea formatos de log.

Diseño (plan de integración, ):
- **pySigma como backend evaluable propio.** pySigma (dependencia fijada, no
  código vendorizado) parsea cada regla y ``parsed_condition[0].parse()`` entrega
  el árbol booleano ya resuelto (``ConditionAND/OR/NOT`` con hojas
  ``ConditionFieldEqualsValueExpression``). Además normaliza TODOS los
  modificadores (``contains``/``startswith``/``endswith``/``|all``) a patrones
  ``SigmaString`` con comodines, así que el evaluador solo camina el árbol y hace
  match de un patrón contra el valor del campo.
- **Compilación única:** al cargar, cada regla se traduce a un árbol propio de
  nodos con el regex de cada hoja ya compilado. En caliente NO se recompila nada
  (el error común de "compilar dentro del bucle por línea").
- **Degradación honesta:** una regla con un modificador/condición que el motor no
  soporta se OMITE al cargar con una advertencia; nunca se registra media
  detección silenciosa.

SigmaHQ/sigma aporta aquí solo la referencia de formato (``logsource``); no se
incorpora su código. Ver NOTICE.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
)
from sigma.rule import SigmaRule
from sigma.types import SigmaNull, SigmaString, SpecialChars
from sqlmodel import Session, col, select

from sgca.core.config import config
from sgca.models import ReglaDeteccion

log = logging.getLogger(__name__)

# Raíz del repo (este archivo vive en sgca/detection/): para resolver rule_ref.
_RAIZ_REPO = Path(__file__).resolve().parents[2]

# Un evento normalizado: campo -> valor (cadena, número o lista de ellos).
Evento = Mapping[str, object]


class ReglaNoSoportada(Exception):
    """La regla usa una construcción Sigma que este motor no evalúa."""


@dataclass(frozen=True)
class Coincidencia:
    """Resultado de una regla que casó contra un evento."""

    rule_id: int
    severity: str
    raw_match: str  # fragmento del evento que coincidió, truncado


# --------------------------------------------------------------------------- #
# Árbol propio de evaluación (con los regex ya compilados).
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class _Campo:
    """Hoja: el campo ``field`` casa con ``patron`` (o está nulo si ``patron`` None)."""

    field: str
    patron: re.Pattern[str] | None  # None => el campo debe estar ausente/nulo


@dataclass(frozen=True)
class _Y:
    hijos: tuple[_Nodo, ...]


@dataclass(frozen=True)
class _O:
    hijos: tuple[_Nodo, ...]


@dataclass(frozen=True)
class _No:
    hijo: _Nodo


_Nodo = _Campo | _Y | _O | _No


@dataclass(frozen=True)
class _ReglaCompilada:
    rule_id: int
    severity: str
    arbol: _Nodo


def _sigmastring_a_regex(valor: SigmaString) -> re.Pattern[str]:
    """Traduce un ``SigmaString`` (literales + comodines) a un regex insensible.

    ``.s`` distingue el literal del comodín, así que un ``*`` literal escapado no
    se confunde con ``WILDCARD_MULTI``. El match es de cadena completa
    (``fullmatch``), como la semántica de Sigma.
    """
    partes: list[str] = []
    for pieza in valor.s:
        if pieza is SpecialChars.WILDCARD_MULTI:
            partes.append(".*")
        elif pieza is SpecialChars.WILDCARD_SINGLE:
            partes.append(".")
        else:
            partes.append(re.escape(str(pieza)))
    return re.compile("".join(partes), re.IGNORECASE | re.DOTALL)


def _compilar_hoja(field: str | None, valor: object) -> _Campo:
    """Compila una hoja ``campo = valor`` a un ``_Campo`` con su regex."""
    if field is None:
        raise ReglaNoSoportada("búsqueda por palabra clave (sin campo) no soportada")
    if isinstance(valor, SigmaString):
        return _Campo(field, _sigmastring_a_regex(valor))
    if isinstance(valor, SigmaNull):
        return _Campo(field, None)
    # Números/booleanos: igualdad exacta como cadena (regex literal).
    plano = valor.to_plain() if hasattr(valor, "to_plain") else valor
    if isinstance(plano, (int, float, bool)):
        return _Campo(field, re.compile(re.escape(str(plano)), re.IGNORECASE))
    raise ReglaNoSoportada(f"valor de tipo {type(valor).__name__} no soportado")


def _compilar_arbol(nodo: object) -> _Nodo:
    """Traduce el árbol de condición de pySigma a nuestro árbol de evaluación."""
    if isinstance(nodo, ConditionAND):
        return _Y(tuple(_compilar_arbol(a) for a in nodo.args))
    if isinstance(nodo, ConditionOR):
        return _O(tuple(_compilar_arbol(a) for a in nodo.args))
    if isinstance(nodo, ConditionNOT):
        return _No(_compilar_arbol(nodo.args[0]))
    if isinstance(nodo, ConditionFieldEqualsValueExpression):
        return _compilar_hoja(nodo.field, nodo.value)
    raise ReglaNoSoportada(f"nodo {type(nodo).__name__} no soportado")


def _compilar_regla(texto_yaml: str) -> _Nodo:
    """Parsea una regla Sigma con pySigma y compila su condición a nuestro árbol."""
    regla = SigmaRule.from_yaml(texto_yaml)
    condiciones = regla.detection.parsed_condition
    if len(condiciones) != 1:
        raise ReglaNoSoportada("la regla no tiene exactamente una condición")
    return _compilar_arbol(condiciones[0].parse())


# --------------------------------------------------------------------------- #
# Evaluación de un evento contra el árbol compilado.
# --------------------------------------------------------------------------- #
def _valores(evento: Evento, field: str) -> list[str]:
    """Devuelve los valores del campo como lista de cadenas (o vacío si ausente)."""
    valor = evento.get(field)
    if valor is None:
        return []
    if isinstance(valor, (list, tuple)):
        return [str(v) for v in valor]
    return [str(valor)]


def _casa(nodo: _Nodo, evento: Evento) -> bool:
    """Evalúa recursivamente el árbol contra el evento."""
    if isinstance(nodo, _Y):
        return all(_casa(h, evento) for h in nodo.hijos)
    if isinstance(nodo, _O):
        return any(_casa(h, evento) for h in nodo.hijos)
    if isinstance(nodo, _No):
        return not _casa(nodo.hijo, evento)
    # _Campo
    valores = _valores(evento, nodo.field)
    if nodo.patron is None:  # SigmaNull: el campo debe estar ausente o vacío
        return valores == [] or valores == [""]
    return any(nodo.patron.fullmatch(v) for v in valores)


def _truncar(texto: str, limite: int) -> str:
    """Trunca ``texto`` a ``limite`` caracteres, marcando el recorte."""
    if len(texto) <= limite:
        return texto
    return texto[:limite] + "…[truncado]"


class MotorSigma:
    """Evaluador de reglas Sigma ya compiladas contra eventos normalizados."""

    def __init__(
        self, reglas: Sequence[_ReglaCompilada], *, limite_raw_match: int
    ) -> None:
        self._reglas = tuple(reglas)
        self._limite = limite_raw_match

    @property
    def num_reglas(self) -> int:
        return len(self._reglas)

    def evaluar(self, evento: Evento) -> list[Coincidencia]:
        """Devuelve las coincidencias del evento (una por regla que casa)."""
        raw = _truncar(
            json.dumps(dict(evento), ensure_ascii=False, default=str), self._limite
        )
        return [
            Coincidencia(r.rule_id, r.severity, raw)
            for r in self._reglas
            if _casa(r.arbol, evento)
        ]


def cargar_motor(
    session: Session,
    *,
    raiz: Path = _RAIZ_REPO,
    limite_raw_match: int | None = None,
) -> MotorSigma:
    """Carga y compila UNA vez las reglas Sigma habilitadas de DETECTION_RULES.

    Una regla que no parsea o usa una construcción no soportada se OMITE con una
    advertencia (el resto sigue). ``rule_ref`` se resuelve contra ``raiz``.
    """
    limite = limite_raw_match if limite_raw_match is not None else config.raw_match_max
    filas = session.exec(
        select(ReglaDeteccion).where(
            col(ReglaDeteccion.type) == "sigma",
            col(ReglaDeteccion.enabled).is_(True),
        )
    ).all()

    compiladas: list[_ReglaCompilada] = []
    for fila in filas:
        assert fila.id is not None
        ruta = (raiz / fila.rule_ref).resolve()
        try:
            arbol = _compilar_regla(ruta.read_text(encoding="utf-8"))
        except Exception as exc:
            log.warning("Regla Sigma omitida (%s): %s", fila.rule_ref, exc)
            continue
        compiladas.append(_ReglaCompilada(fila.id, fila.severity, arbol))

    log.info(
        "Motor Sigma cargado: %d/%d reglas compiladas", len(compiladas), len(filas)
    )
    return MotorSigma(compiladas, limite_raw_match=limite)
