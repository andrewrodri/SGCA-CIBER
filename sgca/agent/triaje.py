"""Triaje de severidad y generador de planes de mitigación.

Dos responsabilidades, ambas «solo-sugerir» (Exclusión #1): clasificar la
severidad de un caso y redactar un plan de mitigación fundamentado en el RAG.

Severidad — patrón absorbido de ZAK (``zak/agents/vuln_triage/agent.py``,
``_execute_deterministic``, Apache-2.0, ver NOTICE): puntuación compuesta
``base × multiplicador + bonus`` acotada a 10. ZAK combina severidad CVSS ×
criticidad del activo × exploit disponible; aquí se adapta al dominio de
incidentes: base = severidad declarada, multiplicador = confianza del peor IoC
malicioso, bonus = hay un IoC confirmado malicioso. Determinista y testeable sin
LLM, igual que el modo por defecto de ZAK.

Plan — el LLM redacta los pasos, pero la TRAZABILIDAD es determinista: los
procedimientos del RAG llegan numerados y cada paso cita su
procedimiento por índice; la cita se adjunta desde el índice, no se confía en que
el modelo la reproduzca. El caso y los procedimientos entran al prompt envueltos
como DATOS NO CONFIABLES (defensa anti-inyección, STRIDE #1).

Este módulo NO persiste nada: devuelve un ``Plan`` en memoria. Persistir los
pasos como 'suggested' y el flujo de aprobación humana son de la .
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Protocol

from sgca.agent.orquestador import envolver_no_confiable

# Ruta de la instrucción de sistema del generador, versionada como Markdown.
_RUTA_SISTEMA = Path(__file__).resolve().parent / "prompts" / "plan_mitigacion.md"

# Puntuaciones base por severidad declarada (ZAK _SEVERITY_SCORES).
_PUNTUACION_SEVERIDAD: dict[str, float] = {
    "critical": 10.0,
    "high": 7.5,
    "medium": 4.0,
    "low": 1.5,
    "info": 0.5,
}

# Multiplicador por confianza del peor IoC malicioso (ZAK _CRIT_MULT).
_MULT_CONFIANZA: dict[str, float] = {
    "high": 1.5,
    "medium": 1.0,
    "low": 0.7,
}

# Severidad por defecto si la declarada es desconocida (mismo defecto que ZAK).
_BASE_POR_DEFECTO = 4.0
_MULT_POR_DEFECTO = 1.0
# Bonus por IoC confirmado malicioso (análogo al bonus de exploit de ZAK).
_BONUS_MALICIOSO = 2.0

# Umbrales de la puntuación (0-10) a severidad calculada.
_UMBRAL_CRITICAL = 8.0
_UMBRAL_HIGH = 6.0
_UMBRAL_MEDIUM = 3.0

# Una acción del plan: [P<n>] descripción.
_PATRON_PASO = re.compile(r"^\s*\[P(\d+)\]\s*(.+?)\s*$")


@lru_cache(maxsize=1)
def _cargar_sistema() -> str:
    """Lee la instrucción de sistema una sola vez (texto plano, cacheado)."""
    return _RUTA_SISTEMA.read_text(encoding="utf-8")


class SenalIoc(Protocol):
    """Lo que el triaje necesita de un IoC (lo cumple ``models.Ioc``)."""

    is_malicious: bool
    confidence: str | None


class GeneradorTexto(Protocol):
    """Interfaz mínima de generación (la cumple ``ClienteLLM``; doblable en pruebas)."""

    def generar(
        self,
        prompt: str,
        *,
        sistema: str | None = None,
        historial: list[dict[str, str]] | None = None,
    ) -> str: ...


@dataclass(frozen=True)
class Triaje:
    """Resultado del triaje determinista de un caso."""

    severidad: str  # critical | high | medium | low (calculada)
    puntuacion: float  # 0-10
    recomendacion: str  # "inmediata" | "programada"


@dataclass(frozen=True)
class Procedimiento:
    """Fragmento de procedimiento recuperado del RAG, con su cita ya formateada."""

    texto: str
    cita: str  # p. ej. "[Fuente: ISO-27001-ES, §A.16.1]"


@dataclass(frozen=True)
class PasoSugerido:
    """Un paso del plan: nace para persistirse como 'suggested'."""

    orden: int
    descripcion: str
    cita: str


@dataclass(frozen=True)
class Plan:
    """Plan de mitigación completo: triaje + pasos citados + texto del razonamiento."""

    triaje: Triaje
    pasos: tuple[PasoSugerido, ...]
    razonamiento: str


def _a_severidad(puntuacion: float) -> str:
    """Traduce la puntuación (0-10) a la severidad calculada."""
    if puntuacion >= _UMBRAL_CRITICAL:
        return "critical"
    if puntuacion >= _UMBRAL_HIGH:
        return "high"
    if puntuacion >= _UMBRAL_MEDIUM:
        return "medium"
    return "low"


def clasificar(severidad_base: str, iocs: Iterable[SenalIoc]) -> Triaje:
    """Calcula la severidad de un caso de forma determinista (fórmula ZAK).

    ``severidad_base`` es la severidad declarada del incidente; el agente la
    refina según los IoCs: un indicador confirmado malicioso de alta confianza
    eleva la severidad por encima de la declarada.
    """
    iocs = list(iocs)
    base = _PUNTUACION_SEVERIDAD.get(severidad_base.lower(), _BASE_POR_DEFECTO)

    confianzas = [
        ioc.confidence.lower() for ioc in iocs if ioc.is_malicious and ioc.confidence
    ]
    mult = max(
        (_MULT_CONFIANZA.get(c, _MULT_POR_DEFECTO) for c in confianzas),
        default=_MULT_POR_DEFECTO,
    )
    bonus = _BONUS_MALICIOSO if any(ioc.is_malicious for ioc in iocs) else 0.0

    puntuacion = round(min(base * mult + bonus, 10.0), 2)
    recomendacion = "inmediata" if puntuacion >= _UMBRAL_CRITICAL else "programada"
    return Triaje(_a_severidad(puntuacion), puntuacion, recomendacion)


def _bloque_procedimientos(procedimientos: Sequence[Procedimiento]) -> str:
    """Numera los procedimientos y los envuelve como DATO NO CONFIABLE."""
    lineas = [
        f"[P{indice}] {proc.texto}"
        for indice, proc in enumerate(procedimientos, start=1)
    ]
    return envolver_no_confiable("\n".join(lineas))


def _parsear_pasos(
    texto: str, procedimientos: Sequence[Procedimiento]
) -> tuple[PasoSugerido, ...]:
    """Extrae los pasos ``[P<n>] descripción`` del texto del modelo.

    La cita se toma del procedimiento ``n`` (trazabilidad determinista); las
    líneas sin el formato ``[P<n>]`` se ignoran (p. ej. notas del modelo). Un
    índice fuera de rango usa una cita de respaldo en vez de fallar.
    """
    pasos: list[PasoSugerido] = []
    for linea in texto.splitlines():
        coincidencia = _PATRON_PASO.match(linea)
        if coincidencia is None:
            continue
        indice = int(coincidencia.group(1)) - 1
        descripcion = coincidencia.group(2).strip()
        if 0 <= indice < len(procedimientos):
            cita = procedimientos[indice].cita
        else:
            cita = "[Fuente: no especificada]"
        pasos.append(PasoSugerido(len(pasos) + 1, descripcion, cita))
    return tuple(pasos)


class GeneradorPlan:
    """Genera un plan de mitigación: severidad determinista + pasos citados.

    ``llm`` se inyecta en pruebas; por defecto usa el LLM local. Los
    procedimientos se recuperan aparte (``recuperador``, ) y se pasan a
    ``generar``, manteniendo este módulo desacoplado de la base vectorial.
    """

    def __init__(self, *, llm: GeneradorTexto | None = None) -> None:
        if llm is not None:
            self._llm: GeneradorTexto = llm
        else:
            from sgca.agent.cliente_llm import ClienteLLM

            self._llm = ClienteLLM()

    def generar(
        self,
        *,
        severidad_base: str,
        descripcion_caso: str,
        iocs: Iterable[SenalIoc],
        procedimientos: Sequence[Procedimiento],
        contexto_investigacion: str | None = None,
    ) -> Plan:
        """Produce el ``Plan`` para un caso, fundamentado en ``procedimientos``.

        La severidad es determinista; los pasos los redacta el LLM citando los
        procedimientos numerados. El caso y los procedimientos entran al prompt
        delimitados como DATOS NO CONFIABLES.

        ``contexto_investigacion`` es el resumen de la fase preliminar del agente
        (``Orquestador.razonar``): historial relacionado, normas del RAG y técnica
        MITRE de la regla. Se inyecta como DATO NO CONFIABLE para enriquecer el
        prompt sin alterar la severidad calculada.
        """
        triaje = clasificar(severidad_base, iocs)

        secciones = [
            f"Caso a mitigar (severidad calculada: {triaje.severidad}):",
            envolver_no_confiable(descripcion_caso),
        ]
        if contexto_investigacion:
            secciones += [
                "",
                "Contexto de la investigación previa del agente (solo lectura):",
                envolver_no_confiable(contexto_investigacion),
            ]
        secciones += [
            "",
            "Procedimientos disponibles (numerados):",
            _bloque_procedimientos(procedimientos),
            "",
            "Redacta el plan de mitigación: una acción por línea con el formato "
            "[P<n>] <acción>, en orden de ejecución.",
        ]
        prompt = "\n".join(secciones)
        razonamiento = self._llm.generar(prompt, sistema=_cargar_sistema())
        pasos = _parsear_pasos(razonamiento, procedimientos)
        return Plan(triaje=triaje, pasos=pasos, razonamiento=razonamiento)


def procedimientos_desde_recuperador(
    resultados: Iterable[dict[str, object]],
) -> tuple[Procedimiento, ...]:
    """Adapta la salida de ``rag.recuperador.recuperar`` a ``Procedimiento``.

    Cada resultado trae ``texto`` y ``cita`` = ``(titulo, seccion, indice)``; se
    formatea la cita con el mismo formato que el chatbot: ``[Fuente: <doc>, §<sec>]``.
    """
    procedimientos: list[Procedimiento] = []
    for resultado in resultados:
        texto = str(resultado.get("texto", ""))
        cita_cruda = resultado.get("cita")
        if isinstance(cita_cruda, tuple) and len(cita_cruda) >= 2:
            titulo, seccion = cita_cruda[0], cita_cruda[1]
            cita = f"[Fuente: {titulo}, §{seccion}]"
        else:
            cita = "[Fuente: no especificada]"
        procedimientos.append(Procedimiento(texto=texto, cita=cita))
    return tuple(procedimientos)
