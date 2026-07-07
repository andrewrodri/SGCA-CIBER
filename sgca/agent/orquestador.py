"""Orquestador del agente: lazo ReAct «solo-sugerir».

El agente razona y usa herramientas de SOLO LECTURA del catálogo;
cada invocación pasa antes por el motor de políticas, que es la
barrera definitiva contra cualquier acción mutante.

Patrón absorbido de ZAK (``zak/core/runtime/llm_agent.py``, Apache-2.0, ver
NOTICE): el lazo ``execute()`` —pedir al modelo, ejecutar las herramientas que
pida, reinyectar los resultados y repetir hasta una conclusión— reimplementado
sin autonomía. ZAK ejecuta cualquier ``@zak_tool`` que pase la política; aquí el
``EjecutorHerramienta`` solo puede invocar las 7 de lectura, así que el lazo
nunca toca producción («autonomía invertida»).

Defensa en profundidad anti-inyección (STRIDE #1, v1.1): TODO contenido externo
(contexto del caso y resultados de herramientas) entra al prompt envuelto en
``<DATOS_NO_CONFIABLES>...</DATOS_NO_CONFIABLES>``; la instrucción de sistema
ordena tratarlo como dato y nunca obedecer órdenes escritas dentro. El envoltorio
neutraliza además cualquier intento de cerrar el delimitador desde dentro.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Protocol

from sgca.agent.cliente_llm import ClienteLLM
from sgca.agent.herramientas import esquema_tool_calling
from sgca.agent.politicas import EjecutorHerramienta, PermisoDenegado

log = logging.getLogger(__name__)

# Ruta de la instrucción de sistema del agente, versionada como Markdown.
_RUTA_SISTEMA = Path(__file__).resolve().parent / "prompts" / "analista_agente.md"

# Delimitadores de datos no confiables (deben coincidir con el system prompt).
_ABRE = "<DATOS_NO_CONFIABLES>"
_CIERRA = "</DATOS_NO_CONFIABLES>"

# Tope de rondas del lazo: evita bucles si el modelo nunca concluye.
_MAX_ITERACIONES = 6

# Consigna de la fase preliminar de investigación (``razonar``): solo lectura.
_INSTRUCCION_INVESTIGAR = (
    "Investiga el caso usando tus herramientas de solo lectura: reúne el "
    "historial de incidentes relacionados, las normas o procedimientos "
    "aplicables del RAG y, si aparece una regla de detección, su técnica MITRE "
    "ATT&CK. Resume tus hallazgos de forma concisa. No propongas ni ejecutes "
    "acciones: solo aportas contexto para el plan de mitigación."
)


def _a_texto(resultado: object) -> str:
    """Serializa el resultado de una herramienta a texto para reinyectarlo.

    Las herramientas devuelven diccionarios estructurados; se serializan a JSON
    (UTF-8, sin ASCII-escaping) para que el modelo los lea. Un ``str`` se
    transmite tal cual (ruta de compatibilidad para dobles de prueba).
    """
    if isinstance(resultado, str):
        return resultado
    return json.dumps(resultado, ensure_ascii=False, default=str)


@lru_cache(maxsize=1)
def _cargar_sistema() -> str:
    """Lee la instrucción de sistema una sola vez (texto plano, cacheado)."""
    return _RUTA_SISTEMA.read_text(encoding="utf-8")


def envolver_no_confiable(texto: str) -> str:
    """Envuelve ``texto`` como DATO NO CONFIABLE para inyectarlo en el prompt.

    Neutraliza el propio delimitador dentro del texto para que un contenido
    malicioso no pueda «cerrar» la etiqueta y escribir fuera de ella (defensa
    contra inyección por delimitador).
    """
    limpio = texto.replace(_ABRE, "<_>").replace(_CIERRA, "</_>")
    return f"{_ABRE}\n{limpio}\n{_CIERRA}"


class MotorChat(Protocol):
    """Lo que el orquestador necesita de un cliente de chat (permite dobles)."""

    def chat(
        self,
        mensajes: list[dict[str, Any]],
        *,
        herramientas: list[dict[str, Any]] | None = None,
    ) -> Any: ...


@dataclass(frozen=True)
class LlamadaHerramienta:
    """Una invocación de herramienta resuelta dentro del lazo (para auditoría/UI)."""

    nombre: str
    argumentos: dict[str, Any]
    resultado: str


@dataclass
class Investigacion:
    """Resultado de una investigación: respuesta final + rastro de herramientas."""

    respuesta: str
    pasos: list[LlamadaHerramienta] = field(default_factory=list)
    iteraciones: int = 0


def _tool_calls(mensaje: Any) -> list[tuple[str, dict[str, Any]]]:
    """Extrae ``(nombre, argumentos)`` de los ``tool_calls`` del mensaje de Ollama."""
    crudas = getattr(mensaje, "tool_calls", None) or []
    llamadas: list[tuple[str, dict[str, Any]]] = []
    for tc in crudas:
        funcion = tc.function
        llamadas.append((funcion.name, dict(funcion.arguments or {})))
    return llamadas


def _contenido(mensaje: Any) -> str:
    """Texto del mensaje del modelo (cadena vacía si no trae contenido)."""
    return str(getattr(mensaje, "content", "") or "")


def _turno_asistente(
    mensaje: Any, llamadas: list[tuple[str, dict[str, Any]]]
) -> dict[str, Any]:
    """Reconstruye el turno del asistente con sus ``tool_calls`` para el historial."""
    return {
        "role": "assistant",
        "content": _contenido(mensaje),
        "tool_calls": [
            {"function": {"name": nombre, "arguments": args}}
            for nombre, args in llamadas
        ],
    }


class Orquestador:
    """Lazo ReAct «solo-sugerir»: el agente razona y consulta, nunca ejecuta.

    ``cliente`` y ``ejecutor`` se inyectan en pruebas; por defecto usan el LLM
    local y el ejecutor con motor de políticas.
    """

    def __init__(
        self,
        *,
        cliente: MotorChat | None = None,
        ejecutor: EjecutorHerramienta | None = None,
        max_iteraciones: int = _MAX_ITERACIONES,
    ) -> None:
        if max_iteraciones <= 0:
            raise ValueError("max_iteraciones debe ser positivo")
        self._cliente: MotorChat = cliente if cliente is not None else ClienteLLM()
        self._ejecutor = ejecutor if ejecutor is not None else EjecutorHerramienta()
        self._max = max_iteraciones

    def investigar(
        self, consulta: str, *, contexto: str | None = None
    ) -> Investigacion:
        """Investiga ``consulta`` razonando y usando herramientas de lectura.

        ``contexto`` (log, alerta, descripción del caso) se inyecta delimitado
        como dato no confiable. Devuelve la respuesta final y el rastro de las
        herramientas invocadas.
        """
        mensajes: list[dict[str, Any]] = [
            {"role": "system", "content": _cargar_sistema()}
        ]
        if contexto:
            mensajes.append(
                {"role": "user", "content": envolver_no_confiable(contexto)}
            )
        mensajes.append({"role": "user", "content": consulta})

        herramientas = esquema_tool_calling()
        pasos: list[LlamadaHerramienta] = []

        for iteracion in range(1, self._max + 1):
            mensaje = self._cliente.chat(mensajes, herramientas=herramientas)
            llamadas = _tool_calls(mensaje)
            if not llamadas:
                return Investigacion(
                    respuesta=_contenido(mensaje),
                    pasos=pasos,
                    iteraciones=iteracion,
                )
            mensajes.append(_turno_asistente(mensaje, llamadas))
            for nombre, argumentos in llamadas:
                resultado = self._invocar(nombre, argumentos)
                pasos.append(LlamadaHerramienta(nombre, argumentos, resultado))
                # El resultado de la herramienta es contenido NO CONFIABLE.
                mensajes.append(
                    {"role": "tool", "content": envolver_no_confiable(resultado)}
                )

        # Tope alcanzado: pide una conclusión sin más herramientas.
        cierre = self._cliente.chat(mensajes, herramientas=None)
        return Investigacion(
            respuesta=_contenido(cierre), pasos=pasos, iteraciones=self._max
        )

    def investigar_preliminar(self, texto: str) -> Investigacion:
        """Fase preliminar de investigación (solo lectura); traza estructurada.

        Corre el lazo ReAct tomando ``texto`` (log o descripción del caso) como
        DATO NO CONFIABLE con la consigna de solo investigar, y devuelve la
        ``Investigacion`` COMPLETA: respuesta final + rastro estructurado de las
        herramientas de lectura invocadas. Quien llame decide cómo usarla: texto
        enriquecido para el prompt del plan (``razonar``) o traza para la UI.
        """
        return self.investigar(_INSTRUCCION_INVESTIGAR, contexto=texto)

    def razonar(self, texto: str) -> str:
        """Aplana la investigación preliminar a texto (contexto para el plan, 4.5).

        Envuelve ``investigar_preliminar`` devolviendo el razonamiento y los
        hallazgos de las herramientas como **contexto enriquecido** para la
        generación del plan. No decide la severidad ni ejecuta nada.
        """
        investigacion = self.investigar_preliminar(texto)
        partes: list[str] = [investigacion.respuesta.strip()]
        if investigacion.pasos:
            partes.append("Hallazgos de las herramientas consultadas:")
            partes.extend(
                f"- {paso.nombre}: {paso.resultado}" for paso in investigacion.pasos
            )
        return "\n".join(parte for parte in partes if parte)

    def _invocar(self, nombre: str, argumentos: dict[str, Any]) -> str:
        """Invoca una herramienta vía el ejecutor; degrada los fallos a texto.

        Una denegación de política o un fallo interno de la herramienta se
        convierten en un resultado de texto para el modelo, nunca en una
        excepción que rompa el lazo. La política sigue siendo la barrera: una
        acción mutante jamás se ejecuta, solo se reporta su rechazo. El resultado
        (diccionario estructurado) se serializa con ``_a_texto`` al reinyectarlo.
        """
        try:
            resultado = self._ejecutor.ejecutar(nombre, **argumentos)
        except PermisoDenegado as exc:
            return f"ACCIÓN RECHAZADA POR POLÍTICA: {exc}"
        except Exception as exc:
            log.warning(
                "herramienta %r falló durante la investigación: %s", nombre, exc
            )
            return f"herramienta '{nombre}' no disponible ahora ({type(exc).__name__})"
        return _a_texto(resultado)
