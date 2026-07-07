"""Motor de políticas del agente — Exclusión #1 en código.

Patrón absorbido de ZAK (``zak/core/policy_engine.py``, Apache-2.0, ver NOTICE):
PolicyEngine con deny-list/allow-list reimplementado como lista blanca estricta
de las 7 herramientas de solo lectura del catálogo. A diferencia de ZAK, aquí
no existen niveles de autonomía ni acciones de ejecución permitidas: cualquier
nombre fuera de la lista blanca se deniega sin excepciones.

El ``EjecutorHerramienta`` comprueba la política ANTES de invocar la función de
herramienta (patrón ZAK ToolExecutor), garantizando que el lazo de razonamiento
del LLM nunca alcance producción.
"""

from __future__ import annotations

from dataclasses import dataclass

from sgca.agent.herramientas import NOMBRES_CANONICOS, obtener

# Verbos que identifican acciones mutantes sobre producción. Defensa en
# profundidad: ningún nombre canónico los contiene, pero la comprobación
# detecta errores de contrato antes de que lleguen al orquestador.
_VERBOS_MUTANTES: frozenset[str] = frozenset(
    {
        "execute",
        "run",
        "block",
        "disable",
        "delete",
        "isolate",
        "write",
        "create",
        "update",
        "kill",
        "remove",
    }
)


class PermisoDenegado(Exception):
    """El motor de políticas rechazó la invocación de una herramienta."""


@dataclass(frozen=True)
class Decision:
    """Resultado de evaluar una herramienta contra la política."""

    permitido: bool
    razon: str


class MotorPoliticas:
    """Lista blanca estricta: solo las 7 herramientas canónicas de solo lectura.

    Patrón ZAK PolicyEngine (Apache-2.0, NOTICE) reimplementado sin niveles
    de autonomía: la lista blanca es la única fuente de verdad. No existe
    variante «ejecución permitida».
    """

    def evaluar(self, nombre: str) -> Decision:
        """Devuelve la decisión de política para ``nombre``.

        Orden de comprobaciones:
        1. El nombre debe estar en el catálogo canónico (lista blanca).
        2. El nombre no debe contener verbos de ejecución (defensa en profundidad).
        3. La herramienta debe estar registrada y marcada como solo lectura.
        """
        if nombre not in NOMBRES_CANONICOS:
            return Decision(
                permitido=False,
                razon=f"'{nombre}' no pertenece al catálogo de herramientas",
            )
        if any(v in nombre.lower() for v in _VERBOS_MUTANTES):
            return Decision(
                permitido=False,
                razon=f"'{nombre}' contiene un verbo de ejecución prohibido",
            )
        herramienta = obtener(nombre)
        if herramienta is None or not herramienta.solo_lectura:
            return Decision(
                permitido=False,
                razon=f"'{nombre}' no está registrada como solo lectura",
            )
        return Decision(permitido=True, razon="herramienta de solo lectura autorizada")

    @staticmethod
    def verificar_sugerencia(status: str) -> bool:
        """Confirma que ``status`` es el único estado inicial válido para el agente.

        El agente NUNCA crea un MITIGATION_STEP en otro estado; esta función codifica
        esa restricción para su uso en el orquestador.
        """
        return status == "suggested"


class EjecutorHerramienta:
    """Invoca herramientas previa comprobación de política.

    Patrón ZAK ToolExecutor (Apache-2.0, NOTICE): la política es la primera
    barrera; si falla, la función de herramienta nunca se invoca.
    """

    def __init__(self) -> None:
        self._politica = MotorPoliticas()

    def ejecutar(self, nombre: str, **kwargs: object) -> dict[str, object]:
        """Invoca la herramienta ``nombre`` si la política lo permite.

        Lanza ``PermisoDenegado`` si la política rechaza la invocación. Devuelve
        el diccionario estructurado de la herramienta (solo lectura). Los
        argumentos se pasan directamente a la función de herramienta.
        """
        decision = self._politica.evaluar(nombre)
        if not decision.permitido:
            raise PermisoDenegado(decision.razon)
        herramienta = obtener(nombre)
        if herramienta is None:
            # No debería ocurrir: evaluar() ya verificó que está en NOMBRES_CANONICOS.
            raise PermisoDenegado(
                f"'{nombre}' aprobada por política pero ausente en el catálogo"
            )
        return herramienta.funcion(**kwargs)
