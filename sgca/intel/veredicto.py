"""Veredicto normalizado común de la capa de inteligencia.

Cada proveedor (local u online) traduce su respuesta cruda a UN veredicto de este
vocabulario cerrado, más el detalle bruto para trazabilidad y cita de fuente. Así
el agente (6.4) y la UI razonan sobre un valor uniforme, no sobre el formato de
cada API. El detalle viaja como DATO NO CONFIABLE (contenido de terceros): se
muestra, nunca se obedece.
"""

from __future__ import annotations

from typing import Any

# Vocabulario cerrado de veredictos (valores exactos de la guía 6.2).
MALICIOSO = "malicioso"
SOSPECHOSO = "sospechoso"
LIMPIO = "limpio"
DESCONOCIDO = "desconocido"

VEREDICTOS = frozenset({MALICIOSO, SOSPECHOSO, LIMPIO, DESCONOCIDO})


def normalizar(
    veredicto: str, *, fuente: str, detalle: dict[str, Any]
) -> dict[str, Any]:
    """Construye el dict normalizado que devuelve un proveedor.

    ``fuente`` identifica de dónde sale el veredicto (para citarlo). ``detalle``
    es la evidencia cruda (recuento de motores, pulsos, lista que casó…).
    """
    if veredicto not in VEREDICTOS:
        raise ValueError(f"veredicto desconocido: {veredicto!r}")
    return {"veredicto": veredicto, "fuente": fuente, "detalle": detalle}


if __name__ == "__main__":
    # ponytail: autocomprobación mínima del contrato del vocabulario.
    d = normalizar(MALICIOSO, fuente="prueba", detalle={"n": 1})
    assert d == {"veredicto": "malicioso", "fuente": "prueba", "detalle": {"n": 1}}
    try:
        normalizar("inventado", fuente="x", detalle={})
    except ValueError:
        pass
    else:
        raise AssertionError("debió rechazar un veredicto fuera del vocabulario")
    print("veredicto OK")
