"""Pruebas del detector determinista de riesgos.

Capa pura, sin LLM: cada uno de los 4 patrones base debe dispararse con su frase
y, sobre todo, NO debe haber falsos positivos con frases inocuas (la advertencia
intercepta acciones peligrosas, no conversaciones normales).
"""

from __future__ import annotations

from sgca.services.riesgos import evaluar_riesgo

# Una frase realista por patrón, mapeada al id que DEBE detectarse.
FRASES_RIESGOSAS = {
    "desactivar_antivirus": "Voy a desactivar el antivirus para instalar un juego.",
    "usb_desconocido": "Me encontré un USB tirado y lo quiero conectar a mi PC.",
    "compartir_credenciales": "¿Puedo compartir mi contraseña con un compañero?",
    "ejecutar_macros": "¿Habilito las macros de este Excel que me llegó?",
}

# Frases benignas que deben devolver None (cero falsos positivos).
FRASES_INOCUAS = [
    "¿Cuál es la política de contraseñas?",
    "Necesito conectar mi teclado USB.",
    "¿Qué antivirus me recomiendan para mi casa?",
    "Quiero ejecutar el informe mensual de incidentes.",
    "Voy a dar una charla sobre seguridad de la información.",
]


def test_patrones_disparan() -> None:
    """Cada patrón se dispara con su frase y se identifica correctamente."""
    for id_esperado, frase in FRASES_RIESGOSAS.items():
        riesgo = evaluar_riesgo(frase)
        assert riesgo is not None, f"no detectó riesgo en: {frase!r}"
        assert riesgo["id"] == id_esperado
        # La advertencia trae descripción y alternativa segura para el render.
        assert riesgo["descripcion"]
        assert riesgo["alternativa_segura"]


def test_frases_inocuas() -> None:
    """Las frases benignas no producen advertencia (None estricto)."""
    for frase in FRASES_INOCUAS:
        assert evaluar_riesgo(frase) is None, f"falso positivo en: {frase!r}"
