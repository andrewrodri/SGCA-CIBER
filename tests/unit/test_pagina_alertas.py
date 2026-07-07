"""Smoke test de la página de alertas en vivo ( + botón "Descartar").

Construye el árbol de componentes (sin arrancar Reflex) para detectar errores de
API o refs a vars inexistentes.
"""

from __future__ import annotations


def test_pagina_alertas_construye() -> None:
    from sgca.pages.alertas import alertas_page

    assert alertas_page() is not None
