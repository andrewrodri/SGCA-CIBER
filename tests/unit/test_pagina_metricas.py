"""Smoke test de la página de métricas.

No arranca Reflex: solo construye el árbol de componentes para detectar errores de
API (nombres de recharts, refs a vars inexistentes) sin necesidad de un servidor.
"""

from __future__ import annotations


def test_pagina_metricas_construye() -> None:
    from sgca.pages.metricas import metricas_page

    assert metricas_page() is not None
