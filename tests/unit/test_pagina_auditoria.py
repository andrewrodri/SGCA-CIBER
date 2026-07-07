"""Smoke test de la página de consulta de auditoría.

Construye el árbol de componentes (sin arrancar Reflex) para detectar errores de
API o refs a vars inexistentes.
"""

from __future__ import annotations


def test_pagina_auditoria_construye() -> None:
    from sgca.pages.auditoria import auditoria_page

    assert auditoria_page() is not None
