"""Smoke test de la página de gestión de usuarios.

Construye el árbol de componentes (sin arrancar Reflex) para detectar errores de
API o refs a vars inexistentes.
"""

from __future__ import annotations


def test_pagina_usuarios_construye() -> None:
    from sgca.pages.usuarios import usuarios_page

    assert usuarios_page() is not None
