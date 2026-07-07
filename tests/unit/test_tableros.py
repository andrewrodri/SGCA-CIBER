"""Pruebas de los tableros por rol.

Verifican que el único mapa rol->entradas cubre exactamente los mismos roles
que el enrutado por rol, y que cada página protegida se construye sin error.
"""

import reflex as rx

from sgca.components.layout import MENU_POR_ROL
from sgca.pages.admin import admin_page
from sgca.pages.analista import analista_page
from sgca.pages.usuario import usuario_page
from sgca.services.auth import RUTAS_POR_ROL

ROLES_ESPERADOS = {"administrador", "analista", "usuario_final"}


def test_mapa_menu_cubre_los_mismos_roles_que_el_enrutado() -> None:
    assert set(MENU_POR_ROL) == ROLES_ESPERADOS
    assert set(MENU_POR_ROL) == set(RUTAS_POR_ROL)


def test_todas_las_entradas_de_menu_son_no_vacias() -> None:
    for entradas in MENU_POR_ROL.values():
        assert entradas, "cada rol tiene al menos una entrada de menú"


def test_cada_entrada_es_etiqueta_y_ruta_absoluta() -> None:
    """Cada entrada es (etiqueta, ruta) con una ruta absoluta hacia una página."""
    for entradas in MENU_POR_ROL.values():
        for etiqueta, ruta in entradas:
            assert etiqueta and isinstance(etiqueta, str)
            assert ruta.startswith("/"), f"ruta de menú no absoluta: {ruta!r}"


def test_menu_de_rol_solo_apunta_a_su_propio_prefijo() -> None:
    """Guarda de rol exacta: el admin no enlaza a rutas de analista, ni al revés."""
    admin_rutas = {ruta for _, ruta in MENU_POR_ROL["administrador"]}
    analista_rutas = {ruta for _, ruta in MENU_POR_ROL["analista"]}
    assert all(r == "/admin" or r.startswith("/admin/") for r in admin_rutas)
    assert all(r == "/analista" or r.startswith("/analista/") for r in analista_rutas)


def test_las_paginas_se_construyen() -> None:
    for pagina in (admin_page, analista_page, usuario_page):
        assert isinstance(pagina(), rx.Component)
