"""Pruebas de seguridad de credenciales.

Criterio de aceptación: contraseñas cifradas (hash, no texto plano); la
verificación distingue correcta/incorrecta; hashes distintos para igual
entrada (sal); y manejo explícito del límite de 72 bytes de bcrypt.
"""

import pytest

from sgca.core.security import (
    LIMITE_BCRYPT_BYTES,
    hash_inutilizable,
    hash_password,
    verify_password,
)


def test_hash_no_es_texto_plano() -> None:
    h = hash_password("secreta")
    assert h != "secreta"
    assert h.startswith("$2")  # prefijo bcrypt


def test_verificacion_distingue_correcta_de_incorrecta() -> None:
    h = hash_password("secreta")
    assert verify_password("secreta", h) is True
    assert verify_password("incorrecta", h) is False


def test_misma_contrasena_da_hashes_distintos() -> None:
    """La sal aleatoria hace que dos hashes de la misma contraseña difieran."""
    assert hash_password("secreta") != hash_password("secreta")


def test_hash_inutilizable_nunca_autentica() -> None:
    h = hash_inutilizable()
    assert not verify_password("", h)
    assert not verify_password("agent", h)
    assert not verify_password("cualquier-cosa", h)


def test_contrasena_en_el_limite_se_acepta() -> None:
    pwd = "a" * LIMITE_BCRYPT_BYTES  # 72 bytes ASCII
    h = hash_password(pwd)
    assert verify_password(pwd, h) is True


def test_contrasena_que_excede_el_limite_se_rechaza() -> None:
    with pytest.raises(ValueError):
        hash_password("a" * (LIMITE_BCRYPT_BYTES + 1))


def test_verify_con_contrasena_demasiado_larga_es_false() -> None:
    h = hash_password("a" * LIMITE_BCRYPT_BYTES)
    assert verify_password("a" * (LIMITE_BCRYPT_BYTES + 1), h) is False
