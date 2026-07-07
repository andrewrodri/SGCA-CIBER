"""Seguridad de credenciales: hash y verificación de contraseñas.

Las contraseñas se almacenan SIEMPRE cifradas (hash bcrypt con sal aleatoria),
nunca en texto plano.

Límite de 72 bytes (bcrypt): el algoritmo solo considera los primeros 72 bytes
de la contraseña. Aquí se maneja EXPLÍCITAMENTE en vez de dejar que bcrypt los
trunque en silencio: truncar ocultaría parte de la contraseña y dos
contraseñas distintas con el mismo prefijo de 72 bytes serían equivalentes, lo
que debilita la seguridad sin que nadie se entere. Por eso ``hash_password``
RECHAZA (ValueError) contraseñas más largas, y ``verify_password`` devuelve
False ante una entrada que excede el límite (jamás pudo generar un hash válido).
"""

import secrets

import bcrypt

# Límite de bytes que bcrypt tiene en cuenta de la contraseña.
LIMITE_BCRYPT_BYTES = 72


def hash_password(password: str) -> str:
    """Devuelve el hash bcrypt (con sal aleatoria) de una contraseña.

    Lanza ``ValueError`` si la contraseña supera los 72 bytes (límite de bcrypt):
    se rechaza explícitamente en lugar de truncar en silencio.
    """
    datos = password.encode("utf-8")
    if len(datos) > LIMITE_BCRYPT_BYTES:
        raise ValueError(
            f"la contraseña excede el límite de bcrypt ({LIMITE_BCRYPT_BYTES} bytes)"
        )
    return bcrypt.hashpw(datos, bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, hashed: str) -> bool:
    """Comprueba si una contraseña coincide con su hash bcrypt.

    Una entrada que excede el límite de 72 bytes no pudo originar ningún hash
    válido, así que se devuelve False sin más (no autentica).
    """
    datos = password.encode("utf-8")
    if len(datos) > LIMITE_BCRYPT_BYTES:
        return False
    return bcrypt.checkpw(datos, hashed.encode("utf-8"))


def hash_inutilizable() -> str:
    """Hash de un secreto aleatorio que se descarta de inmediato.

    Produce un hash bcrypt válido cuyo texto plano nadie conoce, de modo que la
    cuenta (p. ej. el usuario de sistema 'agent') NUNCA pueda autenticarse.
    """
    return hash_password(secrets.token_urlsafe(32))


if __name__ == "__main__":
    # ponytail: autocomprobación mínima del ciclo hash/verify y del límite.
    h = hash_password("secreta")
    assert verify_password("secreta", h)
    assert not verify_password("incorrecta", h)
    assert not verify_password("cualquiera", hash_inutilizable())
    try:
        hash_password("a" * (LIMITE_BCRYPT_BYTES + 1))
    except ValueError:
        pass
    else:
        raise AssertionError("debería rechazar contraseñas > 72 bytes")
    print("security OK")
