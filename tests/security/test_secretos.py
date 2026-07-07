"""Los secretos no se filtran por ``repr``/logs — puente a STRIDE #3.

STRIDE #3 (robo de claves de intel) se mitiga guardando las claves SOLO en el
entorno (``.env`` ignorado por git) y verificando el endurecimiento en la  (``tests/unit/test_verificar_endurecimiento.py``). Aquí se añade la aserción
autocontenida de que ``Config`` marca sus campos sensibles con ``repr=False``, de
modo que un ``repr(config)`` accidental en un log jamás expone el valor.
"""

from __future__ import annotations

import pytest

from sgca.core.config import Config

# Campos sensibles y su variable de entorno.
_SECRETOS = {
    "SGCA_DB_KEY": "clave-db-secreta-XYZ",  # pragma: allowlist secret
    "SGCA_VT_API_KEY": "vt-token-secreto-XYZ",  # pragma: allowlist secret
    "SGCA_OTX_API_KEY": "otx-token-secreto-XYZ",  # pragma: allowlist secret
    "SGCA_SANS_API_KEY": "sans-token-secreto-XYZ",  # pragma: allowlist secret
    "SGCA_ADMIN_PASSWORD": "admin-pass-secreta-XYZ",  # pragma: allowlist secret
}


@pytest.mark.parametrize(("variable", "valor"), list(_SECRETOS.items()))
def test_secreto_no_aparece_en_repr(
    variable: str, valor: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(variable, valor)
    config = Config()
    # El valor se carga (el sistema puede usarlo)...
    assert valor in vars(config).values()
    # ...pero NUNCA aparece en repr(config) (repr=False en el campo).
    assert valor not in repr(config)
