"""Pruebas del latido del Vigilante para el healthcheck.

El bucle refresca ``data/vigilante.latido``; el healthcheck comprueba que es
reciente. Aquí se prueban las funciones puras (escritura, frescura, ausencia).
"""

from __future__ import annotations

import os
import time
from pathlib import Path

from sgca.detection.vigilante import escribir_latido, latido_fresco, ruta_latido


def test_latido_recien_escrito_es_fresco(tmp_path: Path) -> None:
    escribir_latido(tmp_path)
    assert ruta_latido(tmp_path).is_file()
    assert latido_fresco(tmp_path, max_edad_seg=5)


def test_sin_latido_no_es_fresco(tmp_path: Path) -> None:
    assert not latido_fresco(tmp_path, max_edad_seg=5)


def test_latido_rancio_no_es_fresco(tmp_path: Path) -> None:
    escribir_latido(tmp_path)
    viejo = time.time() - 120
    os.utime(ruta_latido(tmp_path), (viejo, viejo))
    assert not latido_fresco(tmp_path, max_edad_seg=60)
