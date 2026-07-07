"""Pruebas del verificador de endurecimiento.

Cada control se prueba de forma aislada e inyectando rutas temporales: un caso
en verde y un caso en rojo. El control de permisos POSIX se omite en Windows
(donde no aplica). Se valida además la agregación del código de salida.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from scripts.verificar_endurecimiento import (
    FALLA,
    OMITIDO,
    PASA,
    escanear_secretos,
    evaluar,
    revisar_logs,
    revisar_permisos_data,
    revisar_secretos_repo,
)

_ES_POSIX = os.name == "posix"


# --------------------------------------------------------------------------- #
# Control 2 — secretos.
# --------------------------------------------------------------------------- #
def test_escaneo_detecta_secreto(tmp_path: Path) -> None:
    archivo = tmp_path / "config.py"
    archivo.write_text(
        'api_key = "AKIA_secreto_de_prueba_123"\n',  # pragma: allowlist secret
        encoding="utf-8",
    )
    hallazgos = escanear_secretos([archivo], base=tmp_path)
    assert hallazgos
    assert hallazgos[0].patron == "asignacion_secreto"


def test_escaneo_ignora_allowlist(tmp_path: Path) -> None:
    archivo = tmp_path / "config.py"
    # Línea marcada con la convención de detect-secrets: se ignora.
    archivo.write_text(
        'token = "valor_de_prueba_1234"  # pragma: allowlist secret\n',
        encoding="utf-8",
    )
    assert escanear_secretos([archivo], base=tmp_path) == []


def test_escaneo_sin_secretos(tmp_path: Path) -> None:
    archivo = tmp_path / "modulo.py"
    archivo.write_text("x = 1\nnombre = 'hola mundo'\n", encoding="utf-8")
    assert escanear_secretos([archivo], base=tmp_path) == []


def test_control_secretos_repo_verde(tmp_path: Path) -> None:
    # Un "repo" sin git y sin secretos: recorre disco y PASA.
    (tmp_path / "a.py").write_text("valor = 42\n", encoding="utf-8")
    assert revisar_secretos_repo(tmp_path).estado == PASA


def test_control_secretos_repo_rojo(tmp_path: Path) -> None:
    (tmp_path / "fuga.py").write_text(
        'password = "hunter2_de_prueba"\n',  # pragma: allowlist secret
        encoding="utf-8",
    )
    assert revisar_secretos_repo(tmp_path).estado == FALLA


# --------------------------------------------------------------------------- #
# Control 3 — logs.
# --------------------------------------------------------------------------- #
def test_logs_dir_ausente_pasa(tmp_path: Path) -> None:
    assert revisar_logs(tmp_path / "no_existe").estado == PASA


def test_logs_limpios_pasan(tmp_path: Path) -> None:
    (tmp_path / "app.log").write_text(
        "INFO alerta procesada id=42 severidad=alta\n", encoding="utf-8"
    )
    assert revisar_logs(tmp_path).estado == PASA


def test_logs_con_fuga_fallan(tmp_path: Path) -> None:
    (tmp_path / "app.log").write_text(
        "DEBUG request api_key=ABC123 enviado\n", encoding="utf-8"
    )
    resultado = revisar_logs(tmp_path)
    assert resultado.estado == FALLA
    assert "api_key" in resultado.detalle


def test_logs_hash_bcrypt_fallan(tmp_path: Path) -> None:
    # Un hash de contraseña bcrypt filtrado se detecta por su prefijo.
    (tmp_path / "app.log").write_text(
        "usuario admin hash=$2b$12$abcdefghijklmnopqrstuv\n", encoding="utf-8"
    )
    assert revisar_logs(tmp_path).estado == FALLA


# --------------------------------------------------------------------------- #
# Control 1 — permisos (POSIX) / omisión (Windows).
# --------------------------------------------------------------------------- #
@pytest.mark.skipif(not _ES_POSIX, reason="control POSIX")
def test_permisos_700_pasan(tmp_path: Path) -> None:
    d = tmp_path / "data"
    d.mkdir()
    d.chmod(0o700)
    assert revisar_permisos_data(d).estado == PASA


@pytest.mark.skipif(not _ES_POSIX, reason="control POSIX")
def test_permisos_777_fallan(tmp_path: Path) -> None:
    d = tmp_path / "data"
    d.mkdir()
    d.chmod(0o777)
    assert revisar_permisos_data(d).estado == FALLA


@pytest.mark.skipif(_ES_POSIX, reason="omisión solo en Windows")
def test_permisos_omitidos_en_windows(tmp_path: Path) -> None:
    d = tmp_path / "data"
    d.mkdir()
    assert revisar_permisos_data(d).estado == OMITIDO


# --------------------------------------------------------------------------- #
# Agregación.
# --------------------------------------------------------------------------- #
def test_evaluar_devuelve_tres_controles(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    if _ES_POSIX:
        data_dir.chmod(0o700)
    resultados = evaluar(data_dir=data_dir, raiz=tmp_path, dir_logs=data_dir / "logs")
    assert len(resultados) == 3
    # Sin secretos ni logs: ningún FALLA (permisos PASA en POSIX u OMITIDO en Win).
    assert all(r.estado != FALLA for r in resultados)
