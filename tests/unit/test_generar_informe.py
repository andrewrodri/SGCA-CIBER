"""Pruebas del generador del informe de validación.

Lo esencial es la **reproducibilidad**: con los mismos datos, el informe se
compone idéntico (sin fecha de reloj ni orden inestable). Se prueban además la
barra Unicode determinista, el manejo de secciones sin datos y que los números
provienen de los datos inyectados (no "a mano").
"""

from __future__ import annotations

import json
from pathlib import Path

from scripts.generar_informe import (
    barra,
    componer_informe,
    datos_precision,
    datos_usabilidad,
)

# Datos fijos que imitan las salidas de 8.2/8.3/8.4.
_PRECISION = {
    "qwen2.5:7b-instruct": {"corridas": 2, "cita_tasa": 0.9, "honestidad_tasa": 1.0},
    "gemma2:9b": {"corridas": 1, "cita_tasa": 0.75, "honestidad_tasa": 0.83},
}
_USABILIDAD = {
    "n_participantes": 8,
    "por_rol": {
        "analista": {"participantes": 3, "tasa_completitud": 0.89, "sus_medio": 77.5},
    },
    "sus_global": 79.1,
    "origen": "reales.csv",
}
_SEGURIDAD = {
    "pytest": {"pasadas": 44, "fallidas": 0},
    "stride": {"total": 9, "cubiertas": 9},
}


# --------------------------------------------------------------------------- #
# Barra Unicode.
# --------------------------------------------------------------------------- #
def test_barra_extremos() -> None:
    assert barra(0.0, ancho=10) == "░" * 10 + " 0%"
    assert barra(1.0, ancho=10) == "█" * 10 + " 100%"


def test_barra_intermedia_y_recorte() -> None:
    assert barra(0.5, ancho=10) == "█████░░░░░ 50%"
    assert barra(1.5, ancho=4).endswith("100%")  # recorta a 1.0
    assert barra(-0.3, ancho=4).endswith("0%")  # recorta a 0.0


# --------------------------------------------------------------------------- #
# Reproducibilidad: mismos datos -> texto idéntico.
# --------------------------------------------------------------------------- #
def test_informe_reproducible() -> None:
    a = componer_informe(
        precision=_PRECISION, usabilidad=_USABILIDAD, seguridad=_SEGURIDAD
    )
    b = componer_informe(
        precision=_PRECISION, usabilidad=_USABILIDAD, seguridad=_SEGURIDAD
    )
    assert a == b


def test_informe_incluye_numeros_de_los_datos() -> None:
    texto = componer_informe(
        precision=_PRECISION, usabilidad=_USABILIDAD, seguridad=_SEGURIDAD
    )
    assert "90%" in texto  # cita_tasa 0.9 del mejor modelo
    assert "SUS global: **79.1**" in texto
    assert "44 pruebas" in texto
    assert "9/9" in texto
    assert "qwen2.5:7b-instruct" in texto


def test_sin_fecha_de_reloj() -> None:
    # No debe colarse una fecha de generación (rompería la reproducibilidad).
    texto = componer_informe(
        precision=_PRECISION, usabilidad=_USABILIDAD, seguridad=_SEGURIDAD
    )
    assert "sin fecha de reloj" in texto.lower()


# --------------------------------------------------------------------------- #
# Manejo de datos ausentes (secciones "pendiente").
# --------------------------------------------------------------------------- #
def test_secciones_vacias_no_rompen() -> None:
    texto = componer_informe(
        precision={}, usabilidad=None, seguridad={"pytest": None, "stride": None}
    )
    assert "Sin corridas registradas" in texto
    assert "Sin datos de usabilidad" in texto
    assert "omitido" in texto


def test_hallazgo_un_solo_modelo() -> None:
    uno = {"m1": {"corridas": 1, "cita_tasa": 0.8, "honestidad_tasa": 0.9}}
    texto = componer_informe(precision=uno, usabilidad=None, seguridad=_SEGURIDAD)
    assert "Solo se evaluó un modelo" in texto


# --------------------------------------------------------------------------- #
# Cargadores desde archivos reales de 8.2/8.3.
# --------------------------------------------------------------------------- #
def test_datos_precision_desde_json(tmp_path: Path) -> None:
    corrida = {
        "modelo": "m1",
        "fecha": "2026-07-04",
        "resultados": [],
        "resumen": {
            "cita": {"evaluadas": 10, "correctas": 8},
            "honestidad": {"evaluadas": 4, "correctas": 4},
        },
    }
    (tmp_path / "c.json").write_text(json.dumps(corrida), encoding="utf-8")
    agregado = datos_precision(tmp_path)
    assert agregado["m1"]["cita_tasa"] == 0.8
    assert agregado["m1"]["honestidad_tasa"] == 1.0


def test_datos_precision_directorio_vacio(tmp_path: Path) -> None:
    assert datos_precision(tmp_path) == {}


def test_datos_usabilidad_csv_inexistente(tmp_path: Path) -> None:
    assert datos_usabilidad(tmp_path / "no_existe.csv") is None


def test_datos_usabilidad_desde_csv_ejemplo() -> None:
    ruta = (
        Path(__file__).resolve().parents[1]
        / "eval"
        / "usabilidad"
        / "respuestas_ejemplo.csv"
    )
    datos = datos_usabilidad(ruta)
    assert datos is not None
    assert datos["n_participantes"] == 8
    assert "analista" in datos["por_rol"]
