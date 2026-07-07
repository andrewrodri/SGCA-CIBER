"""Pruebas del tabulador de usabilidad.

Verifican la lógica no trivial: el puntaje SUS en valores canónicos, la
derivación de completitud/tiempo/errores por participante, la agregación por rol
y la validación de entrada del CSV (rol y celdas malformadas).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from scripts.tabular_usabilidad import (
    agregar_por_rol,
    banda_sus,
    cargar,
    puntaje_sus,
)

# --------------------------------------------------------------------------- #
# SUS: valores canónicos.
# --------------------------------------------------------------------------- #
_MEJOR = [5, 1, 5, 1, 5, 1, 5, 1, 5, 1]  # impares=5, pares=1 -> 100
_PEOR = [1, 5, 1, 5, 1, 5, 1, 5, 1, 5]  # impares=1, pares=5 -> 0
_NEUTRO = [3] * 10  # todo 3 -> 50


def test_sus_mejor_caso() -> None:
    assert puntaje_sus(_MEJOR) == 100.0


def test_sus_peor_caso() -> None:
    assert puntaje_sus(_PEOR) == 0.0


def test_sus_neutro() -> None:
    assert puntaje_sus(_NEUTRO) == 50.0


def test_sus_valida_numero_de_respuestas() -> None:
    with pytest.raises(ValueError, match="10 respuestas"):
        puntaje_sus([3] * 9)


def test_sus_valida_rango() -> None:
    with pytest.raises(ValueError, match="fuera de rango"):
        puntaje_sus([6] + [3] * 9)


def test_banda_sus() -> None:
    assert banda_sus(90) == "excelente"
    assert banda_sus(70) == "aceptable"
    assert banda_sus(50) == "por debajo del promedio"


# --------------------------------------------------------------------------- #
# Carga y agregación desde CSV.
# --------------------------------------------------------------------------- #
_CABECERA = (
    "participante,rol,t1_ok,t1_seg,t1_err,t2_ok,t2_seg,t2_err,"
    "t3_ok,t3_seg,t3_err," + ",".join(f"sus{i}" for i in range(1, 11))
)


def _csv(tmp_path: Path, filas: list[str]) -> Path:
    ruta = tmp_path / "resp.csv"
    ruta.write_text("\n".join([_CABECERA, *filas]) + "\n", encoding="utf-8")
    return ruta


def test_participante_deriva_metricas(tmp_path: Path) -> None:
    # Analista con 3 tareas: 2 completadas, 30+20+40s, 1+0+2 errores; SUS mejor.
    fila = "P01,analista,si,30,1,si,20,0,no,40,2," + ",".join(map(str, _MEJOR))
    (r,) = cargar(_csv(tmp_path, [fila]))
    assert r.tareas_completadas == 2
    assert r.tareas_totales == 3
    assert r.tiempo_total_seg == 90.0
    assert r.errores_totales == 3
    assert r.sus == 100.0


def test_tareas_en_blanco_no_cuentan(tmp_path: Path) -> None:
    # Administrador con solo 2 tareas: la 3ª va vacía y no debe contar.
    fila = "P02,administrador,si,10,0,si,15,0,,,," + ",".join(map(str, _NEUTRO))
    (r,) = cargar(_csv(tmp_path, [fila]))
    assert r.tareas_totales == 2
    assert r.tareas_completadas == 2


def test_agregar_por_rol(tmp_path: Path) -> None:
    filas = [
        "P01,analista,si,30,1,si,20,0,si,10,0," + ",".join(map(str, _MEJOR)),
        "P02,analista,si,10,0,no,20,2,si,30,0," + ",".join(map(str, _NEUTRO)),
    ]
    por_rol = agregar_por_rol(cargar(_csv(tmp_path, filas)))
    ana = por_rol["analista"]
    assert ana["participantes"] == 2
    assert ana["tasa_completitud"] == 5 / 6  # 5 de 6 tareas completadas
    assert ana["sus_medio"] == 75.0  # (100 + 50) / 2
    assert "administrador" not in por_rol  # sin participantes -> no aparece


def test_rol_invalido_falla(tmp_path: Path) -> None:
    fila = "P09,jefe,si,10,0,,,,,,," + ",".join(map(str, _NEUTRO))
    with pytest.raises(ValueError, match="rol desconocido"):
        cargar(_csv(tmp_path, [fila]))


def test_completitud_invalida_falla(tmp_path: Path) -> None:
    fila = "P10,analista,quiza,10,0,,,,,,," + ",".join(map(str, _NEUTRO))
    with pytest.raises(ValueError, match="no reconocido"):
        cargar(_csv(tmp_path, [fila]))


def test_csv_ejemplo_del_repo_es_valido() -> None:
    # El CSV de ejemplo versionado debe cargar y agregar sin errores.
    ruta = (
        Path(__file__).resolve().parents[1]
        / "eval"
        / "usabilidad"
        / "respuestas_ejemplo.csv"
    )
    resultados = cargar(ruta)
    assert resultados
    por_rol = agregar_por_rol(resultados)
    assert set(por_rol).issubset({"administrador", "analista", "usuario_final"})
