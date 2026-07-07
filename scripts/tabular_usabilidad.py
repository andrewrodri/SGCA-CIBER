"""Tabulación de las pruebas de usabilidad.

Lee un CSV de respuestas (una fila por participante) y produce la tabla por
participante y los agregados por rol: tasa de completitud de tareas, tiempo
medio, errores medios y el puntaje **SUS** (System Usability Scale) medio con su
banda interpretativa. Todos los números del anexo de usabilidad de la tesis se
regeneran ejecutando este script sobre el CSV; ninguno se calcula a mano.

Formato del CSV (cabecera; ver ``tests/eval/usabilidad/respuestas_ejemplo.csv``):
    participante, rol, t1_ok, t1_seg, t1_err, t2_ok, ..., sus1, ..., sus10
- ``rol``: uno de administrador | analista | usuario_final.
- ``t{n}_ok``: ``si``/``no`` (una tarea existe si su celda ``_ok`` no está vacía;
  así cada rol declara sus propias tareas sin un mapa fijo rol→nº).
- ``t{n}_seg``: tiempo en segundos; ``t{n}_err``: nº de errores observados.
- ``sus1..sus10``: respuestas Likert 1-5 al cuestionario SUS.

Uso (desde la raíz del repo):
    python -m scripts.tabular_usabilidad tests/eval/usabilidad/respuestas_ejemplo.csv
"""

from __future__ import annotations

import argparse
import csv
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from statistics import mean

# Roles canónicos del ER v1.3 (coherente con tests/eval/esquema.py).
ROLES = ("administrador", "analista", "usuario_final")
_SI = {"si", "sí", "s", "1", "true", "x"}
_NO = {"no", "n", "0", "false", ""}
_COL_TAREA = re.compile(r"^t(\d+)_ok$")


def puntaje_sus(respuestas: list[int]) -> float:
    """Calcula el puntaje SUS (0-100) de las 10 respuestas Likert (1-5).

    Ítems impares (1,3,5,7,9) son afirmaciones positivas y contribuyen
    ``respuesta - 1``; los pares (negativas) contribuyen ``5 - respuesta``. La
    suma (0-40) se multiplica por 2.5 para escalar a 0-100.
    """
    if len(respuestas) != 10:
        raise ValueError(f"SUS requiere 10 respuestas, llegaron {len(respuestas)}")
    contribuciones = 0
    for indice, respuesta in enumerate(respuestas, start=1):
        if not 1 <= respuesta <= 5:
            raise ValueError(f"respuesta SUS fuera de rango 1-5: {respuesta}")
        contribuciones += (respuesta - 1) if indice % 2 else (5 - respuesta)
    return contribuciones * 2.5


def banda_sus(sus: float) -> str:
    """Traduce un puntaje SUS a una banda interpretativa legible."""
    if sus >= 85:
        return "excelente"
    if sus >= 68:
        return "aceptable"
    return "por debajo del promedio"


@dataclass
class ResultadoParticipante:
    """Métricas derivadas de la fila de un participante."""

    participante: str
    rol: str
    tareas_completadas: int
    tareas_totales: int
    tiempo_total_seg: float
    errores_totales: int
    sus: float


def _es_si(valor: str) -> bool:
    """Interpreta una celda ``_ok`` como completada (sí) o no; valida el valor."""
    norm = valor.strip().lower()
    if norm in _SI:
        return True
    if norm in _NO:
        return False
    raise ValueError(f"valor de completitud no reconocido: {valor!r} (usa si/no)")


def _indices_tareas(cabeceras: list[str]) -> list[int]:
    """Extrae, ordenados, los nº de tarea presentes en la cabecera (t1, t2, ...)."""
    numeros = {int(m.group(1)) for c in cabeceras if (m := _COL_TAREA.match(c))}
    return sorted(numeros)


def _fila_a_resultado(
    fila: dict[str, str], indices: list[int]
) -> ResultadoParticipante:
    """Convierte una fila del CSV en ``ResultadoParticipante`` (valida el rol)."""
    participante = fila["participante"].strip()
    rol = fila["rol"].strip()
    if rol not in ROLES:
        raise ValueError(f"{participante}: rol desconocido {rol!r} (usa {ROLES})")

    completadas = totales = errores = 0
    tiempo = 0.0
    for n in indices:
        marca = fila.get(f"t{n}_ok", "").strip()
        if not marca:  # tarea no aplicable a este rol: celda vacía.
            continue
        totales += 1
        if _es_si(marca):
            completadas += 1
        tiempo += float(fila.get(f"t{n}_seg", "") or 0)
        errores += int(fila.get(f"t{n}_err", "") or 0)

    respuestas = [int(fila[f"sus{i}"]) for i in range(1, 11)]
    return ResultadoParticipante(
        participante=participante,
        rol=rol,
        tareas_completadas=completadas,
        tareas_totales=totales,
        tiempo_total_seg=tiempo,
        errores_totales=errores,
        sus=puntaje_sus(respuestas),
    )


def cargar(ruta: Path) -> list[ResultadoParticipante]:
    """Lee y valida el CSV de respuestas; devuelve un resultado por participante."""
    with ruta.open(encoding="utf-8", newline="") as f:
        lector = csv.DictReader(f)
        if lector.fieldnames is None:
            raise ValueError("CSV vacío o sin cabecera")
        indices = _indices_tareas(list(lector.fieldnames))
        return [_fila_a_resultado(fila, indices) for fila in lector]


def agregar_por_rol(
    resultados: list[ResultadoParticipante],
) -> dict[str, dict[str, float]]:
    """Agrega métricas por rol: n, completitud, tiempo/errores/SUS medios."""
    agregado: dict[str, dict[str, float]] = {}
    for rol in ROLES:
        grupo = [r for r in resultados if r.rol == rol]
        if not grupo:
            continue
        tareas = sum(r.tareas_totales for r in grupo)
        hechas = sum(r.tareas_completadas for r in grupo)
        agregado[rol] = {
            "participantes": len(grupo),
            "tasa_completitud": (hechas / tareas) if tareas else 0.0,
            "tiempo_medio_seg": mean(r.tiempo_total_seg for r in grupo),
            "errores_medios": mean(r.errores_totales for r in grupo),
            "sus_medio": mean(r.sus for r in grupo),
        }
    return agregado


def _formatear(
    resultados: list[ResultadoParticipante],
    por_rol: dict[str, dict[str, float]],
) -> str:
    """Compone el informe de texto: tabla por participante y agregado por rol."""
    lineas = ["=== Por participante ===", ""]
    lineas.append(
        f"{'participante':<14}{'rol':<15}{'tareas':<9}"
        f"{'tiempo(s)':<11}{'errores':<9}{'SUS':>6}"
    )
    for r in resultados:
        lineas.append(
            f"{r.participante:<14}{r.rol:<15}"
            f"{f'{r.tareas_completadas}/{r.tareas_totales}':<9}"
            f"{r.tiempo_total_seg:<11.0f}{r.errores_totales:<9}{r.sus:>6.1f}"
        )

    lineas += ["", "=== Por rol ===", ""]
    for rol, m in por_rol.items():
        lineas.append(
            f"{rol}: n={int(m['participantes'])}  "
            f"completitud={m['tasa_completitud']:.0%}  "
            f"tiempo medio={m['tiempo_medio_seg']:.0f}s  "
            f"errores medios={m['errores_medios']:.1f}  "
            f"SUS medio={m['sus_medio']:.1f} ({banda_sus(m['sus_medio'])})"
        )
    if resultados:
        sus_global = mean(r.sus for r in resultados)
        lineas += ["", f"SUS global: {sus_global:.1f} ({banda_sus(sus_global)})"]
    return "\n".join(lineas)


def main() -> int:
    parser = argparse.ArgumentParser(description="Tabula pruebas de usabilidad (8.3).")
    parser.add_argument("csv", type=Path, help="CSV de respuestas de participantes")
    args = parser.parse_args()

    if not args.csv.is_file():
        print(f"ERROR: no se encontró el CSV en {args.csv}")
        return 1
    try:
        resultados = cargar(args.csv)
    except (ValueError, KeyError) as exc:
        print(f"ERROR: el CSV no es válido: {exc}")
        return 1
    if not resultados:
        print("AVISO: el CSV no tiene filas de participantes.")
        return 1
    print(_formatear(resultados, agregar_por_rol(resultados)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
