"""Genera el informe de validación reproducible.

Compone ``docs/informe_validacion.md`` desde los datos de las tareas previas —sin
números "a mano"—:
- **8.2** precisión: JSON de ``tests/eval/resultados/`` (vía ``resumir_desde_json``).
- **8.3** usabilidad: CSV de respuestas (vía ``tabular_usabilidad``).
- **8.4** seguridad: conteo de la suite ``tests/security/`` + cobertura STRIDE.

Determinismo: el informe NO lleva fecha de reloj; las fechas que aparezcan salen
de los datos. Con los mismos datos, se regenera **idéntico** (criterio de 8.5).

Uso (desde la raíz del repo):
    python -m scripts.generar_informe
    python -m scripts.generar_informe --usabilidad tests/eval/usabilidad/reales.csv
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from statistics import mean
from typing import Any

from scripts.evaluar import resumir_desde_json
from scripts.tabular_usabilidad import agregar_por_rol, banda_sus
from scripts.tabular_usabilidad import cargar as cargar_usabilidad

_RAIZ = Path(__file__).resolve().parents[1]
_RESULTADOS = _RAIZ / "tests" / "eval" / "resultados"
_USABILIDAD = _RAIZ / "tests" / "eval" / "usabilidad" / "respuestas_ejemplo.csv"
_COBERTURA_STRIDE = _RAIZ / "docs" / "cobertura_stride.md"
_SALIDA = _RAIZ / "docs" / "informe_validacion.md"


def barra(fraccion: float, ancho: int = 20) -> str:
    """Gráfico de barra Unicode determinista para una fracción 0-1."""
    fraccion = max(0.0, min(1.0, fraccion))
    llenos = round(fraccion * ancho)
    return "█" * llenos + "░" * (ancho - llenos) + f" {fraccion:.0%}"


# --------------------------------------------------------------------------- #
# Cargadores (thin): normalizan los datos de 8.2/8.3/8.4 a dicts simples.
# --------------------------------------------------------------------------- #
def datos_precision(directorio: Path) -> dict[str, Any]:
    """Agregado por modelo de las corridas de 8.2 (vacío si no hay JSON)."""
    return resumir_desde_json(directorio) if directorio.is_dir() else {}


def datos_usabilidad(csv: Path) -> dict[str, Any] | None:
    """Agregado de usabilidad (8.3), o ``None`` si el CSV no existe."""
    if not csv.is_file():
        return None
    resultados = cargar_usabilidad(csv)
    if not resultados:
        return None
    return {
        "n_participantes": len(resultados),
        "por_rol": agregar_por_rol(resultados),
        "sus_global": round(mean(r.sus for r in resultados), 1),
        "origen": csv.name,
    }


def datos_seguridad(raiz: Path, cobertura: Path, *, correr: bool) -> dict[str, Any]:
    """Conteo de la suite de seguridad (8.4) y cobertura STRIDE del doc."""
    return {
        "pytest": _contar_pytest(raiz) if correr else None,
        "stride": _contar_stride(cobertura),
    }


def _contar_pytest(raiz: Path) -> dict[str, int] | None:
    """Corre la suite de seguridad y devuelve solo el conteo pasa/falla.

    Usa un ``--basetemp`` recién creado: en algunos hosts Windows el temp por
    defecto de pytest tiene una unión muerta que aborta el resumen.
    """
    base = Path(tempfile.mkdtemp(prefix="sgca_sec_"))
    try:
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "tests/security",
                "-q",
                "-p",
                "no:cacheprovider",
                f"--basetemp={base / 'pt'}",
            ],
            cwd=raiz,
            capture_output=True,
            text=True,
        )
    finally:
        shutil.rmtree(base, ignore_errors=True)
    salida = proc.stdout + proc.stderr
    pasadas = re.search(r"(\d+) passed", salida)
    fallidas = re.search(r"(\d+) failed", salida)
    if pasadas is None and fallidas is None:
        return None
    return {
        "pasadas": int(pasadas.group(1)) if pasadas else 0,
        "fallidas": int(fallidas.group(1)) if fallidas else 0,
    }


def _contar_stride(cobertura: Path) -> dict[str, int] | None:
    """Cuenta amenazas y cuántas están cubiertas (✅) en cobertura_stride.md."""
    if not cobertura.is_file():
        return None
    filas = [
        linea
        for linea in cobertura.read_text(encoding="utf-8").splitlines()
        if re.match(r"^\|\s*\d+\s*\|", linea)
    ]
    return {"total": len(filas), "cubiertas": sum(1 for f in filas if "✅" in f)}


# --------------------------------------------------------------------------- #
# Composición del informe (pura: mismos datos -> mismo texto).
# --------------------------------------------------------------------------- #
def _seccion_precision(precision: dict[str, Any]) -> str:
    if not precision:
        return (
            "_Sin corridas registradas todavía._ Ejecuta la evaluación y vuelve a "
            "generar el informe:\n\n"
            "```bash\nuv run python -m scripts.evaluar --modelo <modelo>\n```\n"
        )
    lineas = [
        "| Modelo | Corridas | Cita correcta | Honestidad en trampas |",
        "|--------|----------|---------------|-----------------------|",
    ]
    for modelo in sorted(precision):
        d = precision[modelo]
        lineas.append(
            f"| `{modelo}` | {d['corridas']} | {barra(d['cita_tasa'])} | "
            f"{barra(d['honestidad_tasa'])} |"
        )
    return "\n".join(lineas) + "\n"


def _seccion_usabilidad(usabilidad: dict[str, Any] | None) -> str:
    if usabilidad is None:
        return (
            "_Sin datos de usabilidad._ Tabula las respuestas y regenera:\n\n"
            "```bash\nuv run python -m scripts.tabular_usabilidad <csv>\n```\n"
        )
    lineas = [
        f"Participantes: **{usabilidad['n_participantes']}** "
        f"(fuente: `{usabilidad['origen']}`). "
        f"SUS global: **{usabilidad['sus_global']}** "
        f"({banda_sus(usabilidad['sus_global'])}).",
        "",
        "| Rol | n | Completitud | SUS medio | Banda |",
        "|-----|---|-------------|-----------|-------|",
    ]
    for rol, m in usabilidad["por_rol"].items():
        lineas.append(
            f"| {rol} | {int(m['participantes'])} | "
            f"{barra(m['tasa_completitud'])} | {m['sus_medio']:.1f} | "
            f"{banda_sus(m['sus_medio'])} |"
        )
    return "\n".join(lineas) + "\n"


def _seccion_seguridad(seguridad: dict[str, Any]) -> str:
    lineas = []
    pytest = seguridad.get("pytest")
    if pytest is not None:
        estado = "todas en verde" if pytest["fallidas"] == 0 else "CON FALLOS"
        lineas.append(
            f"Suite `tests/security/`: **{pytest['pasadas']} pruebas** "
            f"({pytest['fallidas']} fallos — {estado})."
        )
    else:
        lineas.append("Suite `tests/security/`: conteo omitido (`--sin-seguridad`).")
    stride = seguridad.get("stride")
    if stride is not None:
        lineas.append(
            f"Cobertura STRIDE: **{stride['cubiertas']}/{stride['total']}** amenazas "
            f"del Maestro §7.1 con prueba o justificación "
            f"(detalle en [cobertura_stride.md](cobertura_stride.md))."
        )
    return "\n".join(lineas) + "\n"


def _hallazgos(precision: dict[str, Any], usabilidad: dict[str, Any] | None) -> str:
    """Hallazgos derivados de los datos disponibles (honestos, sin inventar)."""
    puntos: list[str] = []
    if len(precision) >= 2:
        mejor = max(precision, key=lambda m: precision[m]["cita_tasa"])
        puntos.append(
            f"Entre los modelos evaluados, `{mejor}` obtuvo la mayor tasa de cita "
            f"correcta ({precision[mejor]['cita_tasa']:.0%})."
        )
    elif len(precision) == 1:
        puntos.append(
            "Solo se evaluó un modelo; la comparación entre modelos (recomendada "
            "por la guía) queda pendiente de una segunda corrida."
        )
    if usabilidad is not None:
        puntos.append(
            f"La usabilidad global se sitúa en la banda "
            f"'{banda_sus(usabilidad['sus_global'])}' (SUS {usabilidad['sus_global']})."
        )
    if not puntos:
        puntos.append("_Pendiente de las corridas de evaluación y usabilidad reales._")
    return "\n".join(f"- {p}" for p in puntos) + "\n"


def componer_informe(
    *,
    precision: dict[str, Any],
    usabilidad: dict[str, Any] | None,
    seguridad: dict[str, Any],
) -> str:
    """Compone el informe completo en Markdown (determinista para datos fijos)."""
    return "\n".join(
        [
            "# Informe de validación — SGCA-Ciber",
            "",
            "> Documento **generado** por `scripts/generar_informe.py` desde los datos",
            "> de las tareas 8.2–8.4. No editar a mano: regenerar con el script.",
            "> Con los mismos datos se reproduce idéntico (sin fecha de reloj).",
            "",
            "## 1. Metodología",
            "",
            "La validación se apoya en tres instrumentos reproducibles:",
            "",
            "- **Precisión (8.2):** conjunto dorado de preguntas (`tests/eval/"
            "conjunto_dorado.yaml`) evaluado con una rúbrica versionada "
            "(`tests/eval/rubrica.md`); se califica automáticamente la **cita "
            "correcta** y la **honestidad en trampas** (declarar la ausencia sin "
            "inventar).",
            "- **Usabilidad (8.3):** guiones por rol con tareas medibles y el "
            "cuestionario **SUS** (System Usability Scale); se mide completitud, "
            "tiempo, errores y puntaje SUS.",
            "- **Seguridad (8.4):** suite `tests/security/` mapeada 1:1 al modelo de "
            "amenazas **STRIDE** del Documento Maestro (§7.1).",
            "",
            "## 2. Resultados por objetivo específico",
            "",
            "> El Documento Maestro no numera objetivos específicos; se agrupan "
            "aquí en tres ejes de validación. Ajusta la numeración (OE-n) a la "
            "de tu tesis.",
            "",
            "### OE-1 — Precisión del asistente RAG",
            "",
            _seccion_precision(precision),
            "### OE-2 — Usabilidad",
            "",
            _seccion_usabilidad(usabilidad),
            "### OE-3 — Seguridad y robustez",
            "",
            _seccion_seguridad(seguridad),
            "## 3. Hallazgos",
            "",
            _hallazgos(precision, usabilidad),
            "## 4. Mejoras aplicadas",
            "",
            "_Registra aquí las mejoras derivadas de la evaluación (p. ej. ajustes de "
            "recuperación tras revisar citas fallidas, reglas afinadas tras falsos "
            "positivos). Cada mejora debe apuntar al hallazgo que la motivó._",
            "",
            "## 5. Limitaciones declaradas",
            "",
            "- El núcleo es **100% offline** (ADR-005); el enriquecimiento en línea es "
            "opcional y degrada sin romper el flujo, por lo que no se valida "
            "disponibilidad de terceros.",
            "- La muestra de usabilidad es pequeña (3–5 por rol): los resultados son "
            "indicativos, no inferencia estadística.",
            "- La corrección de **contenido** de las respuestas la juzga un humano con "
            "rúbrica; no se usó LLM-como-juez para evitar su sesgo.",
            "- El conjunto dorado y los conectores de Opción B son de alcance acotado "
            "(prototipo de tesis, no producto).",
            "",
        ]
    )


# --------------------------------------------------------------------------- #
# CLI.
# --------------------------------------------------------------------------- #
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Genera el informe de validación (8.5)."
    )
    parser.add_argument("--resultados", type=Path, default=_RESULTADOS)
    parser.add_argument("--usabilidad", type=Path, default=_USABILIDAD)
    parser.add_argument("--salida", type=Path, default=_SALIDA)
    parser.add_argument(
        "--sin-seguridad",
        action="store_true",
        help="no correr la suite de seguridad (informe más rápido)",
    )
    args = parser.parse_args(argv)

    informe = componer_informe(
        precision=datos_precision(args.resultados),
        usabilidad=datos_usabilidad(args.usabilidad),
        seguridad=datos_seguridad(
            _RAIZ, _COBERTURA_STRIDE, correr=not args.sin_seguridad
        ),
    )
    args.salida.write_text(informe, encoding="utf-8")
    print(f"Informe escrito en {args.salida}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
