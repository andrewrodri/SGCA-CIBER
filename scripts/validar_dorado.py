"""Validación del conjunto dorado de evaluación.

Carga ``tests/eval/conjunto_dorado.yaml``, lo valida contra el esquema Pydantic
(``tests/eval/esquema.py``) e imprime un resumen de la distribución (por
categoría, módulo y rol, y nº de trampas). Devuelve código de salida 1 si el
archivo no valida, 0 si está bien formado. Pensado para CI y para revisar el
instrumento antes de medir.

Uso (desde la raíz del repo):
    python -m scripts.validar_dorado
"""

from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

import yaml
from pydantic import ValidationError

from tests.eval.esquema import ConjuntoDorado

_RAIZ_REPO = Path(__file__).resolve().parents[1]
DORADO_DEFECTO = _RAIZ_REPO / "tests" / "eval" / "conjunto_dorado.yaml"


def cargar(ruta: Path) -> ConjuntoDorado:
    """Lee y valida el conjunto dorado; lanza ``ValidationError`` si no cumple."""
    datos = yaml.safe_load(ruta.read_text(encoding="utf-8"))
    return ConjuntoDorado.model_validate(datos)


def _resumen(conjunto: ConjuntoDorado) -> str:
    """Devuelve un resumen legible de la distribución del conjunto."""
    por_categoria = Counter(e.categoria for e in conjunto.entradas)
    por_modulo = Counter(e.modulo for e in conjunto.entradas)
    por_rol = Counter(e.rol for e in conjunto.entradas)
    lineas = [
        f"Conjunto dorado v{conjunto.version} "
        f"({'BORRADOR' if conjunto.borrador else 'definitivo'})",
        f"Total de entradas: {len(conjunto.entradas)}",
        f"Por categoría: {dict(por_categoria)}",
        f"Por módulo:    {dict(por_modulo)}",
        f"Por rol:       {dict(por_rol)}",
    ]
    return "\n".join(lineas)


def main() -> int:
    if not DORADO_DEFECTO.is_file():
        print(f"ERROR: no se encontró el conjunto en {DORADO_DEFECTO}")
        return 1
    try:
        conjunto = cargar(DORADO_DEFECTO)
    except (ValidationError, yaml.YAMLError) as exc:
        print("RESULTADO: el conjunto dorado NO valida.")
        print(exc)
        return 1
    print(_resumen(conjunto))
    print()
    if conjunto.borrador:
        print("AVISO: es un BORRADOR; revísalo y sustitúyelo antes de medir (8.2).")
    print("RESULTADO: conjunto dorado válido.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
