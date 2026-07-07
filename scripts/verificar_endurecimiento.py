"""Verificación de endurecimiento del sistema.

Corre una batería de controles de seguridad y emite un reporte ``PASA/FALLA/
OMITIDO`` por control con código de salida (0 = todo verde, 1 = algún FALLA).
Pensado para CI y para ejecutar a mano antes de un despliegue.

Controles:
  1. **Permisos de ``data/``** — el directorio de persistencia no debe exponer
     permisos a grupo/otros (equivale a ~700). Es un control POSIX: en Windows
     se marca OMITIDO (allí no aplica; el núcleo corre en Docker/Linux, donde el
     control es real). Informa el ``umask`` del proceso.
  2. **Secretos en el repositorio** — escaneo por patrones de los archivos
     versionados (``git ls-files``) buscando claves privadas, asignaciones de
     credenciales y tokens largos. Respeta la convención ``pragma: allowlist
     secret`` (la misma de detect-secrets, el hook de pre-commit que actúa como
     control complementario). Plantar un secreto de prueba lo pone en rojo.
  3. **Patrones sensibles en los logs** — grep de credenciales (contraseñas,
     hashes de contraseña, api_key, tokens, claves privadas) bajo
     ``data/logs``. El logging del proyecto nunca debe filtrar secretos; este
     control lo verifica de forma automatizada. Dir ausente/vacío = PASA.

Uso (dentro del contenedor o en local):
    python -m scripts.verificar_endurecimiento
"""

from __future__ import annotations

import os
import re
import stat
import subprocess
import sys
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from sgca.core.config import config

# Estados posibles de un control.
PASA = "PASA"
FALLA = "FALLA"
OMITIDO = "OMITIDO"

_RAIZ_REPO = Path(__file__).resolve().parents[1]

# Marca (convención de detect-secrets) que exime a una línea del escaneo.
_ALLOWLIST = "pragma: allowlist secret"

# Extensiones de log que se inspeccionan en busca de fugas.
_EXT_LOG = (".log", ".txt", ".jsonl", ".ndjson", ".out")

# Patrones que delatan un secreto en un archivo del repositorio.
_PATRONES_SECRETO: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "clave_privada",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
    ),
    (
        "asignacion_secreto",
        re.compile(
            r"""(?i)\b(?:api[_-]?key|secret[_-]?key|secret|passwd|password|token|"""
            r"""access[_-]?key)\b\s*[:=]\s*['"][^'"]{6,}['"]"""
        ),
    ),
    (
        "token_largo",
        re.compile(
            r"""(?i)\b(?:key|token|secret)\b['"]?\s*[:=]\s*['"][A-Za-z0-9+/_-]{24,}['"]"""
        ),
    ),
)

# Patrones que delatan una credencial filtrada en un log.
_PATRONES_LOG: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("password", re.compile(r"(?i)\b(?:password|passwd|contrase[nñ]a)\b\s*[:=]")),
    # "hash" del Maestro se interpreta como hash de CONTRASEÑA (bcrypt/argon2):
    # su prefijo delata la fuga aunque no aparezca la palabra "password".
    ("password_hash", re.compile(r"(?i)password_hash|\$2[aby]\$|\$argon2")),
    ("api_key", re.compile(r"(?i)\b(?:api[_-]?key|apikey|access[_-]?key)\b\s*[:=]")),
    ("token", re.compile(r"(?i)\btoken\b\s*[:=]")),
    ("secret", re.compile(r"(?i)\bsecret\b\s*[:=]")),
    ("clave_privada", re.compile(r"-----BEGIN")),
)


@dataclass
class Resultado:
    """Resultado de un control: nombre, estado y detalle legible."""

    nombre: str
    estado: str
    detalle: str


@dataclass
class Hallazgo:
    """Coincidencia de un patrón sensible: dónde y qué patrón (nunca el valor)."""

    archivo: str
    linea: int
    patron: str


# --------------------------------------------------------------------------- #
# Control 1 — permisos de data/.
# --------------------------------------------------------------------------- #
def revisar_permisos_data(data_dir: Path) -> Resultado:
    """Comprueba que ``data/`` no expone permisos a grupo/otros (POSIX)."""
    nombre = "Permisos de data/ (700)"
    if os.name != "posix":
        return Resultado(
            nombre, OMITIDO, "no aplica en Windows (control real en Docker/Linux)"
        )
    if not data_dir.is_dir():
        return Resultado(nombre, FALLA, f"no existe el directorio {data_dir}")
    modo = stat.S_IMODE(data_dir.stat().st_mode)
    umask_actual = _leer_umask()
    detalle = f"modo={modo:03o}, umask={umask_actual:03o}"
    if modo & 0o077:
        return Resultado(nombre, FALLA, f"{detalle} (grupo/otros con permisos)")
    return Resultado(nombre, PASA, detalle)


def _leer_umask() -> int:
    """Lee el umask del proceso sin alterarlo de forma permanente."""
    actual = os.umask(0o022)
    os.umask(actual)
    return actual


# --------------------------------------------------------------------------- #
# Control 2 — secretos en el repositorio.
# --------------------------------------------------------------------------- #
def escanear_secretos(archivos: Iterable[Path], *, base: Path) -> list[Hallazgo]:
    """Escanea los ``archivos`` de texto en busca de patrones de secreto.

    Ignora las líneas marcadas con ``pragma: allowlist secret`` y los archivos
    binarios o ilegibles (no se puede filtrar lo que no se puede leer).
    """
    hallazgos: list[Hallazgo] = []
    for archivo in archivos:
        try:
            texto = archivo.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue  # binario o ilegible: fuera del alcance del escaneo de texto
        rel = (
            archivo.relative_to(base).as_posix()
            if _bajo(archivo, base)
            else str(archivo)
        )
        for n, linea in enumerate(texto.splitlines(), start=1):
            if _ALLOWLIST in linea:
                continue
            for patron_nombre, patron in _PATRONES_SECRETO:
                if patron.search(linea):
                    hallazgos.append(Hallazgo(rel, n, patron_nombre))
                    break
    return hallazgos


def revisar_secretos_repo(raiz: Path) -> Resultado:
    """Escanea los archivos versionados del repositorio en busca de secretos."""
    nombre = "Secretos en el repositorio"
    archivos = _archivos_versionados(raiz)
    # El baseline de detect-secrets cataloga HASHES de secretos (no texto plano):
    # no es una fuga y no debe escanearse.
    archivos = [a for a in archivos if a.name != ".secrets.baseline"]
    hallazgos = escanear_secretos(archivos, base=raiz)
    if hallazgos:
        muestras = ", ".join(
            f"{h.archivo}:{h.linea} ({h.patron})" for h in hallazgos[:5]
        )
        extra = "" if len(hallazgos) <= 5 else f" (+{len(hallazgos) - 5} más)"
        return Resultado(
            nombre, FALLA, f"{len(hallazgos)} coincidencia(s): {muestras}{extra}"
        )
    return Resultado(nombre, PASA, f"{len(archivos)} archivos versionados sin secretos")


def _archivos_versionados(raiz: Path) -> list[Path]:
    """Lista los archivos versionados (``git ls-files``); sin git, recorre disco."""
    try:
        salida = subprocess.run(
            ["git", "-C", str(raiz), "ls-files", "-z"],
            capture_output=True,
            text=True,
            check=True,
        )
        return [raiz / n for n in salida.stdout.split("\0") if n]
    except (OSError, subprocess.CalledProcessError):
        # Sin git: recorre disco excluyendo carpetas de datos/entornos.
        excluir = {".git", "data", ".venv", "node_modules", "__pycache__", ".web"}
        return [
            p
            for p in raiz.rglob("*")
            if p.is_file() and not (set(p.relative_to(raiz).parts) & excluir)
        ]


# --------------------------------------------------------------------------- #
# Control 3 — patrones sensibles en los logs.
# --------------------------------------------------------------------------- #
def escanear_logs(dir_logs: Path) -> list[Hallazgo]:
    """Escanea los logs bajo ``dir_logs`` en busca de credenciales filtradas."""
    if not dir_logs.is_dir():
        return []
    hallazgos: list[Hallazgo] = []
    for archivo in sorted(dir_logs.rglob("*")):
        if not archivo.is_file() or archivo.suffix.lower() not in _EXT_LOG:
            continue
        try:
            texto = archivo.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        rel = archivo.relative_to(dir_logs).as_posix()
        for n, linea in enumerate(texto.splitlines(), start=1):
            for patron_nombre, patron in _PATRONES_LOG:
                if patron.search(linea):
                    hallazgos.append(Hallazgo(rel, n, patron_nombre))
                    break
    return hallazgos


def revisar_logs(dir_logs: Path) -> Resultado:
    """Verifica que los logs de aplicación no filtran credenciales."""
    nombre = "Patrones sensibles en logs"
    if not dir_logs.is_dir():
        return Resultado(nombre, PASA, f"sin logs en {dir_logs} (nada que filtrar)")
    hallazgos = escanear_logs(dir_logs)
    if hallazgos:
        # Se reporta ubicación y patrón, NUNCA el valor (no re-filtrar el secreto).
        muestras = ", ".join(
            f"{h.archivo}:{h.linea} ({h.patron})" for h in hallazgos[:5]
        )
        extra = "" if len(hallazgos) <= 5 else f" (+{len(hallazgos) - 5} más)"
        return Resultado(nombre, FALLA, f"{len(hallazgos)} fuga(s): {muestras}{extra}")
    return Resultado(nombre, PASA, "logs sin credenciales")


# --------------------------------------------------------------------------- #
# Orquestación y reporte.
# --------------------------------------------------------------------------- #
def _bajo(ruta: Path, base: Path) -> bool:
    """Indica si ``ruta`` cuelga de ``base`` (para mostrar rutas relativas)."""
    try:
        ruta.relative_to(base)
        return True
    except ValueError:
        return False


def evaluar(*, data_dir: Path, raiz: Path, dir_logs: Path) -> list[Resultado]:
    """Corre los tres controles y devuelve sus resultados."""
    return [
        revisar_permisos_data(data_dir),
        revisar_secretos_repo(raiz),
        revisar_logs(dir_logs),
    ]


def formatear(resultados: Sequence[Resultado]) -> str:
    """Renderiza el reporte de controles en texto de ancho fijo."""
    ancho = max(len(r.nombre) for r in resultados)
    lineas = ["Verificación de endurecimiento", "=" * 44]
    for r in resultados:
        lineas.append(f"[{r.estado:^7}] {r.nombre.ljust(ancho)}  {r.detalle}")
    return "\n".join(lineas)


def main() -> int:
    resultados = evaluar(
        data_dir=config.data_dir,
        raiz=_RAIZ_REPO,
        dir_logs=config.data_dir / "logs",
    )
    print(formatear(resultados))
    print()
    if any(r.estado == FALLA for r in resultados):
        print("RESULTADO: FALLA — hay controles en rojo.")
        return 1
    print("RESULTADO: PASA — endurecimiento verificado.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
