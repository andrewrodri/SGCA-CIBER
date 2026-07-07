"""Registro del catálogo de reglas de detección curadas ( — Sigma).

Recorre ``rules/sigma/`` (reglas Sigma vendorizadas del repo SigmaHQ, licencia DRL
1.1 — ver NOTICE y ``rules/sigma/LICENSE``), parsea el YAML de cada regla y hace
un **upsert idempotente** en DETECTION_RULES:

- ``title``           -> ``name``
- (fijo)              -> ``type = 'sigma'``
- ruta relativa       -> ``rule_ref`` (clave natural del upsert; archivos ↔ filas 1:1)
- ``level``           -> ``severity``
- tags ``attack.tXXXX`` -> ``mitre_attack`` (solo IDs de técnica, en mayúscula)
- ``description`` + ``logsource`` -> ``description`` (la fuente que dispara la regla)

Una regla sin técnica ATT&CK se registra igualmente con ``mitre_attack`` vacío y
una advertencia (no es un error: hay reglas legítimas sin mapear).

 — firmas YARA: ``registrar_firmas_yara`` hace lo análogo con
``rules/yara/`` (firmas de YARA-Rules, GPLv2 — ver NOTICE y ``rules/yara/LICENSE``),
``type='yara'``. Cada firma se **compila con** ``yara.compile()`` antes de
registrarla; la que no compile (sintaxis o módulo no disponible, p. ej.
``cuckoo``) se RECHAZA y reporta sin abortar el resto.

Resiliencia por lotes (como la ingesta 2.8): un YAML corrupto o una firma que no
compila se reportan y el resto SIGUE; el script termina con código 1 para que CI
lo note.

NO evalúa nada contra logs/archivos (eso son los motores de la 5.3/5.4). Es solo
el registrador del catálogo.

Uso (dentro del contenedor o en local):
    python -m scripts.registrar_reglas   # registra Sigma y YARA a la vez
"""

from __future__ import annotations

import argparse
import logging
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
import yara
from sqlmodel import Session, select

from scripts.validar_corpus import _tabla
from sgca.core.database import get_session
from sgca.models import ReglaDeteccion

log = logging.getLogger(__name__)

# Raíz del repo (este archivo vive en scripts/).
_RAIZ_REPO = Path(__file__).resolve().parents[1]
REGLAS_SIGMA_DEFECTO = _RAIZ_REPO / "rules" / "sigma"
REGLAS_YARA_DEFECTO = _RAIZ_REPO / "rules" / "yara"

TIPO_SIGMA = "sigma"
TIPO_YARA = "yara"
SEVERIDAD_DESCONOCIDA = "unknown"
# YARA no tiene 'level' como Sigma; sus firmas son de malware, así que su
# severidad por defecto es alta salvo que la firma diga otra cosa en su meta.
SEVERIDAD_YARA_DEFECTO = "high"

# Un tag de técnica ATT&CK: 'attack.t1490' o 'attack.t1218.005' (con subtécnica).
# Descarta las tácticas ('attack.credential-access') y otros namespaces ('car.*').
_TECNICA_ATTACK = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)

# Identificador de una regla dentro de un archivo YARA (puede haber varias).
_REGLA_YARA = re.compile(
    r"^\s*(?:private\s+|global\s+)*rule\s+([A-Za-z_]\w*)", re.MULTILINE
)

# Estados de una regla tras intentar registrarla (una fila del resumen final).
ESTADO_NUEVA = "NUEVA"
ESTADO_ACTUALIZADA = "ACTUALIZADA"
ESTADO_SIN_CAMBIOS = "SIN CAMBIOS"
ESTADO_RECHAZADA = "RECHAZADA"  # firma YARA que no compila (sintaxis/módulo)
ESTADO_ERROR = "ERROR"


class ReglaInvalida(ValueError):
    """El YAML de la regla no tiene la forma mínima esperada (p. ej. sin título)."""


@dataclass(frozen=True)
class ReglaParseada:
    """Campos de DETECTION_RULES extraídos de una regla Sigma o firma YARA."""

    tipo: str  # TIPO_SIGMA | TIPO_YARA
    name: str
    rule_ref: str
    severity: str
    mitre_attack: str
    description: str


@dataclass
class Resultado:
    """Resultado de registrar una regla (una fila del resumen final)."""

    regla: str
    severity: str
    mitre_attack: str
    estado: str


def extraer_tecnicas(tags: Any) -> str:
    """Devuelve los IDs de técnica ATT&CK de ``tags``, en mayúscula y sin duplicar.

    Ej.: ``['attack.execution', 'attack.t1047', 'car.2016-03-002']`` -> ``'T1047'``.
    El orden de aparición se preserva; las tácticas y otros namespaces se ignoran.
    """
    if not isinstance(tags, list):
        return ""
    tecnicas: list[str] = []
    for tag in tags:
        m = _TECNICA_ATTACK.match(str(tag).strip())
        if m:
            tecnica = m.group(1).upper()
            if tecnica not in tecnicas:
                tecnicas.append(tecnica)
    return ",".join(tecnicas)


def _formatear_logsource(logsource: Any) -> str:
    """Renderiza el ``logsource`` como 'product=…,category=…' (los que haya)."""
    if not isinstance(logsource, dict):
        return ""
    partes = [
        f"{clave}={logsource[clave]}"
        for clave in ("product", "category", "service")
        if logsource.get(clave)
    ]
    return ",".join(partes)


def parsear_regla(ruta: Path, rule_ref: str) -> ReglaParseada:
    """Parsea una regla Sigma en los campos de DETECTION_RULES.

    Anota la fuente de log que dispara la regla dentro de ``description`` (guía
    5.1, paso 3): sirve para los fixtures y el motor de la 5.3. Falla
    (``ReglaInvalida``) si el YAML no trae ``title``.
    """
    datos = yaml.safe_load(ruta.read_text(encoding="utf-8")) or {}
    if not isinstance(datos, dict):
        raise ReglaInvalida(f"{ruta.name}: el YAML no es un mapa de regla Sigma")

    title = str(datos.get("title") or "").strip()
    if not title:
        raise ReglaInvalida(f"{ruta.name}: la regla no tiene 'title'")

    level = str(datos.get("level") or "").strip() or SEVERIDAD_DESCONOCIDA
    mitre = extraer_tecnicas(datos.get("tags"))

    descripcion = str(datos.get("description") or "").strip()
    fuente = _formatear_logsource(datos.get("logsource"))
    if fuente:
        prefijo = f"[logsource: {fuente}]"
        descripcion = f"{prefijo} {descripcion}".strip() if descripcion else prefijo

    return ReglaParseada(
        tipo=TIPO_SIGMA,
        name=title,
        rule_ref=rule_ref,
        severity=level,
        mitre_attack=mitre,
        description=descripcion,
    )


def parsear_firma_yara(ruta: Path, rule_ref: str) -> ReglaParseada:
    """Parsea una firma YARA (ya compilada) en los campos de DETECTION_RULES.

    Un archivo ``.yar`` puede contener varias reglas YARA; se registra como UNA
    fila (``name`` = nombre del archivo, ``rule_ref`` = ruta) y se anota en
    ``description`` cuántas reglas trae y sus identificadores. YARA no aporta
    ``level`` ni ATT&CK, así que la severidad es la de defecto y ``mitre_attack``
    queda vacío.
    """
    texto = ruta.read_text(encoding="utf-8", errors="ignore")
    ids = _REGLA_YARA.findall(texto)
    descripcion = f"[yara: {len(ids)} regla(s): {', '.join(ids)}]"
    return ReglaParseada(
        tipo=TIPO_YARA,
        name=ruta.stem,
        rule_ref=rule_ref,
        severity=SEVERIDAD_YARA_DEFECTO,
        mitre_attack="",
        description=descripcion,
    )


def _upsert(session: Session, p: ReglaParseada) -> str:
    """Inserta o actualiza por ``rule_ref`` (idempotente); devuelve el estado."""
    existente = session.exec(
        select(ReglaDeteccion).where(ReglaDeteccion.rule_ref == p.rule_ref)
    ).first()

    if existente is None:
        session.add(
            ReglaDeteccion(
                name=p.name,
                type=p.tipo,
                rule_ref=p.rule_ref,
                severity=p.severity,
                mitre_attack=p.mitre_attack,
                description=p.description,
            )
        )
        return ESTADO_NUEVA

    sin_cambios = (
        existente.name == p.name
        and existente.type == p.tipo
        and existente.severity == p.severity
        and existente.mitre_attack == p.mitre_attack
        and existente.description == p.description
    )
    if sin_cambios:
        return ESTADO_SIN_CAMBIOS

    existente.name = p.name
    existente.type = p.tipo
    existente.severity = p.severity
    existente.mitre_attack = p.mitre_attack
    existente.description = p.description
    session.add(existente)
    return ESTADO_ACTUALIZADA


def _rule_ref(ruta: Path, repo_raiz: Path) -> str:
    """Ruta relativa a ``repo_raiz`` en posix; es la clave estable del upsert."""
    try:
        return ruta.resolve().relative_to(repo_raiz.resolve()).as_posix()
    except ValueError:
        return ruta.name  # fuera del árbol del repo (p. ej. tmp de pruebas)


def registrar_reglas(
    session: Session, reglas_dir: Path, *, repo_raiz: Path = _RAIZ_REPO
) -> list[Resultado]:
    """Registra todas las reglas ``*.yml`` de ``reglas_dir`` (upsert idempotente).

    ``rule_ref`` es la ruta relativa a ``repo_raiz`` en formato posix, estable
    entre corridas: es la clave del upsert, así que una segunda pasada no
    duplica filas. Un YAML corrupto se marca ERROR y no aborta el resto.
    """
    resultados: list[Resultado] = []
    for ruta in sorted(reglas_dir.glob("*.yml")):
        rule_ref = _rule_ref(ruta, repo_raiz)
        try:
            parseada = parsear_regla(ruta, rule_ref)
            estado = _upsert(session, parseada)
        except Exception:
            log.exception("Registro: fallo al procesar %s; se continúa", ruta.name)
            resultados.append(Resultado(ruta.name, "-", "-", ESTADO_ERROR))
            continue

        if not parseada.mitre_attack:
            log.warning("Regla sin técnica ATT&CK: %s (mitre_attack vacío)", ruta.name)

        resultados.append(
            Resultado(
                parseada.name,
                parseada.severity,
                parseada.mitre_attack or "(sin ATT&CK)",
                estado,
            )
        )

    return resultados


def registrar_firmas_yara(
    session: Session, firmas_dir: Path, *, repo_raiz: Path = _RAIZ_REPO
) -> list[Resultado]:
    """Registra las firmas ``*.yar`` de ``firmas_dir`` (upsert idempotente).

    Cada firma se **compila con** ``yara.compile()`` ANTES de registrarla: la que
    no compile (error de sintaxis o módulo no disponible, p. ej. ``cuckoo``) se
    RECHAZA con un mensaje útil y se reporta, SIN abortar el resto (así el fallo
    se detecta en el registro y no en caliente en el Vigilante de la 5.4).
    """
    resultados: list[Resultado] = []
    for ruta in sorted(firmas_dir.glob("*.yar")):
        rule_ref = _rule_ref(ruta, repo_raiz)
        try:
            yara.compile(filepath=str(ruta))
        except yara.Error as exc:
            log.warning("Firma YARA rechazada (%s): %s", ruta.name, exc)
            resultados.append(Resultado(ruta.name, "-", "-", ESTADO_RECHAZADA))
            continue

        try:
            parseada = parsear_firma_yara(ruta, rule_ref)
            estado = _upsert(session, parseada)
        except Exception:
            log.exception("Registro: fallo al procesar %s; se continúa", ruta.name)
            resultados.append(Resultado(ruta.name, "-", "-", ESTADO_ERROR))
            continue

        resultados.append(
            Resultado(parseada.name, parseada.severity, "(sin ATT&CK)", estado)
        )

    return resultados


def formatear_resumen(
    resultados: list[Resultado], titulo: str = "Registro de reglas Sigma:"
) -> str:
    """Renderiza la tabla ``Regla | Severidad | ATT&CK | Estado`` con totales."""
    filas = [(r.regla, r.severity, r.mitre_attack, r.estado) for r in resultados]
    nuevas = sum(1 for r in resultados if r.estado == ESTADO_NUEVA)
    actualizadas = sum(1 for r in resultados if r.estado == ESTADO_ACTUALIZADA)
    rechazadas = sum(1 for r in resultados if r.estado == ESTADO_RECHAZADA)
    errores = sum(1 for r in resultados if r.estado == ESTADO_ERROR)
    sin_attack = sum(1 for r in resultados if r.mitre_attack == "(sin ATT&CK)")
    filas.append(
        (
            "TOTAL",
            f"{len(resultados)} reglas",
            f"{sin_attack} sin ATT&CK",
            f"{nuevas} nuevas / {actualizadas} act. / "
            f"{rechazadas} rech. / {errores} error(es)",
        )
    )
    return _tabla(titulo, ("Regla", "Severidad", "ATT&CK", "Estado"), filas)


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    parser = argparse.ArgumentParser(
        description="Registra reglas Sigma y firmas YARA curadas en DETECTION_RULES."
    )
    parser.add_argument(
        "--reglas",
        type=Path,
        default=REGLAS_SIGMA_DEFECTO,
        help="Carpeta con las reglas Sigma (*.yml).",
    )
    parser.add_argument(
        "--yara",
        type=Path,
        default=REGLAS_YARA_DEFECTO,
        help="Carpeta con las firmas YARA (*.yar).",
    )
    args = parser.parse_args(argv)

    if not args.reglas.is_dir() and not args.yara.is_dir():
        log.error(
            "No se encontró ni %s ni %s; nada que registrar.", args.reglas, args.yara
        )
        return 1

    resultados: list[Resultado] = []
    with get_session() as db:
        if args.reglas.is_dir():
            sigma = registrar_reglas(db, args.reglas)
            log.info("\n%s", formatear_resumen(sigma, "Registro de reglas Sigma:"))
            resultados += sigma
        if args.yara.is_dir():
            yar = registrar_firmas_yara(db, args.yara)
            log.info("\n%s", formatear_resumen(yar, "Registro de firmas YARA:"))
            resultados += yar

    fallo = any(r.estado in (ESTADO_ERROR, ESTADO_RECHAZADA) for r in resultados)
    return 1 if fallo else 0


if __name__ == "__main__":
    sys.exit(main())
