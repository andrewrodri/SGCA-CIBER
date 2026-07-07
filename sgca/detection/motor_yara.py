"""Motor de escaneo YARA.

Compila UNA vez las firmas YARA **habilitadas** de DETECTION_RULES y expone
``escanear_archivo(path)`` y ``escanear_buffer(datos)``. Cada firma se compila
por separado: la que no compile se OMITE con una advertencia (nunca tumba el
resto), y las buenas se unen en un solo ``yara.Rules`` con ``namespace`` = id de
la fila de DETECTION_RULES, para mapear cada coincidencia de vuelta a su regla.

Límite de tamaño OBLIGATORIO: un archivo/buffer que supere ``config.yara_size_max``
se omite y registra en vez de congelar el ciclo del Vigilante (5.5) con un ISO de
8 GB. El escaneo lleva ``timeout`` para que una firma patológica no cuelgue.

Escaneo dentro de ZIP: un archivo ZIP se escanea primero tal cual (por si la
firma casa contra sus bytes crudos) y luego se extrae y escanea CADA entrada en
memoria (recursivo, para zips anidados), sin tocar disco. Dos topes evitan una
"zip bomb": ``yara_zip_max_profundidad`` (anidamiento máximo) y
``yara_zip_max_bytes`` (total descomprimido acumulado por archivo). Ambos se
comprueban contra el tamaño DECLARADO de cada entrada (metadato del ZIP) ANTES
de descomprimirla, para no materializar el contenido si ya se sabe que excede
el tope.

Patrones absorbidos (solo la forma, no el código; ver NOTICE):
- **Shuffle/yara** (python-apps, MIT): manejo de resultados de ``rules.match()``
  (``rule``, ``tags``, ``strings``), ``timeout`` y fallo-por-regla → saltar.
- **LOKI** (GPLv3): escaneo de archivo por firmas YARA (la parte de hashes se
  difiere hasta el enriquecimiento IOC de la Fase 6).

NO recorre carpetas ni decide qué escanear: eso es del Vigilante (5.5). Aquí solo
está el motor.
"""

from __future__ import annotations

import io
import logging
import zipfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

import yara
from sqlmodel import Session, col, select

from sgca.core.config import config
from sgca.models import ReglaDeteccion

log = logging.getLogger(__name__)

# Este archivo vive en sgca/detection/: raíz del repo para resolver rule_ref.
_RAIZ_REPO = Path(__file__).resolve().parents[2]

# Tope de identificadores de cadena que guardamos por coincidencia (patrón
# Shuffle): evita que un match masivo desborde raw_match.
_TOPE_STRINGS = 20


@dataclass(frozen=True)
class CoincidenciaYara:
    """Resultado de una firma YARA que casó contra un archivo o buffer."""

    rule_id: int  # fila de DETECTION_RULES (o -1 si no mapea)
    severity: str
    yara_rule: str  # nombre interno de la regla YARA que casó
    tags: tuple[str, ...]
    raw_match: str  # resumen de los identificadores que casaron, con tope


def _truncar(texto: str, limite: int) -> str:
    """Trunca ``texto`` a ``limite`` caracteres, marcando el recorte."""
    if len(texto) <= limite:
        return texto
    return texto[:limite] + "…[truncado]"


class MotorYara:
    """Escáner de firmas YARA ya compiladas, con límite de tamaño y timeout."""

    def __init__(
        self,
        reglas: yara.Rules | None,
        severidades: Mapping[str, str],
        *,
        size_max: int,
        timeout: int,
        zip_max_bytes: int = 100 * 1024 * 1024,
        zip_max_profundidad: int = 2,
    ) -> None:
        self._reglas = reglas
        self._sev = dict(severidades)  # namespace (str(id)) -> severidad
        self._size_max = size_max
        self._timeout = timeout
        self._zip_max_bytes = zip_max_bytes
        self._zip_max_profundidad = zip_max_profundidad

    @property
    def num_firmas(self) -> int:
        return len(self._sev)

    def escanear_buffer(
        self, datos: bytes, *, origen: str = "<buffer>"
    ) -> list[CoincidenciaYara]:
        """Escanea un buffer en memoria (y su contenido ZIP, si lo es)."""
        return self._escanear(datos, origen=origen, profundidad=0)

    def escanear_archivo(self, path: str | Path) -> list[CoincidenciaYara]:
        """Escanea un archivo; lo omite (y registra) si es inaccesible o gigante."""
        if self._reglas is None:
            return []
        p = Path(path)
        try:
            tam = p.stat().st_size
        except OSError as exc:
            log.warning("Escaneo YARA omitido: no se accede a %s: %s", p, exc)
            return []
        if tam > self._size_max:
            log.warning(
                "Escaneo YARA omitido: %s supera el límite (%d > %d bytes)",
                p,
                tam,
                self._size_max,
            )
            return []
        matches = self._reglas.match(filepath=str(p), timeout=self._timeout)
        coincidencias = [self._a_coincidencia(m) for m in matches]
        if zipfile.is_zipfile(p):
            try:
                datos = p.read_bytes()
            except OSError as exc:
                log.warning(
                    "No se pudo leer %s para inspeccionar su contenido ZIP: %s", p, exc
                )
                return coincidencias
            coincidencias.extend(
                self._escanear_zip(datos, origen=str(p), profundidad=0)
            )
        return coincidencias

    def _escanear(
        self, datos: bytes, *, origen: str, profundidad: int
    ) -> list[CoincidenciaYara]:
        """Escanea un buffer; si es un ZIP, también recorre su contenido."""
        if self._reglas is None:
            return []
        if len(datos) > self._size_max:
            log.warning(
                "Escaneo YARA omitido: %s supera el límite (%d > %d bytes)",
                origen,
                len(datos),
                self._size_max,
            )
            return []
        matches = self._reglas.match(data=datos, timeout=self._timeout)
        coincidencias = [self._a_coincidencia(m) for m in matches]
        if zipfile.is_zipfile(io.BytesIO(datos)):
            coincidencias.extend(
                self._escanear_zip(datos, origen=origen, profundidad=profundidad)
            )
        return coincidencias

    def _escanear_zip(
        self, datos: bytes, *, origen: str, profundidad: int
    ) -> list[CoincidenciaYara]:
        """Extrae y escanea cada entrada de un ZIP, con tope de tamaño y anidamiento.

        El tamaño de cada entrada se comprueba contra el metadato DECLARADO del
        ZIP antes de descomprimirla (``zf.read``), para no materializar en
        memoria una entrada que ya se sabe que excede el tope.
        """
        if profundidad >= self._zip_max_profundidad:
            log.warning(
                "ZIP omitido (%s): profundidad máxima de anidamiento (%d) alcanzada",
                origen,
                self._zip_max_profundidad,
            )
            return []
        coincidencias: list[CoincidenciaYara] = []
        total = 0
        try:
            with zipfile.ZipFile(io.BytesIO(datos)) as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    total += info.file_size
                    if total > self._zip_max_bytes:
                        log.warning(
                            "ZIP omitido (%s): tamaño descomprimido total supera "
                            "el tope (%d > %d bytes)",
                            origen,
                            total,
                            self._zip_max_bytes,
                        )
                        break
                    if info.file_size > self._size_max:
                        log.warning(
                            "Entrada de ZIP omitida (%s!%s): %d bytes supera el "
                            "tope por archivo (%d)",
                            origen,
                            info.filename,
                            info.file_size,
                            self._size_max,
                        )
                        continue
                    try:
                        contenido = zf.read(info)
                    except (RuntimeError, zipfile.BadZipFile, OSError) as exc:
                        log.warning(
                            "Entrada de ZIP ilegible (%s!%s): %s",
                            origen,
                            info.filename,
                            exc,
                        )
                        continue
                    coincidencias.extend(
                        self._escanear(
                            contenido,
                            origen=f"{origen}!{info.filename}",
                            profundidad=profundidad + 1,
                        )
                    )
        except (zipfile.BadZipFile, OSError) as exc:
            log.warning("ZIP corrupto u omitido (%s): %s", origen, exc)
        return coincidencias

    def _a_coincidencia(self, match: yara.Match) -> CoincidenciaYara:
        ns = str(match.namespace)
        rule_id = int(ns) if ns.lstrip("-").isdigit() else -1
        identificadores = [s.identifier for s in match.strings][:_TOPE_STRINGS]
        raw = _truncar(
            f"yara={match.rule} strings={','.join(identificadores)}",
            config.raw_match_max,
        )
        return CoincidenciaYara(
            rule_id=rule_id,
            severity=self._sev.get(ns, "unknown"),
            yara_rule=str(match.rule),
            tags=tuple(match.tags),
            raw_match=raw,
        )


def cargar_motor_yara(
    session: Session,
    *,
    raiz: Path = _RAIZ_REPO,
    size_max: int | None = None,
    timeout: int | None = None,
    zip_max_bytes: int | None = None,
    zip_max_profundidad: int | None = None,
) -> MotorYara:
    """Compila UNA vez las firmas YARA habilitadas de DETECTION_RULES.

    Compila cada firma por separado para poder SALTAR la que no compile (con
    advertencia) sin abortar el resto; las buenas se unen en un solo
    ``yara.Rules`` con ``namespace`` = id de la fila. ``rule_ref`` se resuelve
    contra ``raiz``.
    """
    tam = size_max if size_max is not None else config.yara_size_max
    tout = timeout if timeout is not None else config.yara_timeout
    zip_bytes = (
        zip_max_bytes if zip_max_bytes is not None else config.yara_zip_max_bytes
    )
    zip_prof = (
        zip_max_profundidad
        if zip_max_profundidad is not None
        else config.yara_zip_max_profundidad
    )

    filas = session.exec(
        select(ReglaDeteccion).where(
            col(ReglaDeteccion.type) == "yara",
            col(ReglaDeteccion.enabled).is_(True),
        )
    ).all()

    buenas: dict[str, str] = {}
    severidades: dict[str, str] = {}
    for fila in filas:
        assert fila.id is not None
        ruta = (raiz / fila.rule_ref).resolve()
        ns = str(fila.id)
        try:
            yara.compile(filepath=str(ruta))  # validación individual (salta la mala)
        except yara.Error as exc:
            log.warning("Firma YARA omitida (%s): %s", fila.rule_ref, exc)
            continue
        buenas[ns] = str(ruta)
        severidades[ns] = fila.severity

    reglas = yara.compile(filepaths=buenas) if buenas else None
    log.info("Motor YARA cargado: %d/%d firmas compiladas", len(buenas), len(filas))
    return MotorYara(
        reglas,
        severidades,
        size_max=tam,
        timeout=tout,
        zip_max_bytes=zip_bytes,
        zip_max_profundidad=zip_prof,
    )
