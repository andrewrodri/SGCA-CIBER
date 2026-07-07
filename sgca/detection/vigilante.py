"""Servicio Vigilante — demonio de detección determinista.

Proceso INDEPENDIENTE (``python -m sgca.detection.vigilante``, sin Reflex ni web)
que vigila las fuentes de ``LOG_SOURCES``, evalúa cada línea con el motor Sigma
(5.3) y cada archivo nuevo de una carpeta con el motor YARA (5.4), y persiste las
coincidencias como ``AGENT_ALERTS`` deduplicadas. **PROHIBIDO usar IA aquí**: la
detección es 100 % determinista.

Disciplina EXACTA del Maestro:
- **Lectura incremental** por ``last_offset`` con **detección de rotación**:
  ``tamaño < last_offset`` (persistente) o inode distinto (en memoria) → reinicia
  el offset y lo registra. Solo se procesan líneas COMPLETAS (hasta el último
  ``\\n``); una línea a medio escribir se relee en el siguiente sondeo.
- **Normalización** línea→evento por ``format`` (patrón de *logdissect*, MIT; ver
  NOTICE): registro extensible; hoy trae ``json`` (JSON-lines), base común de
  EVE-JSON/Zeek/Wazuh/Falco. Formato no soportado → se salta la fuente con aviso.
- **Cola + flush por lote** en UNA transacción: por coincidencia
  ``dedup_hash = sha256(rule_id|log_source_id|clave)``; si hay alerta ABIERTA con
  ese hash → ``count+1, last_seen=now``; si no → ``INSERT status='new'``. El
  ``last_offset`` se persiste en el MISMO commit (exactamente-una-vez ante caídas:
  offset y alertas viajan juntos).
- **Una sola conexión de escritura**; ``wal_checkpoint(TRUNCATE)`` en calma;
  **apagado limpio en SIGTERM** (vacía la cola, persiste offsets, cierra).

El Vigilante SONDEA por intervalo (no depende de inotify, poco fiable sobre
bind-mounts de Docker en Windows/macOS).
"""

from __future__ import annotations

import hashlib
import json
import logging
import signal
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from types import FrameType

from sqlmodel import Session, col, select

from sgca.core.config import config
from sgca.models import AlertaAgente, FuenteLog
from sgca.models.base import ahora_utc
from sgca.models.enums import ESTADOS_ALERTA_ABIERTOS, EstadoAlerta

log = logging.getLogger("vigilante")

# Archivo de latido para el healthcheck del contenedor: el bucle del
# demonio lo reescribe en cada ciclo y el orquestador comprueba su frescura. Un
# latido rancio => el proceso está colgado o muerto => contenedor no saludable.
LATIDO_NOMBRE = "vigilante.latido"


def ruta_latido(data_dir: Path) -> Path:
    """Ruta del archivo de latido dentro del directorio de datos compartido."""
    return data_dir / LATIDO_NOMBRE


def escribir_latido(data_dir: Path) -> None:
    """Refresca el latido (marca de tiempo) para señalar que el bucle vive."""
    ruta_latido(data_dir).write_text(str(time.time()), encoding="utf-8")


def latido_fresco(data_dir: Path, *, max_edad_seg: float) -> bool:
    """Indica si el latido existe y se actualizó hace ``<= max_edad_seg`` segundos."""
    try:
        edad = time.time() - ruta_latido(data_dir).stat().st_mtime
    except OSError:
        return False
    return edad <= max_edad_seg


# El flush por lote ocurre al llegar a FLUSH_MAX coincidencias y, en todo caso,
# al final de cada ciclo de sondeo (cada POLL_SEG s), que persiste offsets y
# alertas juntos. Con POLL_SEG=1 s la latencia queda por debajo de los 2 s de la
# guía sin necesidad de un temporizador aparte.
FLUSH_MAX = 50
POLL_SEG = 1.0
# Tras este tiempo de calma (sin alertas), se compacta el WAL una vez.
CHECKPOINT_CALMA_SEG = 300.0
# Tope del resumen legible de la alerta.
_SUMMARY_MAX = 500

Evento = dict[str, object]


# --------------------------------------------------------------------------- #
# Normalización de líneas a eventos (registro extensible por formato).
# --------------------------------------------------------------------------- #
def _norm_json(linea: str) -> Evento | None:
    """Normaliza una línea JSON a un evento; ``None`` si no es un objeto válido."""
    try:
        datos = json.loads(linea)
    except json.JSONDecodeError:
        return None
    return datos if isinstance(datos, dict) else None


_NORMALIZADORES: dict[str, Callable[[str], Evento | None]] = {"json": _norm_json}


def dedup_hash(rule_id: int, log_source_id: int, clave: str) -> str:
    """Hash de deduplicación de una coincidencia (regla + fuente + clave)."""
    crudo = f"{rule_id}|{log_source_id}|{clave}"
    return hashlib.sha256(crudo.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------- #
# Lectura incremental con detección de rotación.
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class _Lectura:
    lineas: list[str]
    nuevo_offset: int
    rotado: bool
    inode: int | None


def leer_incremental(ruta: Path, desde: int, inode_previo: int | None) -> _Lectura:
    """Lee las líneas COMPLETAS nuevas de ``ruta`` desde ``desde``.

    Detecta rotación (inode distinto o el archivo encogió por debajo de ``desde``)
    y en ese caso relee desde el inicio. Nunca devuelve una línea a medio escribir:
    el offset solo avanza hasta el último salto de línea leído.
    """
    st = ruta.stat()
    inode = st.st_ino or None
    rotado = (
        inode_previo is not None and inode is not None and inode != inode_previo
    ) or st.st_size < desde
    inicio = 0 if rotado else desde

    with ruta.open("rb") as f:
        f.seek(inicio)
        datos = f.read()

    corte = datos.rfind(b"\n")
    if corte == -1:  # todavía no hay una línea completa
        return _Lectura([], inicio, rotado, inode)
    completos = datos[: corte + 1]
    texto = completos.decode("utf-8", errors="replace")
    lineas = [ln for ln in texto.splitlines() if ln.strip()]
    return _Lectura(lineas, inicio + len(completos), rotado, inode)


# --------------------------------------------------------------------------- #
# Elemento en cola pendiente de persistir.
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class _EnCola:
    rule_id: int
    log_source_id: int
    rule_type: str  # 'sigma' | 'yara'
    severity: str
    raw_match: str
    clave: str  # clave de deduplicación (contenido normalizado que casó)


def _truncar(texto: str, limite: int) -> str:
    if len(texto) <= limite:
        return texto
    return texto[:limite] + "…[truncado]"


class Vigilante:
    """Demonio de detección: sondea fuentes, evalúa y persiste alertas dedup."""

    def __init__(
        self,
        session: Session,
        motor_sigma: object,
        motor_yara: object,
        *,
        flush_max: int = FLUSH_MAX,
    ) -> None:
        self._session = session
        self._sigma = motor_sigma
        self._yara = motor_yara
        self._flush_max = flush_max

        # Estado en memoria del proceso (no persistente).
        self._offset_mem: dict[int, int] = {}
        self._inode: dict[int, int | None] = {}
        self._vistos: dict[int, set[str]] = {}  # archivos ya escaneados por carpeta
        self._cola: list[_EnCola] = []
        self._parar = threading.Event()
        self._ultima_actividad = time.monotonic()

    # -- Procesamiento de una fuente -------------------------------------- #
    def _procesar_archivo(self, fuente: FuenteLog) -> None:
        """Lee líneas nuevas de un archivo de log y las evalúa con Sigma."""
        assert fuente.id is not None
        norm = _NORMALIZADORES.get(fuente.format)
        if norm is None:
            log.warning(
                "Formato no soportado '%s' en fuente '%s'; se omite",
                fuente.format,
                fuente.name,
            )
            return

        desde = self._offset_mem.get(fuente.id, fuente.last_offset)
        lectura = leer_incremental(Path(fuente.path), desde, self._inode.get(fuente.id))
        self._inode[fuente.id] = lectura.inode
        if lectura.rotado:
            log.info("Rotación detectada en '%s'; offset reiniciado", fuente.name)
        self._offset_mem[fuente.id] = lectura.nuevo_offset

        for linea in lectura.lineas:
            evento = norm(linea)
            if evento is None:
                continue
            for c in self._sigma.evaluar(evento):  # type: ignore[attr-defined]
                self._cola.append(
                    _EnCola(
                        c.rule_id,
                        fuente.id,
                        "sigma",
                        c.severity,
                        c.raw_match,
                        c.raw_match,
                    )
                )

    def _procesar_carpeta(self, fuente: FuenteLog) -> None:
        """Escanea con YARA los archivos NUEVOS de una carpeta vigilada."""
        assert fuente.id is not None
        vistos = self._vistos.setdefault(fuente.id, set())
        for archivo in sorted(Path(fuente.path).iterdir()):
            if not archivo.is_file() or archivo.name in vistos:
                continue
            vistos.add(archivo.name)
            for c in self._yara.escanear_archivo(archivo):  # type: ignore[attr-defined]
                self._cola.append(
                    _EnCola(
                        c.rule_id,
                        fuente.id,
                        "yara",
                        c.severity,
                        c.raw_match,
                        f"{archivo.name}|{c.raw_match}",
                    )
                )

    # -- Persistencia por lote (offset + alertas en la MISMA transacción) -- #
    def _flush(self) -> int:
        """Persiste la cola y los offsets en UNA transacción. Devuelve nº alertas."""
        alertas = len(self._cola)
        ahora = ahora_utc()
        for item in self._cola:
            h = dedup_hash(item.rule_id, item.log_source_id, item.clave)
            abierta = self._session.exec(
                select(AlertaAgente).where(
                    AlertaAgente.dedup_hash == h,
                    col(AlertaAgente.status).in_(ESTADOS_ALERTA_ABIERTOS),
                )
            ).first()
            if abierta is not None:
                abierta.count += 1
                abierta.last_seen = ahora
                self._session.add(abierta)
            else:
                self._session.add(
                    AlertaAgente(
                        rule_id=item.rule_id,
                        log_source_id=item.log_source_id,
                        rule_type=item.rule_type,
                        severity=item.severity,
                        raw_match=item.raw_match,
                        summary=_truncar(
                            f"[{item.rule_type}] {item.raw_match}", _SUMMARY_MAX
                        ),
                        status=EstadoAlerta.NEW,
                        dedup_hash=h,
                    )
                )

        for sid, off in self._offset_mem.items():
            fila = self._session.get(FuenteLog, sid)
            if fila is not None and fila.last_offset != off:
                fila.last_offset = off
                self._session.add(fila)

        self._session.commit()
        self._cola.clear()
        if alertas:
            self._ultima_actividad = time.monotonic()
        return alertas

    def procesar_una_vez(self) -> int:
        """Un ciclo de sondeo: lee todas las fuentes y persiste. Devuelve nº alertas."""
        total = 0
        fuentes = self._session.exec(
            select(FuenteLog).where(col(FuenteLog.enabled).is_(True))
        ).all()
        for fuente in fuentes:
            try:
                if Path(fuente.path).is_dir():
                    self._procesar_carpeta(fuente)
                else:
                    self._procesar_archivo(fuente)
            except FileNotFoundError:
                log.warning(
                    "Fuente '%s' desapareció (%s); se continúa",
                    fuente.name,
                    fuente.path,
                )
            except OSError as exc:
                log.warning("Fuente '%s' inaccesible: %s", fuente.name, exc)
            if len(self._cola) >= self._flush_max:
                total += self._flush()
        # Flush final del ciclo: persiste alertas restantes y offsets avanzados.
        total += self._flush()
        return total

    # -- Bucle del demonio ------------------------------------------------- #
    def _quizas_checkpoint(self) -> None:
        """Compacta el WAL una vez si el sistema lleva un rato en calma."""
        if time.monotonic() - self._ultima_actividad >= CHECKPOINT_CALMA_SEG:
            self._session.connection().exec_driver_sql(
                "PRAGMA wal_checkpoint(TRUNCATE)"
            )
            self._ultima_actividad = time.monotonic()

    def solicitar_apagado(self) -> None:
        self._parar.set()

    def run(self, *, poll_seg: float = POLL_SEG) -> None:
        """Bucle principal hasta recibir SIGTERM/SIGINT (apagado limpio)."""
        signal.signal(signal.SIGTERM, self._manejar_senal)
        signal.signal(signal.SIGINT, self._manejar_senal)
        log.info("Vigilante activo (poll=%ss)", poll_seg)
        escribir_latido(config.data_dir)  # latido inicial al arrancar el bucle

        while not self._parar.wait(poll_seg):
            try:
                self.procesar_una_vez()
            except Exception:  # resiliencia del bucle: un fallo no tumba el demonio
                log.exception("Ciclo del Vigilante falló; se continúa")
            self._quizas_checkpoint()
            escribir_latido(config.data_dir)  # el bucle sigue vivo

        # Apagado: vacía la cola y persiste offsets pendientes.
        self._flush()
        log.info("Vigilante detenido")

    def _manejar_senal(self, signum: int, _frame: FrameType | None) -> None:
        log.info("Señal %s recibida; apagando…", signal.Signals(signum).name)
        self._parar.set()


def main() -> None:
    """Punto de entrada del demonio (``python -m sgca.detection.vigilante``)."""
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s [vigilante] %(levelname)s %(message)s"
    )
    from sgca.core.database import engine
    from sgca.detection.motor_sigma import cargar_motor
    from sgca.detection.motor_yara import cargar_motor_yara

    # Una sola conexión de ESCRITURA para todo el proceso (ADR-002).
    with Session(engine) as session:
        vig = Vigilante(session, cargar_motor(session), cargar_motor_yara(session))
        vig.run()


if __name__ == "__main__":
    main()
