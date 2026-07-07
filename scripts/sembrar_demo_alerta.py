"""Siembra una ALERTA DE DEMOSTRACIÓN de punta a punta (herramienta de pruebas).

NO forma parte del núcleo: es una utilidad para que un evaluador vea el flujo de
detección del Vigilante sin construir una fuente de log real. Idempotente: puede
correrse varias veces sin duplicar reglas ni fuentes. En una sola pasada deja:

1. una regla Sigma mínima en ``data/demo/prueba_alerta.yml`` y la registra en
   DETECTION_RULES (casa el evento con campo ``evento=prueba_alerta``);
2. una fuente de log ``LOG_SOURCES`` (formato JSON) que apunta a
   ``data/logs/demo.log`` (creándola/reactivándola si hace falta);
3. una línea de log JSON que dispara la regla.

Todo vive bajo ``data/`` (volumen compartido app<->vigilante, ADR-002; ignorado
por git), así que no ensucia el catálogo real de reglas.

IMPORTANTE — recarga del Vigilante: el motor Sigma compila las reglas UNA vez al
arrancar (no hay recarga en caliente). Si el Vigilante ya estaba corriendo cuando
siembras, reinícialo para que cargue la regla nueva::

    docker compose -f docker-compose.dev.yaml restart vigilante

La fuente de log y la línea SÍ se detectan en caliente (se consultan cada ciclo),
así que tras el reinicio la alerta aparece en `/analista/alertas` en segundos.

Uso::

    # Docker
    docker compose -f docker-compose.dev.yaml \
        exec app python -m scripts.sembrar_demo_alerta
    # Nativo
    uv run python -m scripts.sembrar_demo_alerta
"""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path

from sqlmodel import Session, col, select

from scripts.registrar_reglas import registrar_reglas
from sgca.core.database import get_session
from sgca.models import FuenteLog

log = logging.getLogger(__name__)

# Raíz del repo (este archivo vive en scripts/). Coincide con el CWD de los
# servicios ('/app'), de modo que rule_ref y FuenteLog.path relativos resuelven
# igual en el Vigilante que aquí.
_RAIZ_REPO = Path(__file__).resolve().parents[1]

# Rutas RELATIVAS al repo (misma convención que rule_ref del registrador).
_DIR_REGLA_DEMO = Path("data/demo")
_ARCHIVO_REGLA = _DIR_REGLA_DEMO / "prueba_alerta.yml"
_ARCHIVO_LOG = Path("data/logs/demo.log")
_NOMBRE_FUENTE = "demo_alerta"

# Regla Sigma mínima: casa un evento con campo ``evento`` = ``prueba_alerta``.
_REGLA_YAML = """\
title: Prueba de alerta SGCA (demo)
id: 5e0d0000-0000-0000-0000-000000000001
status: experimental
description: Regla de demostracion para sembrar una alerta de prueba end-to-end
logsource:
  product: test
detection:
  seleccion:
    evento: prueba_alerta
  condition: seleccion
level: medium
tags:
  - attack.t1059
"""

# Evento (línea de log JSON) que dispara la regla al normalizarlo el Vigilante.
_EVENTO_DEMO = {"evento": "prueba_alerta", "host": "WS-07", "proceso": "demo.exe"}


def escribir_regla(raiz: Path) -> Path:
    """Escribe la regla Sigma de demo bajo ``raiz`` y devuelve su carpeta.

    Sobrescribir es idempotente: el contenido es fijo.
    """
    dir_regla = raiz / _DIR_REGLA_DEMO
    dir_regla.mkdir(parents=True, exist_ok=True)
    (raiz / _ARCHIVO_REGLA).write_text(_REGLA_YAML, encoding="utf-8")
    return dir_regla


def asegurar_fuente(session: Session) -> FuenteLog:
    """Crea (o reactiva) la fuente de log de demo. Idempotente por ``path``."""
    ruta = _ARCHIVO_LOG.as_posix()
    fuente = session.exec(select(FuenteLog).where(col(FuenteLog.path) == ruta)).first()
    if fuente is None:
        fuente = FuenteLog(name=_NOMBRE_FUENTE, path=ruta, format="json", enabled=True)
    else:
        fuente.enabled = True  # por si una corrida previa la dejó deshabilitada
    session.add(fuente)
    return fuente


def escribir_linea(raiz: Path) -> Path:
    """Añade al log de demo una línea JSON que casa con la regla; la crea si falta."""
    ruta_log = raiz / _ARCHIVO_LOG
    ruta_log.parent.mkdir(parents=True, exist_ok=True)
    with ruta_log.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(_EVENTO_DEMO, ensure_ascii=False) + "\n")
    return ruta_log


def sembrar_demo(session: Session, *, raiz: Path = _RAIZ_REPO) -> None:
    """Siembra regla + fuente + línea de la alerta de demo (todo idempotente).

    No confirma la transacción: lo hace quien abre la sesión (``get_session`` en
    ``main``; la sesión de la prueba en los tests).
    """
    dir_regla = escribir_regla(raiz)
    registrar_reglas(session, dir_regla, repo_raiz=raiz)
    asegurar_fuente(session)
    escribir_linea(raiz)


def main() -> int:
    logging.basicConfig(
        level=logging.INFO, format="%(levelname)s %(name)s: %(message)s"
    )
    with get_session() as session:
        sembrar_demo(session)
    log.info("Alerta de demo sembrada:")
    log.info("  - regla:  %s", _ARCHIVO_REGLA.as_posix())
    log.info("  - fuente: %s (LOG_SOURCES, enabled)", _ARCHIVO_LOG.as_posix())
    log.info("  - evento: %s", json.dumps(_EVENTO_DEMO, ensure_ascii=False))
    log.info(
        "Si el Vigilante ya estaba corriendo, reinícialo para cargar la regla: "
        "docker compose -f docker-compose.dev.yaml restart vigilante"
    )
    log.info("Luego, como analista, revisa /analista/alertas.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
