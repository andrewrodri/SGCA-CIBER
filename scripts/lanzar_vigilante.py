"""Lanzador del servicio Vigilante.

Alias fino de ``sgca.detection.vigilante.main`` para arrancar el demonio de
detección desde ``scripts/``. El contenedor ``vigilante`` usa directamente
``python -m sgca.detection.vigilante``; este script existe para lanzarlo a mano.

Uso:
    python -m scripts.lanzar_vigilante
"""

from __future__ import annotations

from sgca.detection.vigilante import main

if __name__ == "__main__":
    main()
