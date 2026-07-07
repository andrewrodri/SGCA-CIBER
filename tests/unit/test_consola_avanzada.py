"""Pruebas de los helpers del reskin avanzado de la Consola del Analista.

Criterios:
- ``_clasificar_lineas`` etiqueta cada línea del log por el marcador de severidad
  que YA trae (determinista, sin IA); primer patrón que casa gana la línea.
- ``_partir_descripcion`` separa la descripción del paso de su cita ``[Fuente: …]``.
- ``_comando_de`` formatea la referencia validada del catálogo como comando
  legible (nombre + valor), nunca como shell libre.
"""

from __future__ import annotations

from sgca.services.acciones_b import referencia
from sgca.state import consola as C


def test_clasificar_lineas_reconoce_severidades() -> None:
    log = (
        "14:22:03 [CRIT] Múltiples intentos fallidos SSH\n"
        "14:22:11 [WARN] Conexión saliente no autorizada\n"
        "14:22:22 [OK] Host db-prod-03 aislado de la red\n"
        "14:22:30 [INFO] 7 IoCs identificados\n"
        "   \n"  # línea en blanco: se ignora
    )
    lineas = C._clasificar_lineas(log)

    assert [ln.nivel for ln in lineas] == ["crit", "warn", "ok", "info"]
    # El texto original se conserva (recortado de espacios).
    assert lineas[0].texto.startswith("14:22:03 [CRIT]")


def test_clasificar_lineas_ignora_vacias() -> None:
    assert C._clasificar_lineas("\n\n   \n") == []


def test_partir_descripcion_separa_la_cita() -> None:
    texto, fuente = C._partir_descripcion(
        "Aislar el host comprometido. [Fuente: ISO-27035-ES, §5.3.2]"
    )
    assert texto == "Aislar el host comprometido."
    assert fuente == "Fuente: ISO-27035-ES, §5.3.2"


def test_partir_descripcion_sin_cita() -> None:
    texto, fuente = C._partir_descripcion("Revisar los logs de acceso.")
    assert texto == "Revisar los logs de acceso."
    assert fuente == ""


def test_comando_de_formatea_la_referencia_del_catalogo() -> None:
    comando = referencia("block_ip", ip="203.0.113.7")
    assert C._comando_de(comando) == "block_ip(203.0.113.7)"


def test_comando_de_tolera_none_y_texto_libre() -> None:
    assert C._comando_de(None) == ""
    assert C._comando_de("") == ""
    # Un comando de shell libre no produce chip: no es una referencia del catálogo.
    assert C._comando_de("rm -rf /") == ""
