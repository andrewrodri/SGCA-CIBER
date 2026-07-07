"""Orquestación de inteligencia para el agente.

Reúne el veredicto de un indicador combinando el PISO LOCAL (offline, siempre
disponible) con los proveedores online envueltos por ``CapaIntel`` (caché +
disyuntor + timeout, con degradación honesta de la ), y lo formatea como
un informe de texto que el agente cita en su análisis.

El texto que devuelve ``enriquecer`` es contenido de terceros: el orquestador lo reinyecta al prompt envuelto en ``<DATOS_NO_CONFIABLES>``, así que
aquí NO se vuelve a delimitar. Cuando no hay inteligencia concluyente, el informe
lo declara explícitamente para que el agente continúe con la información local y lo
diga (nunca lo presenta como "limpio").
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass

from sqlmodel import Session

from sgca.intel.base import ORIGEN_NO_DISPONIBLE, CapaIntel, ProveedorIntel
from sgca.intel.veredicto import DESCONOCIDO, LIMPIO, MALICIOSO, SOSPECHOSO

# Peso para combinar veredictos: gana el más grave presente.
_ORDEN: dict[str, int] = {MALICIOSO: 3, SOSPECHOSO: 2, LIMPIO: 1, DESCONOCIDO: 0}

_HEX = set("0123456789abcdef")


def inferir_tipo(indicador: str) -> str:
    """Deduce el tipo de un indicador (ip/url/domain/hash/asn) por su forma."""
    ind = indicador.strip()
    try:
        ipaddress.ip_address(ind)
        return "ip"
    except ValueError:
        pass
    if "://" in ind:
        return "url"
    if ind.upper().startswith("AS") and ind[2:].isdigit():
        return "asn"
    limpio = ind.lower()
    if len(limpio) in (32, 40, 64) and set(limpio) <= _HEX:
        return "hash"
    if "." in ind:
        return "domain"
    return "otro"


def _combinar(veredictos: list[str]) -> str:
    """Veredicto combinado: el más grave de los presentes (o desconocido)."""
    if not veredictos:
        return DESCONOCIDO
    return max(veredictos, key=lambda v: _ORDEN.get(v, 0))


def proveedores_online() -> list[ProveedorIntel]:
    """Construye los conectores online HABILITADOS (los sin clave se omiten)."""
    from sgca.intel.otx import ConectorOTX
    from sgca.intel.sans import ConectorSANS
    from sgca.intel.shodan import ConectorShodan
    from sgca.intel.virustotal import ConectorVirusTotal

    conectores: list[ProveedorIntel] = [
        ConectorVirusTotal(),
        ConectorOTX(),
        ConectorSANS(),
        ConectorShodan(),
    ]
    return [c for c in conectores if c.habilitado]


def enriquecer(
    indicador: str,
    *,
    session: Session,
    capa: CapaIntel,
    local: ProveedorIntel,
    online: Iterable[ProveedorIntel],
) -> str:
    """Informe de intel de ``indicador``: piso local + online, listo para citar.

    Consulta primero el piso local (sin red) y luego cada proveedor online vía
    ``capa`` (nunca lanza: degrada a caché o ``no_disponible``). Devuelve un texto
    con el veredicto combinado y una línea por fuente citando su origen.
    """
    tipo = inferir_tipo(indicador)
    veredictos: list[str] = []
    lineas: list[str] = []

    # 1) Piso local primero (offline, siempre disponible).
    r_local = local.consultar(indicador, tipo, timeout=0.0)
    v_local = str(r_local.get("veredicto", DESCONOCIDO))
    if v_local != DESCONOCIDO:
        veredictos.append(v_local)
        lineas.append(f"- Local ({r_local.get('fuente')}): {v_local}.")
    else:
        lineas.append("- Local: sin coincidencia en las listas locales.")

    # 2) Enriquecimiento online (opcional; degrada sin romper).
    for prov in online:
        r = capa.consultar(session, prov, indicador, tipo)
        if r.origen == ORIGEN_NO_DISPONIBLE:
            lineas.append(f"- {prov.nombre}: sin inteligencia disponible.")
            continue
        v = str(r.datos.get("veredicto", DESCONOCIDO))
        if v == DESCONOCIDO:
            lineas.append(f"- {prov.nombre}: sin dato para este indicador.")
            continue
        veredictos.append(v)
        lineas.append(f"- {prov.nombre}: {v} [{r.descripcion_origen()}].")

    combinado = _combinar(veredictos)
    encabezado = (
        f"Inteligencia sobre {indicador} (tipo: {tipo}). "
        f"Veredicto combinado: {combinado}."
    )
    if combinado == DESCONOCIDO:
        encabezado += (
            " Sin inteligencia concluyente; continúa el análisis con la "
            "información local y declara que la inteligencia externa no estaba "
            "disponible."
        )
    return encabezado + "\n" + "\n".join(lineas)


@dataclass(frozen=True)
class FuenteReputacion:
    """Veredicto de UNA fuente sobre el indicador (fila de la tarjeta de la UI)."""

    nombre: str
    veredicto: str  # vocabulario cerrado de ``veredicto`` (malicioso/…/desconocido)
    origen: str  # "local" | "en vivo" | "caché (hace …)" | "sin inteligencia"


@dataclass(frozen=True)
class Reputacion:
    """Reputación ESTRUCTURADA de un indicador (piso local + online), lista para UI."""

    indicador: str
    tipo: str  # ip | url | domain | hash | asn | otro
    veredicto: str  # combinado: el más grave presente
    fuentes: list[FuenteReputacion]


def reputacion(
    indicador: str,
    *,
    session: Session,
    capa: CapaIntel,
    local: ProveedorIntel,
    online: Iterable[ProveedorIntel],
) -> Reputacion:
    """Reputación estructurada de ``indicador`` para la búsqueda manual de la Consola.

    ponytail: variante ESTRUCTURADA de ``enriquecer`` (misma lógica: piso local +
    ``CapaIntel`` con caché/disyuntor/timeout y combinado ``_combinar``), para pintar
    una tarjeta con el veredicto por fuente en vez del informe de texto que cita el
    agente. Como ``enriquecer``, nunca lanza: sin red degrada a caché o "sin
    inteligencia" por fuente (ADR-005), jamás rompe el flujo.
    """
    tipo = inferir_tipo(indicador)
    veredictos: list[str] = []
    fuentes: list[FuenteReputacion] = []

    # 1) Piso local primero (offline, siempre disponible). Un miss NO es "limpio".
    r_local = local.consultar(indicador, tipo, timeout=0.0)
    v_local = str(r_local.get("veredicto", DESCONOCIDO))
    if v_local != DESCONOCIDO:
        veredictos.append(v_local)
        fuentes.append(
            FuenteReputacion(str(r_local.get("fuente", "local")), v_local, "local")
        )

    # 2) Enriquecimiento online (opcional; degrada sin romper).
    for prov in online:
        r = capa.consultar(session, prov, indicador, tipo)
        if r.origen == ORIGEN_NO_DISPONIBLE:
            fuentes.append(
                FuenteReputacion(prov.nombre, DESCONOCIDO, "sin inteligencia")
            )
            continue
        v = str(r.datos.get("veredicto", DESCONOCIDO))
        if v != DESCONOCIDO:
            veredictos.append(v)
        fuentes.append(FuenteReputacion(prov.nombre, v, r.descripcion_origen()))

    return Reputacion(
        indicador=indicador,
        tipo=tipo,
        veredicto=_combinar(veredictos),
        fuentes=fuentes,
    )
